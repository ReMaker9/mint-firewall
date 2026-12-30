"""Privileged backend. Run with isolated system Python. Only typed requests over stdio."""

import fcntl
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path("/var/lib/mint-firewall")
CONFIG = Path("/etc/ufw")
UFW = "/usr/sbin/ufw"
IPT = {4: "/usr/sbin/iptables", 6: "/usr/sbin/ip6tables"}
CG = Path("/sys/fs/cgroup")
ENV = {"LC_ALL": "C.UTF-8", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
SS = ["/usr/bin/ss", "-H", "-O", "-n", "-a", "-t", "-u", "-e", "-p"]


def run(args):
    p = subprocess.run(
        args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        env=ENV,
        timeout=30,
        cwd="/",
    )
    if p.returncode:
        raise RuntimeError(
            (p.stderr or p.stdout or "Befehl fehlgeschlagen: " + args[0]).strip()[:900]
        )
    return p.stdout


def config(file, key):
    for line in Path(file).read_text().splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip().strip("\"'")
    return ""


def address(raw):
    raw = raw.strip()
    if raw in ("", "any"):
        return "any"
    if "%" in raw or not re.fullmatch("[a-fA-F0-9.:/]+", raw):
        raise ValueError("IP-Adresse oder Netz in CIDR-Schreibweise angeben.")
    net = ipaddress.ip_network(raw, strict=True)
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def process(pid):
    if type(pid) is not int or pid < 1:
        raise ValueError("Ungültige PID")
    base = Path("/proc") / str(pid)
    # Start ticks distinguish a reused PID, even if the command name is identical.
    start = int((base / "stat").read_text().rsplit(")", 1)[1].split()[19])
    group = next(
        (s[4:] for s in (base / "cgroup").read_text().splitlines() if s.startswith("0::/")), ""
    )
    if (
        not group
        or ".." in group.split("/")
        or not re.fullmatch(r"[A-Za-z0-9_./:@+\\-]{1,480}", group)
    ):
        raise ValueError("Keine geeignete cgroup v2.")
    leaf = group.split("/")[-1]
    if (
        leaf.endswith(".slice")
        or "/" not in group
        or re.fullmatch(r"(session-.*\.scope|user@\d+\.service|init.scope)", leaf)
    ):
        raise ValueError(
            "System- und Sitzungsgruppen sind zu breit. Eine einzelne Anwendung wählen."
        )
    return dict(
        pid=pid,
        start=start,
        group=group,
        inode=(CG / group).stat().st_ino,
        boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        name=(base / "comm").read_text(errors="replace").strip(),
    )


def alive(r):
    try:
        return (
            Path("/proc/sys/kernel/random/boot_id").read_text().strip() == r["boot"]
            and (CG / r["group"]).stat().st_ino == r["inode"]
        )
    except OSError:
        return False


def validate(data):
    kind, action = data["kind"], data["action"]
    if kind not in ("port", "process") or action not in ("allow", "deny"):
        raise ValueError("Ungültiger Regeltyp oder Aktion.")
    r = dict(kind=kind, action=action, peer=address(data["peer"]))
    if kind == "port":
        if type(data["port"]) is not int or not 1 <= data["port"] <= 65535:
            raise ValueError("Die Portnummer muss zwischen 1 und 65535 liegen.")
        if data["proto"] not in ("tcp", "udp", "any") or data["direction"] not in ("in", "out"):
            raise ValueError("Ungültiges Protokoll oder Richtung.")
        r.update(port=data["port"], proto=data["proto"], direction=data["direction"])
    else:
        info = process(data["pid"])
        if (
            os.geteuid() == 0
            and (Path("/proc") / str(data["pid"]) / "ns/net").stat().st_ino
            != Path("/proc/self/ns/net").stat().st_ino
        ):
            raise ValueError("Dieser Prozess verwendet einen anderen Netzwerk-Namensraum.")
        if any(info[k] != data.get(k) for k in ("start", "group", "inode", "boot")):
            raise ValueError("Der Prozess hat sich geändert. Bitte erneut auswählen.")
        r.update(info, direction="out", proto="any")
    return r


def families(r):
    if r["peer"] != "any":
        return [ipaddress.ip_network(r["peer"]).version]
    return [4, 6]


def tag(r):
    return "mint-fw-" + r["id"]


def ufw_cmd(r, add):
    src, dst = (r["peer"], "any") if r["direction"] == "in" else ("any", r["peer"])
    args = [UFW, "prepend" if add else "delete", r["action"], r["direction"]]
    if r["proto"] != "any":
        args += ["proto", r["proto"]]
    return args + ["from", src, "to", dst, "port", str(r["port"]), "comment", tag(r)]


def ipt_cmd(r, family, op):
    args = [IPT[family], "-w", "4", op, "OUTPUT"]
    if op == "-I":
        args.append("1")
    if r["peer"] != "any":
        args.extend(["-d", r["peer"]])
    return args + [
        "-m",
        "cgroup",
        "--path",
        r["group"],
        "-m",
        "comment",
        "--comment",
        tag(r),
        "-j",
        "ACCEPT" if r["action"] == "allow" else "DROP",
    ]


def tuples():
    for v, file in [(4, "user.rules"), (6, "user6.rules")]:
        for line in (CONFIG / file).read_text().splitlines():
            if not line.startswith("### tuple ### "):
                continue
            spec, _, comment = line[14:].partition(" comment=")
            yield v, spec.split(), bytes.fromhex(comment.strip()).decode("utf-8", "replace")


def port_spec(r, v):
    anywhere = "0.0.0.0/0" if v == 4 else "::/0"
    peer = anywhere if r["peer"] == "any" else r["peer"]
    dst, src = (anywhere, peer) if r["direction"] == "in" else (peer, anywhere)
    return [r["action"], r["proto"], str(r["port"]), dst, "any", src, r["direction"]]


def check_port(r, adding=False):
    found = []
    for v, spec, comment in tuples():
        expected = port_spec(r, v)
        if comment == tag(r):
            if spec != expected or v not in families(r) or v in found:
                raise ValueError("UFW-Regel wurde extern geändert. Bitte UFW-Konfiguration prüfen.")
            found.append(v)
        elif adding and v in families(r) and spec[1:] == expected[1:]:
            raise ValueError("Eine gleichartige UFW-Regel besteht bereits. Keine Änderung.")
    return found


def present(r, v):
    args = ipt_cmd(r, v, "-C")
    p = subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, text=True, env=ENV, timeout=10
    )
    if p.returncode == 0:
        return True
    if p.returncode == 1 and ("Bad rule" in p.stderr or "does a matching rule exist" in p.stderr):
        return False
    raise RuntimeError(p.stderr.strip() or "iptables-Prüfung fehlgeschlagen.")


def apply(r, enable):
    if r["kind"] == "port":
        have = check_port(r, enable)
        if enable and 6 in families(r) and config("/etc/default/ufw", "IPV6") != "yes":
            raise ValueError("IPv6 ist in UFW deaktiviert. Eine IPv4-Gegenstelle angeben.")
        if have and sorted(have) != families(r):
            raise ValueError("UFW-Regel ist nur teilweise vorhanden. Bitte UFW prüfen.")
        if bool(have) != enable:
            run(ufw_cmd(r, enable))
        if check_port(r) != (families(r) if enable else []):
            raise RuntimeError("UFW hat die Änderung nicht vollständig übernommen.")
    else:
        if enable and not alive(r):
            raise ValueError("Die Prozessgruppe existiert nicht mehr. Bitte neu auswählen.")
        for v in families(r):
            if present(r, v) != enable:
                run(ipt_cmd(r, v, "-I" if enable else "-D"))
            if present(r, v) != enable:
                raise RuntimeError("iptables konnte die Regel nicht bestätigen.")


def save(rows):
    with tempfile.NamedTemporaryFile("w", dir=ROOT, delete=False) as f:
        json.dump(rows, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, ROOT / "rules.json")


def change(rows, req):
    old = next((r for r in rows if r["id"] == req.get("id")), None)
    if req.get("id") and (old is None or old["revision"] != req.get("revision")):
        raise ValueError("Die Liste wurde geändert. Bitte aktualisieren.")
    op = req["cmd"]
    if op == "save":
        new = validate(req["rule"])
        new.update(
            id=old["id"] if old else secrets.token_hex(12), enabled=old["enabled"] if old else True
        )
    elif old and op == "toggle":
        new = dict(old, enabled=not old["enabled"])
    elif old and op == "delete":
        new = None
    else:
        raise ValueError("Ungültige Änderung.")
    rest = [r for r in rows if r != old]
    if new:
        new["revision"] = secrets.token_hex(8)
        fields = ("kind", "direction", "peer", "port", "proto", "group", "inode", "boot")
        if any(all(new.get(k) == r.get(k) for k in fields) for r in rest):
            raise ValueError(
                "Diese Regel ist bereits vorhanden. Bitte die bestehende Regel bearbeiten."
            )
    # Never remove a UFW rule by number. Its comment and complete tuple must match.
    if new and new["enabled"] and new["kind"] == "port" and not old:
        check_port(new, True)
    undo = []
    try:
        if old and old["enabled"]:
            restore = bool(check_port(old)) if old["kind"] == "port" else alive(old)
            if restore:
                undo.append((old, True))
            apply(old, False)
        if new and new["enabled"]:
            undo.append((new, False))
            apply(new, True)
        save(([new] if new else []) + rest)
    except Exception as exc:
        failed = []
        for rule, value in reversed(undo):
            try:
                apply(rule, value)
            except Exception as err:
                failed.append(str(err))
        if failed:
            raise RuntimeError(
                f"{exc} Rücknahme unvollständig. Firewall prüfen! " + " ".join(failed)
            ) from exc
        raise
    return new["id"] if new else ""


def status(rows):
    active = any(line.strip() == "Status: active" for line in run([UFW, "status"]).splitlines())
    info = []
    for r in rows:
        issue = ""
        if r["enabled"]:
            try:
                if r["kind"] == "port":
                    if check_port(r) != families(r):
                        issue = "UFW-Eintrag fehlt"
                    elif not active:
                        issue = "UFW aus"
                elif not alive(r):
                    issue = "Gruppe beendet"
                elif not all(present(r, v) for v in families(r)):
                    issue = "iptables-Eintrag fehlt"
            except (OSError, ValueError, RuntimeError) as e:
                issue = str(e)
        info.append(dict(r, issue=issue))
    owned = {tag(r) for r in rows if r["kind"] == "port" and r["enabled"]}
    other = [
        f"IPv{v}   " + " ".join(spec) + ("   ·   " + comment if comment else "")
        for v, spec, comment in tuples()
        if comment not in owned
    ]
    return dict(rows=info, active=active, external=other)


def handle(req):
    op = req["cmd"]
    if op == "sockets":
        return run(SS)
    ROOT.mkdir(mode=0o700, exist_ok=True)
    with (ROOT / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = ROOT / "rules.json"
        rows = json.loads(path.read_text()) if path.exists() else []
        selected = ""
        if op == "enable":
            run([UFW, "--force", "enable"])
        elif op != "status":
            selected = change(rows, req)
            rows = json.loads(path.read_text())
        return dict(status(rows), selected=selected)


def main():
    if os.geteuid() != 0 or not sys.flags.isolated:
        sys.exit("Nur über die Firewall-Verwaltung starten.")
    os.umask(0o077)
    for line in sys.stdin:
        try:
            if len(line) > 8192:
                raise ValueError("Anfrage zu groß.")
            response = {"data": handle(json.loads(line))}
        except Exception as exc:
            response = {"error": str(exc)}
        print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main()
