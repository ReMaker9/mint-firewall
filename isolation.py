"""One private network namespace per user service. Never fall back to a normal launch."""

import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

PREFIX = "mint-firewall-isolated-"
UNIT = re.compile(PREFIX + r"[0-9a-f]{32}\.service")
CTL = ["/usr/bin/systemctl", "--user", "--no-pager"]


def invoke(args):
    p = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=18)
    if p.returncode:
        raise RuntimeError((p.stderr or p.stdout or "systemd-Aufruf fehlgeschlagen").strip()[:600])
    return p.stdout


def command(line):
    args = []
    for arg in shlex.split(line):
        if arg in ("%U", "%u", "%F", "%f", "%i", "%c", "%k", "@@", "@@u", "--file-forwarding"):
            continue
        args.append(arg.replace("%%", "%"))
    if not args or not shutil.which(args[0]):
        raise ValueError("Keine ausführbare Programmdatei gefunden.")
    args[0] = shutil.which(args[0])
    if Path(args[0]).name == "flatpak" and "run" in args:
        args.insert(args.index("run") + 1, "--unshare=network")
    return args


def instances():
    output = invoke(
        CTL
        + [
            "list-units",
            "--plain",
            "--no-legend",
            "--full",
            "--state=active,activating",
            PREFIX + "*.service",
        ]
    )
    result = {}
    for line in output.splitlines():
        fields = line.split(None, 4)
        if len(fields) == 5 and UNIT.fullmatch(fields[0]):
            result[fields[0]] = fields[4].removeprefix("Netzwerkisolation · ")
    return result


def stop(unit):
    if not UNIT.fullmatch(unit) or unit not in instances():
        raise ValueError("Diese isolierte Instanz läuft nicht mehr.")
    invoke(CTL + ["stop", unit])


def launch(name, argv):
    if (
        not argv
        or not os.path.isabs(argv[0])
        or not os.access(argv[0], os.X_OK)
        or not Path(argv[0]).is_file()
    ):
        raise ValueError("Bitte eine ausführbare Datei auswählen.")
    unit = PREFIX + uuid.uuid4().hex + ".service"
    safe_name = " ".join(name.split())[:100]
    args = [
        "/usr/bin/systemd-run",
        "--user",
        "--quiet",
        "--collect",
        "--service-type=exec",
        "--unit=" + unit,
        "--description=Netzwerkisolation · " + safe_name,
        "--property=PrivateNetwork=yes",
        "--property=NoNewPrivileges=yes",
        "--property=KillMode=control-group",
        "--property=ExitType=cgroup",
        "--property=TimeoutStopSec=5s",
        "--property=UMask=0077",
        "--property=RuntimeDirectory=" + unit[:-8],
        "--property=RuntimeDirectoryMode=0700",
        "--working-directory=" + str(Path.home()),
    ]
    for key in (
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "LANG",
        "XDG_CURRENT_DESKTOP",
        "XDG_SESSION_TYPE",
    ):
        if os.environ.get(key):
            args.append("--setenv=" + key + "=" + os.environ[key])
    # systemd expands $VARIABLE and % specifiers in ExecStart unless protected.
    args += [
        "--expand-environment=no",
        "--",
        "/usr/bin/python3",
        "-I",
        "-S",
        str(Path(__file__).resolve()),
        os.readlink("/proc/self/ns/net"),
        *argv,
    ]
    invoke(args)
    time.sleep(0.9)
    if unit not in instances():
        raise RuntimeError(
            "Das Programm wurde sofort beendet. Einzelinstanz-Programme ggf. zuerst schließen. Protokoll: journalctl --user -u "
            + unit
        )
    return unit


def inside(parent, argv):
    if os.readlink("/proc/self/ns/net") == parent or {i[1] for i in socket.if_nameindex()} != {
        "lo"
    }:
        sys.exit("Kein privates Netzwerk. Programmstart abgebrochen.")
    # Disconnect desktop activation from the normal login session.
    for key in (
        "DBUS_SESSION_BUS_ADDRESS",
        "DBUS_STARTER_ADDRESS",
        "DBUS_STARTER_BUS_TYPE",
        "SESSION_MANAGER",
        "G_APPLICATION_SERVICE",
        "DESKTOP_STARTUP_ID",
    ):
        os.environ.pop(key, None)
    # A private session bus must not start services on the login session's
    # socket paths (notably at-spi/bus_0). Keep the display reachable.
    runtime = Path(os.environ["RUNTIME_DIRECTORY"])
    previous = os.environ.get("XDG_RUNTIME_DIR")
    display = os.environ.get("WAYLAND_DISPLAY")
    if previous and display and not os.path.isabs(display):
        os.environ["WAYLAND_DISPLAY"] = str(Path(previous) / display)
    if not previous or Path(previous).resolve() == runtime.resolve():
        sys.exit("Kein separates Laufzeitverzeichnis. Start abgebrochen.")
    os.environ["XDG_RUNTIME_DIR"] = str(runtime)
    profile = str(runtime / "profile")
    Path(profile).mkdir(mode=0o700)
    exe = Path(argv[0]).name
    if exe in ("firefox", "firefox-esr", "thunderbird"):
        argv += ["--no-remote", "--profile", profile]
    elif exe in (
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "brave-browser",
    ):
        argv += ["--user-data-dir=" + profile]
    if exe.endswith(".AppImage"):
        os.environ["APPIMAGE_EXTRACT_AND_RUN"] = "1"
    os.execv("/usr/bin/dbus-run-session", ["dbus-run-session", "--", *argv])


if __name__ == "__main__":
    inside(sys.argv[1], sys.argv[2:])
