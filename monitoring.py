"""Socket history in memory. An ss socket cookie distinguishes reused endpoints."""

import re
import time
from bisect import bisect_left
from dataclasses import dataclass


def endpoint(addr):
    ip, port = addr.rsplit(":", 1)
    return ip.strip("[]"), int(port) if port.isdecimal() else 0


def display(ip, port):
    if not port:
        return "—"
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


@dataclass(slots=True)
class Entry:
    serial: int
    proto: str
    local: str
    port: int
    remote: str
    peer: int
    name: str
    pid: int
    state: str
    direction: str
    first: float
    last: float
    end: float = 0

    def matches(self, pid, local, peer, query):
        return (
            (pid is None or self.pid == pid)
            and (local is None or self.port == local)
            and (peer is None or self.peer == peer)
            and (not query or query in self.name.casefold())
        )

    @property
    def status(self):
        if self.end:
            return "Beendet"
        return {"LISTEN": "Lauscht", "UNCONN": "Gebunden"}.get(self.state, "Aktiv")


def parse(text):
    rows = []
    listeners = set()
    for line in text.splitlines():
        bits = line.split(None, 6)
        if len(bits) < 6 or bits[0] not in ("tcp", "udp"):
            continue
        proto, state, _, _, local, peer = bits[:6]
        if state in ("TIME-WAIT", "CLOSE", "CLOSED"):
            continue
        try:
            ip, port = endpoint(local)
            rip, rport = endpoint(peer)
        except ValueError:
            continue
        if not port:
            continue
        if state == "LISTEN":
            listeners.add((ip, port))
        extra = bits[6] if len(bits) > 6 else ""
        cookie = re.search(r"\bsk:([a-fA-F0-9]+)", extra) or re.search(r"\bino:(\d+)", extra)
        owners = {int(pid): name for name, pid in re.findall(r'\("([^"]*)",pid=(\d+),fd=', extra)}
        rows.append(((proto, ip, port, rip, rport, cookie[1] if cookie else ""), state, owners))
    for key, state, owners in rows:
        proto, ip, port, rip, rport, _ = key
        direction = "—"
        if proto == "tcp" and rport:
            incoming = any((host, port) in listeners for host in (ip, "*", "0.0.0.0", "::"))
            direction = "Eingehend" if incoming or state == "SYN-RECV" else "Ausgehend"
        yield key, state, owners, direction


class History:
    def __init__(self):
        self.start = time.time()
        self.now = self.start
        self.entries = []
        self.current = {}
        self._selection = None
        self._matches = []
        self._scanned = 0

    def observe(self, text, now=None):
        self.merge(parse(text), now)

    def merge(self, observations, now=None):
        """Apply a parsed snapshot on the UI thread, without revisiting ended sockets."""
        self.now = now or time.time()
        remaining = self.current.copy()
        live = {}
        for key, state, owners, direction in observations:
            proto, ip, port, rip, rport, _ = key
            if not owners:
                owners = {pid: r.name for pid, r in self.current.get(key, {}).items()} or {
                    0: "Unbekannt"
                }
            previous = remaining.pop(key, {})
            group = live[key] = {}
            for pid, name in owners.items():
                entry = previous.pop(pid, None) or previous.pop(0, None)
                if entry is None:
                    entry = Entry(
                        len(self.entries),
                        proto.upper(),
                        ip,
                        port,
                        rip,
                        rport,
                        name,
                        pid,
                        state,
                        direction,
                        self.now,
                        self.now,
                    )
                    self.entries.append(entry)
                elif entry.pid != pid or entry.name != name:
                    # Unlocking or a name change can alter existing filter matches.
                    self._selection = None
                entry.last, entry.state, entry.name, entry.pid = self.now, state, name, pid
                group[pid] = entry
            for entry in previous.values():
                entry.end = self.now
        for group in remaining.values():
            for entry in group.values():
                entry.end = self.now
        self.current = live

    def _matching(self, selection):
        if selection == (None, None, None, ""):
            return self.entries
        if self._selection != selection:
            self._matches = []
            self._scanned = 0
            self._selection = selection
        for i in range(self._scanned, len(self.entries)):
            r = self.entries[i]
            if r.matches(*selection):
                self._matches.append(r)
        self._scanned = len(self.entries)
        return self._matches

    def filtered(self, pid=None, local=None, peer=None, name=""):
        return list(reversed(self._matching((pid, local, peer, name.strip().casefold()))))

    def page(self, mode, page, size, pid=None, local=None, peer=None, name=""):
        """Get newest-first results without copying the full history on every tick."""
        selection = pid, local, peer, name.strip().casefold()
        matches = self._matching(selection)
        live = [
            r for group in self.current.values() for r in group.values() if r.matches(*selection)
        ]
        counts = len(matches), len(live), len(matches) - len(live)
        count = counts[mode]
        page = max(0, min(page, (count - 1) // size))
        stop = count - page * size
        start = max(0, stop - size)
        if mode == 1:
            items = sorted(live, key=lambda r: r.serial)[start:stop]
        elif mode == 2 and count:
            # At most len(live) gaps in the range of completed entries.
            before = bisect_left(sorted(r.serial for r in live), matches[start].serial)
            candidates = matches[start : stop + len(live)]
            items = [r for r in candidates if r.end][before : before + stop - start]
        else:
            items = matches[start:stop]
        items.reverse()
        return counts, page, items
