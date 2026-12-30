"""Authenticated, serialized channel to the isolated Python helper."""

import json
import subprocess
from pathlib import Path
from threading import RLock

import backend


class Admin:
    def __init__(self):
        self.lock = RLock()
        self.child = None

    @property
    def open(self):
        return self.child is not None and self.child.poll() is None

    def unlock(self):
        with self.lock:
            if not self.open:
                self.child = subprocess.Popen(
                    [
                        "/usr/bin/pkexec",
                        "/usr/bin/python3",
                        "-I",
                        "-S",
                        str(Path(backend.__file__).resolve()),
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                    cwd="/",
                )
            try:
                return self.request("status")
            except Exception:
                self.close()
                raise

    def close(self):
        with self.lock:
            if self.child:
                self.child.stdin.close()
                self.child.stdout.close()
                self.child.wait(timeout=5)
                self.child = None

    def request(self, cmd, **params):
        with self.lock:
            if not self.open:
                raise RuntimeError("Verwaltung gesperrt. Bitte entsperren.")
            self.child.stdin.write(json.dumps(dict(cmd=cmd, **params)) + "\n")
            line = self.child.stdout.readline()
            if not line:
                raise RuntimeError("Authentifizierung abgebrochen oder Verwaltungsdienst beendet.")
            result = json.loads(line)
            if "error" in result:
                raise RuntimeError(result["error"])
            return result["data"]

    def sockets(self):
        with self.lock:
            if self.open:
                return self.request("sockets")
        return backend.run(backend.SS)
