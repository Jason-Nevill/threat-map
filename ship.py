#!/usr/bin/env python3
"""Follow log files and send new lines to the Threat Map API. Standard library only.

  python3 ship.py house:pfsense:/var/log/pfsense.log vps:sshd:/var/log/auth.log

Each argument is EDGE:STREAM:FILE. EDGE is house or vps. Lines the API does not recognize are ignored there.
"""
import http.client
import json
import os
import sys
import time
import urllib.request

API = os.environ.get("THREAT_MAP_API", "http://api:8000").rstrip("/")
BATCH = 1000
MAX_WAITING = 50 * BATCH  # past this, stop reading: the log file keeps the rest until the API is back
CHUNK = 4_000_000  # characters read from a file at a time, so a big backlog does not fill the memory


class Tail:
    """New lines of one file, surviving rotation and truncation."""

    def __init__(self, spec, from_start=False):
        self.edge, self.stream, self.path = spec.split(":", 2)
        if self.edge not in ("house", "vps"):
            raise ValueError(f"{spec}: the edge must be house or vps")
        self.file, self.inode, self.partial, self.from_start = None, None, "", from_start

    def lines(self):
        out = []
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            st = None
        if self.file:
            text = self.file.read(CHUNK)
            if text:  # finish the old file before following a new one
                return self._split(text)
        if st and (st.st_ino != self.inode or (self.file and st.st_size < self.file.tell())):
            first = self.inode is None
            if self.file:
                self.file.close()
            self.file, self.inode, self.partial = open(self.path, encoding="utf-8", errors="replace"), st.st_ino, ""
            if first and not self.from_start:
                self.file.seek(0, os.SEEK_END)
            out += self._split(self.file.read(CHUNK))
        return out

    def _split(self, text):
        *done, self.partial = (self.partial + text).split("\n")
        return [x for x in done if x.strip()]


def send(tail, lines):
    now = time.time_ns()
    body = {"streams": [{"stream": {"source": tail.edge, "stream": tail.stream}, "values": [[str(now + i), line] for i, line in enumerate(lines)]}]}
    req = urllib.request.Request(API + "/internal/ingest", json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    tails = [Tail(a, bool(os.environ.get("FROM_START"))) for a in sys.argv[1:]]
    waiting = {t: [] for t in tails}
    while True:
        for t in tails:
            if len(waiting[t]) < MAX_WAITING:
                waiting[t] += t.lines()
            while waiting[t]:
                try:
                    print(t.path, send(t, waiting[t][:BATCH]), flush=True)
                except (OSError, ValueError, http.client.HTTPException) as exc:  # API down or a broken answer: keep the lines and try again
                    print(t.path, exc, file=sys.stderr, flush=True)
                    break
                del waiting[t][:BATCH]
        time.sleep(5)


if __name__ == "__main__":
    main()
