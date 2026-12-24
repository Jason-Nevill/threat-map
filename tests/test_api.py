"""python3 -m unittest discover tests   (needs api/requirements.txt and httpx)"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
WORK = tempfile.mkdtemp()
os.environ.update(THREAT_MAP_DB=f"{WORK}/t.db", RULES_PATH=str(ROOT / "rules.yaml"), EXCLUSIONS_PATH=str(ROOT / "exclusions.yaml"), OWN_PUBLIC_IPS="8.8.8.8")
from fastapi.testclient import TestClient  # noqa: E402

import ship  # noqa: E402
from api.app import app  # noqa: E402

PF = "filterlog[1]: 9,,,1,igc0,match,block,in,4,0x0,,51,4123,0,none,6,tcp,60,{src},203.0.113.10,54321,{port},0,S,1,,65535,,mss"


class EndToEnd(unittest.TestCase):
    def test_log_lines_become_events_tables_and_masked_addresses(self):
        with TestClient(app) as c:
            now = time.time_ns()
            lines = [PF.format(src="1.1.1.1", port=p) for p in (22, 23, 445)] + [PF.format(src="8.8.8.8", port=22), PF.format(src="192.168.1.5", port=22), "noise"]
            body = {"streams": [{"stream": {"source": "house", "stream": "pfsense"}, "values": [[str(now + i), x] for i, x in enumerate(lines)]},
                                {"stream": {"source": "vps", "stream": "auth"}, "values": [[str(now), "sshd[5]: Failed password for root from 1.1.1.1 port 4242 ssh2"]]}]}
            self.assertEqual(c.post("/internal/ingest", json=body).status_code, 200)
            live = c.get("/api/live").json()
            self.assertEqual({e["src_ip"] for e in live["events"]}, {"1.1.1.1"}, "own and private addresses must be dropped")
            self.assertEqual(live["total"], 4)
            self.assertIn("HIGH", {e["level"] for e in live["events"]}, "three sensitive ports from one source is high")
            top = c.get("/api/top?by=port&window=1h").json()["items"]
            self.assertEqual({x["port"] for x in top}, {22, 23, 445})
            with mock.patch.dict(os.environ, THREAT_MAP_ENFORCE_PRIVACY="true"):
                self.assertNotIn("1.1.1.1", c.get("/api/live?privacy=false").text)
            with mock.patch.dict(os.environ, THREAT_MAP_READ_ONLY="true"):
                self.assertEqual(c.post("/internal/ingest", json=body).status_code, 403)


class Tail(unittest.TestCase):
    def test_follows_new_lines_through_partial_writes_and_rotation(self):
        path = Path(WORK) / "a.log"
        path.write_text("old\n")
        t = ship.Tail(f"vps:auth:{path}")
        self.assertEqual(t.lines(), [])
        with path.open("a") as f:
            f.write("one\ntw")
        self.assertEqual(t.lines(), ["one"])
        with path.open("a") as f:
            f.write("o\n")
        path.rename(path.with_suffix(".1"))
        path.write_text("three\n")
        self.assertEqual(t.lines(), ["two", "three"])


if __name__ == "__main__":
    unittest.main()
