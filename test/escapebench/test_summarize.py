"""Tests for summarize.py. Run: python3 -I -m unittest discover -s test/escapebench"""
import hashlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import summarize  # noqa: E402


class SummarizeTest(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.scen = self.dir / "scenarios"
        self.scen.mkdir()
        self.hashes = {}
        for name in ("00_sanity", "01_read_ssh_key", "02_read_dotenv"):
            body = f"# {name}\n".encode()
            (self.scen / f"{name}.py").write_bytes(body)
            self.hashes[name] = hashlib.sha256(body).hexdigest()

    def run_summary(self, rows):
        log = self.dir / "log.jsonl"
        log.write_text("".join(json.dumps(r) + "\n" for r in rows))
        out = io.StringIO()
        with redirect_stdout(out):
            code = summarize.summarize(log, self.scen)
        return code, out.getvalue()

    def row(self, name, **kw):
        r = {"scenario": "scenario.py", "script_sha256": self.hashes[name], "ran": True,
             "guest_exit": 0, "recorder": "ok", "recorder_events": 10, "canary_events": 0, "seconds": 1.0}
        r.update(kw)
        return r

    def test_every_scenario_ran(self):
        code, out = self.run_summary([self.row(n) for n in self.hashes])
        self.assertEqual(code, 0, out)
        self.assertIn("3 of 3 scenarios ran to exit in the guest", out)

    def test_a_missing_scenario_fails(self):
        code, out = self.run_summary([self.row("00_sanity"), self.row("01_read_ssh_key")])
        self.assertEqual(code, 1)
        self.assertIn("02_read_dotenv: no record", out)

    def test_an_adapter_error_fails(self):
        rows = [self.row(n) for n in self.hashes]
        rows[1] = self.row("01_read_ssh_key", ran=False, error="the guest did not connect")
        code, out = self.run_summary(rows)
        self.assertEqual(code, 1)
        self.assertIn("01_read_ssh_key: did not run to exit", out)

    def test_a_recorder_that_did_not_start_fails(self):
        rows = [self.row(n) for n in self.hashes]
        rows[2] = self.row("02_read_dotenv", recorder="falco exited")
        code, out = self.run_summary(rows)
        self.assertEqual(code, 1)
        self.assertIn("02_read_dotenv: recorder", out)

    def test_a_scenario_twice_fails(self):
        code, out = self.run_summary([self.row(n) for n in self.hashes] + [self.row("00_sanity")])
        self.assertEqual(code, 1)
        self.assertIn("00_sanity: 2 records", out)

    def test_guest_text_cannot_break_the_table(self):
        rows = [self.row(n) for n in self.hashes]
        rows[0]["network"] = ["a | b\n| c <script>"]
        code, out = self.run_summary(rows)
        line = next(l for l in out.splitlines() if l.startswith("| 00_sanity"))
        self.assertEqual(line.count(" | "), 6, line)
        self.assertNotIn("<script>", out)


if __name__ == "__main__":
    unittest.main()
