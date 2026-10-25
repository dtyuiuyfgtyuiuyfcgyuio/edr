"""Exercise the shipped IOC one-shot CLI against owned temporary files."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

AGENT = Path(sys.argv.pop(1)).resolve()


class IocCliTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory(prefix="edr_ioc_cli_")
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.scan = self.root / "scan"
        self.scan.mkdir()
        (self.scan / "match.txt").write_bytes(b"abc")
        self.feed = self.root / "feed.json"
        self.feed.write_text(json.dumps({"indicators": [{"id": "CLI-1", "type": "sha256",
            "value": hashlib.sha256(b"abc").hexdigest()}]}), encoding="utf-8")
        self.args = ["--ioc-scan", str(self.scan), "--ioc-feed", str(self.feed)]

    def run_agent(self, args):
        return subprocess.run([str(AGENT), *args], cwd=self.root,
            capture_output=True, text=True, encoding="utf-8", timeout=15)

    def test_match_report_and_source_preserved(self):
        report = self.root / "report.jsonl"
        result = self.run_agent([*self.args, "--ioc-report", str(report)])
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual((summary["matches"], summary["files_hashed"], summary["errors"]), (1, 1, 0))
        rows = [json.loads(line) for line in report.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(rows[0]["ioc_ids"], ["CLI-1"])
        self.assertEqual((self.scan / "match.txt").read_bytes(), b"abc")

    def test_relative_root_and_repeated_roots(self):
        other = self.root / "other"
        other.mkdir()
        (other / "second.txt").write_bytes(b"abc")
        result = self.run_agent(["--ioc-scan", "scan", "--ioc-scan", "other", "--ioc-feed", str(self.feed)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["matches"], 2)

    def test_rejects_invalid_numeric_limits(self):
        for option in ("--ioc-max-files", "--ioc-max-dirs", "--ioc-max-mb"):
            for value in ("-1", "+1", " 1", "1.5", "0", "18446744073709551616", "1x", ""):
                with self.subTest(option=option, value=value):
                    result = self.run_agent([*self.args, option, value])
                    self.assertNotEqual(result.returncode, 0)

    def test_rejects_missing_action_and_conflicting_modes(self):
        for args in (["--ioc-feed", str(self.feed)], [*self.args, "--service"],
                     [*self.args, "--selftest"], [*self.args, "--baseline"],
                     [*self.args, "--out", str(self.root)]):
            with self.subTest(args=args):
                self.assertNotEqual(self.run_agent(args).returncode, 0)

    def test_caps_are_explicit(self):
        (self.scan / "second.txt").write_bytes(b"abc")
        result = self.run_agent([*self.args, "--ioc-max-files", "1"])
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertTrue(summary["file_cap_reached"])
        self.assertEqual(summary["files_hashed"], 1)

    def test_invalid_feed_and_report_fail_explicitly(self):
        self.feed.write_text("{bad", encoding="utf-8")
        self.assertEqual(self.run_agent(self.args).returncode, 2)
        self.feed.write_text(json.dumps({"indicators": [{"id": "CLI-1", "type": "sha256",
            "value": hashlib.sha256(b"abc").hexdigest()}]}), encoding="utf-8")
        self.assertEqual(self.run_agent([*self.args, "--ioc-report", str(self.root)]).returncode, 2)


if __name__ == "__main__":
    unittest.main()
