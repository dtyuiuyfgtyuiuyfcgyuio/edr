"""Offline probe contract checks; never subscribe or generate Sysmon events.

Usage: py -3.12 tests/sysmon_live_probe_contract_tests.py <probe.exe>
Missing rules stop the executable before either subscription is created.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


PROBE = Path(sys.argv.pop(1)).resolve()


class ProbeContract(unittest.TestCase):
    def run_probe(self, *args):
        return subprocess.run(
            [str(PROBE), *map(str, args)], capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=15,
        )

    def test_missing_arguments_fail_before_source_access(self):
        result = self.run_probe()
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_invalid_duration_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "must not exist"
            for duration in ("0", "61", "1x", "", "999999999999999999999"):
                result = self.run_probe("missing-rules.json", output, duration)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(output.exists())

    def test_missing_rules_preserve_failed_result_and_unavailable_counters(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "evidence with spaces"
            result = self.run_probe(Path(folder) / "missing rules.json", output, "1")
            self.assertEqual(result.returncode, 4, result.stderr)
            summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
            self.assertFalse(summary["collection_ok"])
            self.assertFalse(summary["rule_ok"])
            self.assertFalse(summary["pull_start_ok"])
            self.assertEqual(summary["exit_code"], result.returncode)
            health = json.loads((output / "health.json").read_text(encoding="utf-8"))
            self.assertFalse(health["counters_available"])
            self.assertIsNone(health["events_pushed"])
            stats = json.loads((output / "stats.json").read_text(encoding="utf-8"))
            self.assertFalse(stats["available"])
            self.assertIsNone(stats["dropped"])
            self.assertEqual((output / "callback.jsonl").read_bytes(), b"")
            self.assertNotIn("READY ", result.stdout)

    def test_nonempty_output_is_rejected_without_overwriting_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            sentinel = output / "summary.json"
            sentinel.write_text("old evidence", encoding="utf-8")
            result = self.run_probe("missing-rules.json", output, "1")
            self.assertEqual(result.returncode, 3, result.stderr)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "old evidence")
            self.assertEqual(len(list(output.iterdir())), 1)

    def test_file_as_output_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "file"
            output.write_bytes(b"unchanged")
            result = self.run_probe("missing-rules.json", output, "1")
            self.assertEqual(result.returncode, 3, result.stderr)
            self.assertEqual(output.read_bytes(), b"unchanged")


if __name__ == "__main__":
    unittest.main()
