"""Exercise native RawAccessRead fixtures through the real product dispatcher."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

AGENT = Path(sys.argv.pop(1)).resolve()
REPO = Path(__file__).resolve().parent.parent


class RawAccessProductTests(unittest.TestCase):
    def test_source_and_redaction_switches(self):
        with tempfile.TemporaryDirectory(prefix="edr_raw_access_") as directory:
            root = Path(directory)
            for enabled, redact in ((False, False), (True, False), (False, True), (True, True)):
                with self.subTest(enable_sysmon=enabled, redact=redact):
                    alerts = root / f"alerts-{enabled}-{redact}.jsonl"
                    config = root / "config.json"
                    config.write_text(json.dumps({
                        "alerts_path": str(alerts),
                        "rules_path": str(REPO / "rules" / "rules.json"),
                        "enable_sysmon": enabled, "redact": redact,
                        "enable_security_log": False, "enable_defender_log": False,
                        "enable_driver_collector": False,
                        "reporter": {"enable": False}, "health": {"enable": False},
                        "correlation": {"enable": False}, "response_channel": {"enable": False},
                        "auto_response": {"enable": False}, "webhook": {"enable": False},
                        "syslog": {"enable": False},
                    }), encoding="utf-8")
                    process = subprocess.run([str(AGENT), "--selftest", "--config", str(config)],
                        cwd=root, capture_output=True, text=True, encoding="utf-8", timeout=30)
                    self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
                    rows = [json.loads(line) for line in alerts.read_text(encoding="utf-8").splitlines() if line]
                    self.assertTrue(any(row["rule"] == "EDR-001" for row in rows))
                    self.assertTrue(any(row["rule"] == "EDR-004" for row in rows))
                    hits = [row for row in rows if row["rule"] == "EDR-544"]
                    self.assertEqual(len(hits), int(enabled))
                    if not enabled:
                        continue
                    row = hits[0]
                    self.assertEqual(row["severity"], "low")
                    self.assertEqual(row["action"], "log")
                    self.assertEqual(row["pid"], 4406)
                    fields = row["fields"]
                    self.assertEqual(fields["sysmon_event_id"], "9")
                    self.assertEqual(fields["operation_type"], "SYSMON_RAW_ACCESS_READ")
                    self.assertEqual(fields["target_path"], "\\Device\\HarddiskVolume3")
                    self.assertEqual(fields["pid"], "4406")
                    self.assertEqual(fields["selftest"], "sysmon_raw_access_read")
                    self.assertNotIn("file_path", fields)
                    self.assertNotIn("command_line", fields)
                    self.assertNotIn("ppid", fields)


if __name__ == "__main__":
    unittest.main()
