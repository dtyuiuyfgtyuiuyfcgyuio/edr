"""Verify production dispatch, rules and feature switches using native fixtures."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

AGENT = Path(sys.argv.pop(1)).resolve()
REPO = Path(__file__).resolve().parent.parent


class NtlmProductTests(unittest.TestCase):
    def test_rejects_malformed_feature_configuration(self):
        with tempfile.TemporaryDirectory(prefix="edr_ntlm_config_") as directory:
            config = Path(directory) / "config.json"
            for value in (True, [], {"enable": "true"}, {"enable": True, "unknown": 1}):
                with self.subTest(value=value):
                    config.write_text(json.dumps({"ntlm_validation": value}), encoding="utf-8")
                    process = subprocess.run([str(AGENT), "--selftest", "--config", str(config)],
                        cwd=directory, capture_output=True, text=True, encoding="utf-8", timeout=10)
                    self.assertNotEqual(process.returncode, 0)

    def test_switch_matrix(self):
        with tempfile.TemporaryDirectory(prefix="edr_ntlm_product_") as directory:
            root = Path(directory)
            for source, detector in ((False, False), (False, True), (True, False), (True, True)):
                with self.subTest(source=source, detector=detector):
                    alerts = root / f"alerts-{source}-{detector}.jsonl"
                    config = root / "config.json"
                    config.write_text(json.dumps({"alerts_path": str(alerts),
                        "rules_path": str(REPO / "rules" / "rules.json"),
                        "enable_security_log": source, "enable_sysmon": False,
                        "enable_driver_collector": False, "ntlm_validation": {"enable": detector},
                        "reporter": {"enable": False}, "health": {"enable": False},
                        "correlation": {"enable": False}, "response_channel": {"enable": False},
                        "auto_response": {"enable": False}, "webhook": {"enable": False},
                        "syslog": {"enable": False}}), encoding="utf-8")
                    process = subprocess.run([str(AGENT), "--selftest", "--config", str(config)],
                        cwd=REPO, capture_output=True, text=True, encoding="utf-8", timeout=30)
                    self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
                    rows = [json.loads(line) for line in alerts.read_text(encoding="utf-8").splitlines() if line]
                    for rule in ("EDR-001", "EDR-004"):
                        self.assertTrue(any(row["rule"] == rule for row in rows), rule)
                    hits = [row for row in rows if row["rule"] in ("EDR-542", "EDR-543")]
                    self.assertEqual(len(hits), 2 if source and detector else 0)
                    if hits:
                        self.assertEqual({row["rule"] for row in hits}, {"EDR-542", "EDR-543"})
                        self.assertEqual(hits[0]["fields"]["ntlm_validation_correlation_id"],
                            hits[1]["fields"]["ntlm_validation_correlation_id"])
                    for hit in hits:
                        self.assertEqual(hit["severity"], "medium")
                        self.assertEqual(hit["pid"], 0)
                        self.assertNotIn("src_ip", hit["fields"])
                        self.assertNotIn("logon_success_score", hit["fields"])
                        self.assertEqual(hit["fields"]["security_provider_pid"], "9001")


if __name__ == "__main__":
    unittest.main()
