"""End-to-end regression gate for the Sigma -> EDR import pipeline.

Runs the real converter CLI (scripts/sigma_to_edr.py) over the hand-written
Sigma samples in tests/sigma_samples/, schema-checks every output with the
converter's own validate_edr_rule(), proves byte-level determinism, proves
that an unsupported Sigma construct fails loudly, and - when the native lint
binary is available - feeds the merged rules array through edr_rule_lint
so the engine's lint gate cannot drift away from the converter output.

Invocation (mirrors tests/ntlm_validation_product_tests.py):
    CTest: the test is registered with "$<TARGET_FILE:edr_rule_lint>" as
           argv[1]; the lint phase runs.
    Standalone:
        py -3.12 tests/sigma_pipeline_tests.py <path-to-edr_rule_lint>
        py -3.12 tests/sigma_pipeline_tests.py          (lint phase skipped)
    The lint binary can also come from the EDR_RULE_LINT_BIN environment
    variable; an explicit argv[1] wins. Without a binary the lint phase is
    skipped with a clear message so converter-only environments still pass.

Lint expectations: with --id-start the converter allocates SF-NNN ids, which
rule_lint accepts without a bad_id finding, so the lint phase asserts zero
errors AND zero bad_id issues. Known non-fatal warnings (e.g. bad_mitre for
rules without tactic tags) are reported but never fail the gate.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CONVERTER = REPO_ROOT / "scripts" / "sigma_to_edr.py"
SAMPLES_DIR = REPO_ROOT / "tests" / "sigma_samples"

# Fixed sample set in stable name order. Adding a sample means extending
# this tuple and keeping the per-sample SF-9xx ids below collision-free.
EXPECTED_SAMPLES = (
    "01_rundll32_wildcard.yml",
    "02_powershell_contains_all.yml",
    "03_one_of_pattern.yml",
    "04_keywords_hunt.yml",
    "05_service_create_value_list.yml",
    "06_mitre_tags_level.yml",
)
# High SF band, unused by rules/rules.json; each sample gets its own slot so
# the merged lint input can never hit a dup_id finding.
ID_START = 900

# The native lint binary: the first positional argv entry (CTest passes
# "$<TARGET_FILE:edr_lint...>" there) wins over the EDR_RULE_LINT_BIN
# environment variable. Popping it keeps unittest's own argv parsing happy.
def _pop_positional_arg():
    for index, arg in enumerate(sys.argv[1:], 1):
        if not arg.startswith("-"):
            return Path(sys.argv.pop(index))
    return None


_arg_lint = _pop_positional_arg()
_env_lint = os.environ.get("EDR_RULE_LINT_BIN")
if _arg_lint is not None:
    LINT_BIN = _arg_lint.resolve() if _arg_lint.is_file() else None
    if LINT_BIN is None:
        sys.stderr.write("sigma_pipeline_tests: warning: lint binary %r does "
                         "not exist; lint phase will be skipped\n"
                         % str(_arg_lint))
else:
    LINT_BIN = Path(_env_lint).resolve() if _env_lint else None

# Import the converter module (same pattern as tests/sigma_to_edr_tests.py)
# so the schema check uses the converter's own loader-replica validation.
_spec = importlib.util.spec_from_file_location("sigma_to_edr", CONVERTER)
sigma_to_edr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sigma_to_edr)
validate_edr_rule = sigma_to_edr.validate_edr_rule


class SigmaPipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sigma_pipeline_tests_")
        self.addCleanup(self.tmp.cleanup)
        self.out_dir = Path(self.tmp.name)

    # -- helpers -----------------------------------------------------------
    def samples(self):
        """The sample YAML files, in deterministic name order."""
        found = sorted(SAMPLES_DIR.glob("*.yml"))
        for expected in EXPECTED_SAMPLES:
            self.assertIn(expected, [p.name for p in found], expected)
        return found

    def run_converter(self, sample, out_path, id_start):
        return subprocess.run(
            [sys.executable, str(CONVERTER), str(sample),
             "--out", str(out_path), "--id-start", str(id_start)],
            cwd=str(REPO_ROOT), capture_output=True, encoding="utf-8",
            errors="replace", timeout=60)

    def convert_all(self):
        """Convert every sample via the CLI; return [(name, rule_dict)]."""
        converted = []
        for index, sample in enumerate(self.samples()):
            out = self.out_dir / ("out_%02d.json" % index)
            proc = self.run_converter(sample, out, ID_START + index)
            self.assertEqual(proc.returncode, 0,
                             "%s: %s" % (sample.name, proc.stderr))
            self.assertTrue(out.is_file(), sample.name)
            document = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("Imported from Sigma", document.get("comment", ""),
                          sample.name)
            rules = document["rules"]
            self.assertEqual(len(rules), 1, sample.name)
            rule = rules[0]
            errors = validate_edr_rule(rule)
            self.assertEqual(errors, [], "%s: %s" % (sample.name, errors))
            converted.append((sample.name, rule))
        return converted

    # -- pipeline phases ---------------------------------------------------
    def test_samples_convert_and_pass_schema_validation(self):
        converted = self.convert_all()
        self.assertEqual([name for name, _ in converted],
                         [p.name for p in self.samples()])
        ids = [rule["id"] for _, rule in converted]
        for rule_id in ids:
            self.assertRegex(rule_id, r"^SF-\d{3}$")
        self.assertEqual(len(set(ids)), len(ids), ids)

    def test_conversion_is_byte_deterministic(self):
        for index, sample in enumerate(self.samples()):
            first = self.out_dir / ("det_%02d_a.json" % index)
            second = self.out_dir / ("det_%02d_b.json" % index)
            for path in (first, second):
                proc = self.run_converter(sample, path, ID_START + index)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(first.read_bytes(), second.read_bytes(),
                             sample.name)

    def test_unsupported_construct_fails_loudly(self):
        bad = self.out_dir / "unsupported_base64.yml"
        bad.write_text(
            "title: Base64 Encoded Command (unsupported modifier)\n"
            "detection:\n"
            "    selection:\n"
            "        CommandLine|base64: 'aGVsbG8gd29ybGQ='\n"
            "    condition: selection\n",
            encoding="utf-8")
        out = self.out_dir / "unsupported_base64.json"
        proc = subprocess.run(
            [sys.executable, str(CONVERTER), str(bad), "--out", str(out)],
            cwd=str(REPO_ROOT), capture_output=True, encoding="utf-8",
            errors="replace", timeout=60)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("unsupported field modifier", proc.stderr)
        self.assertIn("base64", proc.stderr)
        self.assertFalse(out.exists(),
                         "converter must not write output on failure")

    @unittest.skipIf(LINT_BIN is None,
                     "native lint binary not provided (pass it as argv[1] or "
                     "set EDR_RULE_LINT_BIN); lint phase skipped")
    def test_native_lint_accepts_merged_output(self):
        converted = self.convert_all()
        rules = [rule for _, rule in converted]
        merged = self.out_dir / "merged_sigma_rules.json"
        merged.write_text(
            json.dumps({"comment": "Merged Sigma-to-EDR import pipeline "
                                   "regression output", "rules": rules},
                       indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
        proc = subprocess.run([str(LINT_BIN), str(merged), "--json"],
                              cwd=str(self.out_dir), capture_output=True,
                              encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 0,
                         "%s\n%s" % (proc.stdout, proc.stderr))
        report = json.loads(proc.stdout)
        self.assertEqual(report["ruleCount"], len(rules), proc.stdout)
        self.assertEqual(report["errorCount"], 0, proc.stdout)
        # SF-NNN ids (via --id-start) must be lint-clean: no bad_id finding,
        # neither as an error nor as a downgraded warning.
        bad_id = [issue for issue in report["issues"]
                  if issue["code"] == "bad_id"]
        self.assertEqual(bad_id, [],
                         "SF-NNN ids must be lint-clean: %s" % proc.stdout)
        warnings = [issue for issue in report["issues"]
                    if issue["severity"] == "warning"]
        # Known non-fatal warnings (e.g. bad_mitre for rules without tactic
        # tags) are reported, never failing the gate.
        print("rule-lint accepted %d merged rules; %d non-fatal warning(s)"
              % (len(rules), len(warnings)))
        for issue in warnings:
            print("  WARN %s [%s]: %s"
                  % (issue["code"], issue["ruleId"], issue["message"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
