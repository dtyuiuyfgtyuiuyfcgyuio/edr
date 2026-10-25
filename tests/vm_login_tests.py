"""VM login regressions: all process calls and sleeps are mocked."""

import contextlib
import io
import os
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "vm_login.py"


class VmLoginTests(unittest.TestCase):
    def run_script(self, password, *, fail_at=None, error=None,
                   active=True, run_name="__main__"):
        env = {"EDR_VM_NAME": "synthetic-test-vm"}
        if password is not None:
            env["EDR_VM_PASS"] = password
        calls = []

        def fake_run(argv, **kwargs):
            calls.append((argv, kwargs))
            if len(calls) == fail_at:
                if error is not None:
                    raise error
                return subprocess.CompletedProcess(argv, 7, password, password)
            stdout = 'GuestAdditionsFacility_Desktop Integration=100,0\n' if active else ""
            return subprocess.CompletedProcess(argv, 0, stdout, "")

        output = io.StringIO()
        code = 0
        # mock.patch.dict cannot store a NUL byte in os.environ on Windows
        # (ValueError: embedded null character), so os.environ is replaced
        # wholesale for that one case; the script only reads from it.
        if password is not None and "\x00" in password:
            env_patch = mock.patch("os.environ", env)
        else:
            env_patch = mock.patch.dict(os.environ, env, clear=True)
        with env_patch, \
                mock.patch("subprocess.run", side_effect=fake_run), \
                mock.patch("time.sleep"), \
                contextlib.redirect_stdout(output), \
                contextlib.redirect_stderr(output):
            try:
                runpy.run_path(str(SCRIPT), run_name=run_name)
            except SystemExit as exc:
                code = exc.code
                if isinstance(code, str):
                    output.write(code)
        return code, calls, output.getvalue()

    def test_missing_and_empty_password_do_not_call_subprocess(self):
        for password in (None, ""):
            with self.subTest(missing=password is None):
                code, calls, _ = self.run_script(password)
                self.assertNotEqual(code, 0)
                self.assertEqual(len(calls), 0)

    def test_unsupported_characters_rejected_before_any_call(self):
        unsupported = [chr(n) for n in range(32)] + [chr(127), "é", "中", "😀"]
        for index, character in enumerate(unsupported):
            with self.subTest(case=index):
                code, calls, _ = self.run_script("prefix" + character)
                self.assertNotEqual(code, 0)
                self.assertEqual(len(calls), 0)

    def test_validation_error_does_not_disclose_password_character(self):
        code, _, output = self.run_script("中")
        self.assertNotEqual(code, 0)
        self.assertNotIn("中", output)

    def test_printable_ascii_is_passed_as_one_unchanged_argument(self):
        password = "".join(chr(n) for n in range(32, 127))
        code, calls, output = self.run_script(password)
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[0][0][1:4],
                         ["controlvm", "synthetic-test-vm", "keyboardputscancode"])
        self.assertTrue(calls[1][0][1:] ==
                        ["controlvm", "synthetic-test-vm", "keyboardputstring", password],
                        "Password must remain one unchanged argv element")
        self.assertEqual(calls[2][0][-2:], ["1c", "9c"])
        self.assertEqual(calls[3][0][1:3], ["showvminfo", "synthetic-test-vm"])
        self.assertTrue(all(not kwargs.get("shell", False) for _, kwargs in calls))
        self.assertNotIn(password, output)

    def test_mixed_case_password_is_not_lowercased(self):
        code, calls, _ = self.run_script("Ab9")
        self.assertEqual(code, 0)
        self.assertEqual(calls[1][0][1:],
                         ["controlvm", "synthetic-test-vm", "keyboardputstring", "Ab9"])

    def test_nonzero_at_each_step_stops_and_redacts_child_output(self):
        password = "syntheticsecret123"
        for fail_at in range(1, 5):
            with self.subTest(step=fail_at):
                code, calls, output = self.run_script(password, fail_at=fail_at)
                self.assertNotEqual(code, 0)
                self.assertEqual(len(calls), fail_at)
                self.assertNotIn(password, output)

    def test_process_errors_stop_without_disclosing_command(self):
        password = "syntheticsecret123"
        errors = [OSError(password),
                  subprocess.TimeoutExpired(["VBoxManage", password], 60,
                                            output=password, stderr=password)]
        for error in errors:
            with self.subTest(error=type(error).__name__):
                code, calls, output = self.run_script(password, fail_at=2, error=error)
                self.assertNotEqual(code, 0)
                self.assertEqual(len(calls), 2)
                self.assertNotIn(password, output)

    def test_inactive_session_is_failure(self):
        code, calls, _ = self.run_script("synthetic123", active=False)
        self.assertNotEqual(code, 0)
        self.assertEqual(len(calls), 13)

    def test_import_has_no_environment_or_process_side_effects(self):
        code, calls, output = self.run_script(None, run_name="vm_login_import_test")
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 0)
        self.assertEqual(output, "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
