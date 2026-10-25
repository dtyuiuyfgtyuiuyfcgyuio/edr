"""VM calls are mocked; CMD quoting checks run only in host-owned temp dirs."""
import contextlib
import io
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest import mock


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
GUEST_TEMP = r"D:\Profiles\Account Data\Local\Temp"


class VmProbeTests(unittest.TestCase):
    def test_query_guest_temp_preserves_ampersand_from_environment(self):
        for script in ("vm_probe.py", "vm_start_test.py"):
            with self.subTest(script=script), tempfile.TemporaryDirectory(
                    prefix="vm temp query ") as temp_root:
                expected_temp = str(Path(temp_root) / "guest temp & data")
                env = os.environ.copy()
                env["TEMP"] = expected_temp
                guest = mock.Mock()
                guest.VM = "synthetic-vm"

                def execute_local_cmd(args, **kwargs):
                    separator = args.index("--")
                    guest_cmd_args = args[separator + 1:]
                    result = subprocess.run(
                        ["cmd.exe"] + guest_cmd_args, env=env,
                        capture_output=True, text=True, timeout=10)
                    return result.returncode, result.stdout, result.stderr

                guest.vbx.side_effect = execute_local_cmd
                with mock.patch.dict(sys.modules, {"vm_ctl": guest}), \
                        mock.patch.object(sys, "path", [str(SCRIPTS)] + sys.path):
                    namespace = runpy.run_path(
                        str(SCRIPTS / script), run_name="probe_query_cmd_test")
                    actual_temp = namespace["query_guest_temp"](
                        "synthetic-user", "synthetic-password")

                self.assertEqual(actual_temp, expected_temp)
                query_args = guest.vbx.call_args.args[0]
                self.assertEqual(query_args[-4:],
                                 ["/d", "/v:off", "/c", "set TEMP"])

    def test_write_probe_echo_has_no_trailing_space_with_real_cmd(self):
        for script, marker in (("vm_probe.py", "PROBE_OK:cmd-boundary"),
                               ("vm_start_test.py", "START_PROBE_OK:cmd-boundary")):
            with self.subTest(script=script), tempfile.TemporaryDirectory(
                    prefix="vm probe cmd ") as temp_root:
                guest = mock.Mock()
                guest.VM = "synthetic-vm"
                guest.vbx.return_value = (0, "", "")
                destination_dir = Path(temp_root) / "guest path with spaces"
                destination_dir.mkdir()
                destination = str(destination_dir / "marker file.txt")

                with mock.patch.dict(sys.modules, {"vm_ctl": guest}), \
                        mock.patch.object(sys, "path", [str(SCRIPTS)] + sys.path):
                    namespace = runpy.run_path(
                        str(SCRIPTS / script), run_name="probe_cmd_test")
                    namespace["write_probe"](
                        "synthetic-user", "synthetic-password", destination, marker)

                command_args = guest.vbx.call_args.args[0]
                self.assertIn("start", command_args)
                guest_cmd_args = command_args[command_args.index("--") + 1:]
                self.assertEqual(guest_cmd_args[:3], ["/d", "/v:off", "/c"])
                result = subprocess.run(
                    "cmd.exe " + " ".join(guest_cmd_args),
                    cwd=str(destination_dir), capture_output=True, text=True,
                    timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(Path(destination).read_bytes(),
                                 marker.encode("ascii") + b"\r\n")

    def execute(self, script, *, query=(0, "TEMP=" + GUEST_TEMP + "\r\n", ""),
                start=(0, "", ""), copy=(0, "", ""), run_name="__main__"):
        guest = mock.Mock()
        guest.VM = "synthetic-vm"
        guest.require_credentials.return_value = ("different-account", "synthetic-secret")
        guest.vbx.side_effect = lambda args, **kwargs: query if "run" in args else start
        copied_files = []

        def copyfrom(source, destination):
            copied_files.append((source, destination))
            if copy[0] == 0:
                Path(destination).write_bytes(copy[1].encode("ascii"))
            return copy

        guest.guest_copyfrom.side_effect = copyfrom
        output = io.StringIO()
        repo_root = Path(__file__).resolve().parents[1]
        probe_outputs = (repo_root / "probe.txt", repo_root / "startprobe.txt")
        preexisting_outputs = {path for path in probe_outputs if path.exists()}
        with mock.patch.dict(sys.modules, {"vm_ctl": guest}), \
                mock.patch.object(sys, "path", [str(SCRIPTS)] + sys.path), \
                mock.patch("subprocess.run", side_effect=AssertionError("real subprocess forbidden")), \
                mock.patch("time.sleep"), \
                mock.patch.object(uuid, "uuid4", return_value=mock.Mock(hex="fixed-nonce")), \
                contextlib.redirect_stdout(output):
            error = None
            try:
                runpy.run_path(str(SCRIPTS / script), run_name=run_name)
            except (RuntimeError, ValueError, SystemExit, AssertionError) as exc:
                error = exc
        for _, destination in copied_files:
            host_path = Path(destination)
            if host_path.parent == repo_root and host_path.name in (
                    "probe.txt", "startprobe.txt") and host_path not in preexisting_outputs:
                host_path.unlink(missing_ok=True)
        return guest, copied_files, output.getvalue(), error

    def test_nondefault_account_uses_actual_guest_temp_for_write_and_copy(self):
        for script, prefix, marker_prefix in (
                ("vm_probe.py", "probe", "PROBE_OK"),
                ("vm_start_test.py", "startprobe", "START_PROBE_OK")):
            with self.subTest(script=script):
                marker = marker_prefix + ":fixed-nonce"
                guest, copied_files, output, error = self.execute(
                    script, copy=(0, marker + "\n", ""))
                self.assertIsNone(error)
                calls = guest.vbx.call_args_list
                self.assertEqual(len(calls), 2)
                self.assertIn("run", calls[0].args[0])
                self.assertIn("--wait-stdout", calls[0].args[0])
                destination = GUEST_TEMP + "\\" + prefix + "-fixed-nonce.txt"
                self.assertIn("start", calls[1].args[0])
                guest_cmd_args = calls[1].args[0][
                    calls[1].args[0].index("--") + 1:]
                self.assertEqual(guest_cmd_args[:3], ["/d", "/v:off", "/c"])
                self.assertIn(["--username", "different-account"],
                              [calls[1].args[0][i:i + 2]
                               for i in range(len(calls[1].args[0]) - 1)])
                self.assertIn(["--password", "synthetic-secret"],
                              [calls[1].args[0][i:i + 2]
                               for i in range(len(calls[1].args[0]) - 1)])
                self.assertEqual(calls[1].args[0][-1],
                                 '> "%s" echo %s' % (destination, marker))
                self.assertEqual(guest.guest_copyfrom.call_args.args[0], destination)
                self.assertEqual(len(copied_files), 1)
                host_path = Path(copied_files[0][1])
                self.assertNotEqual(host_path.parent,
                                    Path(__file__).resolve().parents[1])
                self.assertTrue(host_path.parent.name.startswith("edr-vm-"))
                self.assertFalse(host_path.exists(), "temporary host copy is cleaned")
                self.assertIn(marker, output)
                self.assertNotIn("synthetic-secret", output)

    def test_cli_failures_stop_without_copy_or_stale_host_read(self):
        for script in ("vm_probe.py", "vm_start_test.py"):
            for phase in ("query", "start", "copy"):
                with self.subTest(script=script, phase=phase):
                    guest, copied_files, _, error = self.execute(
                        script, **{phase: (7, "", "synthetic failure")})
                    self.assertIsInstance(error, RuntimeError)
                    self.assertEqual(len(copied_files), 1 if phase == "copy" else 0)
                    if phase != "copy":
                        guest.guest_copyfrom.assert_not_called()

    def test_stale_or_missing_guest_marker_fails_for_each_probe(self):
        for script in ("vm_probe.py", "vm_start_test.py"):
            for copied_content in ("OLD_PROBE_CONTENT\n", ""):
                with self.subTest(script=script, copied_content=copied_content):
                    guest, copied_files, output, error = self.execute(
                        script, copy=(0, copied_content, ""))
                    self.assertIsInstance(error, RuntimeError)
                    self.assertIn("marker", str(error).lower())
                    self.assertEqual(len(copied_files), 1)
                    self.assertNotIn("OLD_PROBE_CONTENT", output)

    def test_missing_or_invalid_guest_temp_stops_before_start(self):
        for script in ("vm_probe.py", "vm_start_test.py"):
            for value in ("", "TEMP=relative\\temp\r\n", "TEMP=%TEMP%\r\n",
                          "TEMP=C:\\one\r\nTEMP=C:\\two\r\n"):
                with self.subTest(script=script, value=value):
                    guest, copied_files, _, error = self.execute(
                        script, query=(0, value, ""))
                    self.assertIsInstance(error, ValueError)
                    self.assertEqual(guest.vbx.call_count, 1)
                    guest.guest_copyfrom.assert_not_called()
                    self.assertEqual(copied_files, [])

    def test_import_has_no_vm_or_host_read_side_effects(self):
        for script in ("vm_probe.py", "vm_start_test.py"):
            with self.subTest(script=script):
                guest, copied_files, _, error = self.execute(
                    script, run_name="probe_import_test")
                self.assertIsNone(error)
                guest.require_credentials.assert_not_called()
                guest.vbx.assert_not_called()
                guest.guest_copyfrom.assert_not_called()
                self.assertEqual(copied_files, [])


if __name__ == "__main__":
    unittest.main()
