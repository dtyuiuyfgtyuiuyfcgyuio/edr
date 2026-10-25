"""vm_login.py - unlock the test VM desktop through VBoxManage keyboard injection.

The password comes from EDR_VM_PASS and is never stored in this repository.
All diagnostics are redacted: child-process output and exception text may
echo the password, so failures print a fixed message instead of raw output.
"""
import os
import subprocess
import sys
import time

VBX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
VM = os.environ.get("EDR_VM_NAME", "111")
PASS = os.environ.get("EDR_VM_PASS")

# Ctrl+Alt+Del (make then break) used to reach the login screen.
_CAD = ["1d", "38", "53", "d3", "b8", "9d"]
# Enter (make then break).
_ENTER = ["1c", "9c"]

# keyboardputstring only supports printable ASCII.
_MIN_CHAR, _MAX_CHAR = 0x20, 0x7E


def _fail(message):
    raise SystemExit(message)


def validate_password(password):
    """Return the password or fail before any process is spawned.

    keyboardputstring only supports printable ASCII; anything else cannot be
    typed reliably. The error message must never contain the password or any
    of its characters.
    """
    if not password:
        _fail("EDR_VM_PASS is not set. The test VM password is not stored in "
              "this repo; export it before running this script.")
    for ch in password:
        if not (_MIN_CHAR <= ord(ch) <= _MAX_CHAR):
            _fail("EDR_VM_PASS contains characters that cannot be typed via "
                  "keyboard injection; only printable ASCII (0x20-0x7E) is "
                  "supported. The value itself is not echoed.")
    return password


def vbx(args, timeout=60):
    """Run VBoxManage; never leak child output or exception text.

    The command line and the child's stdout/stderr can both contain the
    password, so on any error a fixed message is raised instead.
    """
    try:
        p = subprocess.run([VBX] + args, capture_output=True, text=True,
                           timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        _fail("VBoxManage call failed; details suppressed to avoid leaking "
              "credentials.")
    return p.returncode, p.stdout, p.stderr


def vbx_checked(args, timeout=60):
    """Run VBoxManage and stop with a redacted error on a non-zero exit."""
    rc, out, err = vbx(args, timeout=timeout)
    if rc != 0:
        _fail("VBoxManage call failed (rc=%d); child output suppressed to "
              "avoid leaking credentials." % rc)
    return out


def integration_level(stdout):
    """Parse the Desktop Integration level from showvminfo output."""
    di = ""
    for line in (stdout or "").splitlines():
        if "Desktop Integration" in line:
            di = line
    # active when integration level >= 90 (1=idle, 50=inactive, 100=active)
    try:
        return int(di.split(",")[0].split("=")[1])
    except Exception:
        return -1


def main():
    password = validate_password(PASS)

    print(">>> sending Ctrl+Alt+Del")
    vbx_checked(["controlvm", VM, "keyboardputscancode"] + _CAD)
    time.sleep(3)

    print(">>> typing password (single keyboardputstring call)")
    vbx_checked(["controlvm", VM, "keyboardputstring", password])
    time.sleep(1)

    vbx_checked(["controlvm", VM, "keyboardputscancode"] + _ENTER)
    print(">>> typed password + Enter, waiting for session...")

    for i in range(10):
        out = vbx_checked(["showvminfo", VM, "--machinereadable"], timeout=40)
        lvl = integration_level(out)
        print("  t+%ds integration level = %d" % (i * 3, lvl))
        if lvl >= 90:
            print(">>> SESSION ACTIVE")
            return 0
        time.sleep(3)

    _fail("session did not activate (integration level stayed below 90)")


if __name__ == "__main__":
    sys.exit(main())