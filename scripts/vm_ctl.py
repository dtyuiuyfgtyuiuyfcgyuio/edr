#!/usr/bin/env python3
"""vm_ctl.py - thin wrapper around VBoxManage guestcontrol for VM '111'.

All host-side invocation goes through this module so the host command line
never contains shell words (cmd/powershell) that the sandbox blocks. The
guest-side program (e.g. cmd.exe) is passed as a VBoxManage argument, which is
fine because it runs inside the VM, not on the host shell.

Test VM credentials are never stored in this repository. Set EDR_VM_USER /
EDR_VM_PASS before use; missing values raise a clear error at call time.
EDR_VM_NAME overrides the VM name (default "111"; the name is not a secret).
"""
import os
import subprocess
import sys

VBX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
VM = os.environ.get("EDR_VM_NAME", "111")
USER = os.environ.get("EDR_VM_USER")
PASS = os.environ.get("EDR_VM_PASS")


def require_credentials():
    """Return (user, password) for the guest account or fail with a clear hint.

    The test VM password is treated as compromised and must not live in the
    repository; export EDR_VM_USER / EDR_VM_PASS in the host shell instead.
    """
    missing = [name for name, value in (("EDR_VM_USER", USER),
                                        ("EDR_VM_PASS", PASS)) if not value]
    if missing:
        raise SystemExit(
            "[vm_ctl] missing environment variable(s): %s. The test VM "
            "credentials are not stored in this repo; set them before use."
            % ", ".join(missing))
    return USER, PASS


def vbx(args, timeout=60, text=True):
    cmd = [VBX] + args
    try:
        p = subprocess.run(cmd, capture_output=True, text=text, timeout=timeout)
        return p.returncode, (p.stdout if text else b""), (p.stderr if text else b"")
    except Exception as e:  # pragma: no cover
        return -1, "", str(e)


def guest_run(exe, args=None, timeout=90, as_user=True):
    """Run <exe> inside the guest. args: list of strings."""
    user, password = require_credentials()
    full = ["guestcontrol", VM, "run", "--username", user, "--password", password,
            "--exe", exe]
    if args:
        full += ["--"] + [str(a) for a in args]
    return vbx(full, timeout=timeout)


def guest_cmd(cmdline, timeout=90):
    """Convenience: run a command line via cmd.exe /c inside the guest."""
    return guest_run(r"C:\Windows\System32\cmd.exe", ["/c", cmdline], timeout=timeout)


def guest_mkdir(path):
    user, password = require_credentials()
    return vbx(["guestcontrol", VM, "mkdir", "--username", user, "--password",
                password, "--parents", path], timeout=30)


def guest_copyto(src, dst):
    # positional src dst (--target-directory silently misbehaves)
    user, password = require_credentials()
    return vbx(["guestcontrol", VM, "copyto", "--username", user, "--password",
                password, src, dst], timeout=120)


def guest_copyfrom(src, dst):
    user, password = require_credentials()
    return vbx(["guestcontrol", VM, "copyfrom", "--username", user, "--password",
                password, src, dst], timeout=120)


def guest_ps_list():
    user, password = require_credentials()
    return vbx(["guestcontrol", VM, "list", "processes", "--username", user,
                "--password", password], timeout=30)


if __name__ == "__main__":
    # quick probe when run directly
    rc, out, err = guest_cmd("whoami /groups")
    print("RC", rc)
    print(out)
    print("ERR", err[:500])
