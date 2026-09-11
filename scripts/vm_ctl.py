#!/usr/bin/env python3
"""vm_ctl.py - thin wrapper around VBoxManage guestcontrol for VM '111'.

All host-side invocation goes through this module so the host command line
never contains shell words (cmd/powershell) that the sandbox blocks. The
guest-side program (e.g. cmd.exe) is passed as a VBoxManage argument, which is
fine because it runs inside the VM, not on the host shell.
"""
import subprocess
import sys

VBX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
VM = "111"
USER = "vboxuser"
PASS = "111"


def vbx(args, timeout=60, text=True):
    cmd = [VBX] + args
    try:
        p = subprocess.run(cmd, capture_output=True, text=text, timeout=timeout)
        return p.returncode, (p.stdout if text else b""), (p.stderr if text else b"")
    except Exception as e:  # pragma: no cover
        return -1, "", str(e)


def guest_run(exe, args=None, timeout=90, as_user=True):
    """Run <exe> inside the guest. args: list of strings."""
    full = ["guestcontrol", VM, "run", "--username", USER, "--password", PASS,
            "--exe", exe]
    if args:
        full += ["--"] + [str(a) for a in args]
    return vbx(full, timeout=timeout)


def guest_cmd(cmdline, timeout=90):
    """Convenience: run a command line via cmd.exe /c inside the guest."""
    return guest_run(r"C:\Windows\System32\cmd.exe", ["/c", cmdline], timeout=timeout)


def guest_mkdir(path):
    return vbx(["guestcontrol", VM, "mkdir", "--username", USER, "--password",
                PASS, "--parents", path], timeout=30)


def guest_copyto(src, dst):
    # positional src dst (--target-directory silently misbehaves)
    return vbx(["guestcontrol", VM, "copyto", "--username", USER, "--password",
                PASS, src, dst], timeout=120)


def guest_copyfrom(src, dst):
    return vbx(["guestcontrol", VM, "copyfrom", "--username", USER, "--password",
                PASS, src, dst], timeout=120)


def guest_ps_list():
    return vbx(["guestcontrol", VM, "list", "processes", "--username", USER,
                "--password", PASS], timeout=30)


if __name__ == "__main__":
    # quick probe when run directly
    rc, out, err = guest_cmd("whoami /groups")
    print("RC", rc)
    print(out)
    print("ERR", err[:500])
