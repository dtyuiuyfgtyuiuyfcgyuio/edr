#!/usr/bin/env python3
"""Thin wrapper around VMware Workstation vmrun for guest file copy / exec.

Looks up vmrun.exe in the usual install paths. Guest credentials must be
provided via EDR_VMWARE_USER / EDR_VMWARE_PASS; they are never stored in
this repository. EDR_VMWARE_VMX overrides the .vmx path.
"""
import os
import subprocess
import sys

VMRUN_CANDIDATES = [
    r"D:\New Folder\vmrun.exe",
    r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe",
    r"C:\Program Files\VMware\VMware Workstation\vmrun.exe",
]


def find_vmrun():
    env = os.environ.get("EDR_VMRUN")
    if env and os.path.isfile(env):
        return env
    for path in VMRUN_CANDIDATES:
        if os.path.isfile(path):
            return path
    return None


def find_vmx():
    env = os.environ.get("EDR_VMWARE_VMX")
    if env:
        return env
    inventory = os.path.expandvars(
        r"%APPDATA%\VMware\inventory.vmls")
    # Fallback: common lab VMX names.
    home = os.path.expanduser("~")
    candidates = [
        r"D:\Virtual Machines\Windows 10 x64.vmx",
        os.path.join(home, "Documents", "Virtual Machines",
                     "Windows 10 x64", "Windows 10 x64.vmx"),
        os.path.join(home, "Documents", "Virtual Machines",
                     "Windows 10", "Windows 10.vmx"),
        r"D:\VMs\Windows10\Windows10.vmx",
        r"E:\VMs\Windows10\Windows10.vmx",
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    if os.path.isfile(inventory):
        return inventory
    return None


USER = os.environ.get("EDR_VMWARE_USER")
PASS = os.environ.get("EDR_VMWARE_PASS")


def require_credentials():
    """Return (user, password) for the guest account or fail with a clear hint.

    The lab credentials are treated as compromised and must not live in the
    repository; export EDR_VMWARE_USER / EDR_VMWARE_PASS in the host shell.
    """
    missing = [name for name, value in (("EDR_VMWARE_USER", USER),
                                        ("EDR_VMWARE_PASS", PASS)) if not value]
    if missing:
        raise SystemExit(
            "[vmware_ctl] missing environment variable(s): %s. The lab VM "
            "credentials are not stored in this repo; set them before use."
            % ", ".join(missing))
    return USER, PASS


def vmrun(args, timeout=120, text=True):
    exe = find_vmrun()
    if not exe:
        return -1, "", "vmrun.exe not found"
    cmd = [exe] + args
    try:
        p = subprocess.run(cmd, capture_output=True, text=text, timeout=timeout)
        return p.returncode, (p.stdout if text else b""), (p.stderr if text else b"")
    except Exception as e:  # pragma: no cover
        return -1, "", str(e)


def guest_run(vmx, exe, args=None, timeout=180):
    user, password = require_credentials()
    full = ["-T", "ws", "-gu", user, "-gp", password,
            "runProgramInGuest", vmx, "-activeWindow", "-interactive", exe]
    if args:
        full += [str(a) for a in args]
    return vmrun(full, timeout=timeout)


def guest_cmd(vmx, cmdline, timeout=180):
    return guest_run(vmx, r"C:\Windows\System32\cmd.exe",
                     ["/c", cmdline], timeout=timeout)


def guest_copyto(vmx, src, dst):
    user, password = require_credentials()
    return vmrun(["-T", "ws", "-gu", user, "-gp", password,
                  "copyFileFromHostToGuest", vmx, src, dst], timeout=180)


def guest_copyfrom(vmx, src, dst):
    user, password = require_credentials()
    return vmrun(["-T", "ws", "-gu", user, "-gp", password,
                  "copyFileFromGuestToHost", vmx, src, dst], timeout=180)


def list_running():
    return vmrun(["-T", "ws", "list"])


if __name__ == "__main__":
    print("vmrun", find_vmrun())
    print("vmx", find_vmx())
    rc, out, err = list_running()
    print("RC", rc)
    print(out)
    print(err[:500] if err else "")
    if len(sys.argv) > 1 and sys.argv[1] == "whoami":
        vmx = find_vmx()
        if not vmx:
            sys.exit(2)
        rc, out, err = guest_cmd(vmx, "whoami")
        print("whoami RC", rc)
        print(out)
        print(err[:500] if err else "")
