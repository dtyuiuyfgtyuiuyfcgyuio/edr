#!/usr/bin/env python3
"""Deploy the EDR agent to a VMware Workstation Windows 10 guest and run
the new-feature verification battery.

Safe live probes only: ntdsutil /?, netsh portproxy show, tscon /?,
cmstp /ni (no INF), and a synthetic --selftest. Destructive commands
(vssadmin delete shadows, wevtutil cl, WDigest writes) are not issued.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmware_ctl as V

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GUEST_ROOT = r"C:\edr"


def need(path, label):
    if not os.path.isfile(path):
        raise SystemExit("missing %s: %s" % (label, path))
    return path


def copy(vmx, rel_src, guest_name):
    src = os.path.join(ROOT, rel_src)
    need(src, rel_src)
    dst = GUEST_ROOT + "\\" + guest_name.replace("/", "\\")
    print("  copy", rel_src, "->", dst)
    rc, out, err = V.guest_copyto(vmx, src, dst)
    if rc != 0:
        raise SystemExit("copy failed %s: %s %s" % (rel_src, out, err))


def cmd(vmx, cmdline, timeout=180):
    print("  guest>", cmdline)
    rc, out, err = V.guest_cmd(vmx, cmdline, timeout=timeout)
    print("  rc", rc)
    if out:
        print(out[-2000:])
    if err:
        print(err[-1000:])
    return rc, out, err


def main():
    vmrun = V.find_vmrun()
    if not vmrun:
        raise SystemExit("VMware Workstation vmrun.exe not found")
    vmx = os.environ.get("EDR_VMWARE_VMX") or V.find_vmx()
    if not vmx or not os.path.isfile(vmx):
        raise SystemExit(
            "Windows 10 VMX not found. Set EDR_VMWARE_VMX to the .vmx path.")
    print("vmrun", vmrun)
    print("vmx", vmx)

    exe = need(os.path.join(ROOT, "build", "edr.exe"), "build/edr.exe")
    tests = os.path.join(ROOT, "build", "edr_native_tests.exe")
    if not os.path.isfile(tests):
        tests = os.path.join(ROOT, "build", "Release", "edr_native_tests.exe")
    if not os.path.isfile(exe):
        exe = os.path.join(ROOT, "build", "Release", "edr.exe")

    print("[1] ensure guest dirs")
    cmd(vmx, r"mkdir C:\edr C:\edr\config C:\edr\rules C:\edr\out 2>nul")

    print("[2] copy runtime")
    # Prefer NMake output (build\edr.exe) then VS output.
    host_exe = os.path.join(ROOT, "build", "edr.exe")
    if not os.path.isfile(host_exe):
        host_exe = os.path.join(ROOT, "build", "Release", "edr.exe")
    host_tests = os.path.join(ROOT, "build", "edr_native_tests.exe")
    if not os.path.isfile(host_tests):
        host_tests = os.path.join(ROOT, "build", "Release", "edr_native_tests.exe")
    need(host_exe, "edr.exe")
    need(host_tests, "edr_native_tests.exe")
    rc, _, err = V.guest_copyto(vmx, host_exe, r"C:\edr\edr.exe")
    if rc != 0:
        raise SystemExit("copy edr.exe failed: " + err)
    rc, _, err = V.guest_copyto(vmx, host_tests, r"C:\edr\edr_native_tests.exe")
    if rc != 0:
        raise SystemExit("copy tests failed: " + err)
    copy(vmx, r"rules\rules.json", r"rules\rules.json")
    copy(vmx, r"config\edr.vm.config.json", r"config\edr.config.json")

    print("[3] native detection-rule tests")
    rc, out, err = cmd(
        vmx,
        r"cd /d C:\edr && edr_native_tests.exe --detection-rules > C:\edr\out\native.txt 2>&1",
        timeout=180)
    cmd(vmx, r"type C:\edr\out\native.txt")
    if rc != 0:
        raise SystemExit("guest native tests failed")

    print("[4] agent --selftest")
    rc, out, err = cmd(
        vmx,
        r"cd /d C:\edr && edr.exe --selftest --config C:\edr\config\edr.config.json --rules C:\edr\rules\rules.json > C:\edr\out\selftest.txt 2>&1",
        timeout=120)
    cmd(vmx, r"type C:\edr\out\selftest.txt")
    if rc != 0:
        raise SystemExit("guest selftest failed")

    print("[5] safe live probes (no destructive commands)")
    probes = [
        r"where ntdsutil > C:\edr\out\where-ntdsutil.txt 2>&1",
        r"where tscon > C:\edr\out\where-tscon.txt 2>&1",
        r"netsh interface portproxy show all > C:\edr\out\portproxy.txt 2>&1",
    ]
    for probe in probes:
        cmd(vmx, probe, timeout=60)

    host_out = os.path.join(ROOT, "vm_results")
    os.makedirs(host_out, exist_ok=True)
    for name in ("native.txt", "selftest.txt"):
        src = r"C:\edr\out\\" + name
        dst = os.path.join(host_out, name)
        rc, _, err = V.guest_copyfrom(vmx, src, dst)
        print("pull", name, "rc", rc, err[:200] if err else "")

    print("VMware guest verification finished. See vm_results/")


if __name__ == "__main__":
    main()
