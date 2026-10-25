"""vm_probe.py - probe the guest session through a marker file.

The guest TEMP directory is queried at runtime: the account may not be the
default vboxuser and its profile may be redirected, so the path is never
assembled from the user name. The probe file is written inside the guest,
copied back and read on the host. Credentials come from EDR_VM_USER /
EDR_VM_PASS (see vm_ctl) and are never printed.
"""
import sys
import tempfile
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vm_ctl as V

CMD = r"C:\Windows\System32\cmd.exe"


def parse_guest_temp(stdout):
    """Extract exactly one absolute TEMP path from the guest command output."""
    values = []
    for line in (stdout or "").splitlines():
        line = line.strip()
        if line.startswith("TEMP="):
            values.append(line[len("TEMP="):].strip())
    if len(values) != 1:
        raise ValueError(
            "guest TEMP could not be determined (%d TEMP entries found)"
            % len(values))
    temp = values[0]
    if "%" in temp:
        raise ValueError(
            "guest TEMP still contains an unexpanded variable reference")
    if (len(temp) < 3 or not temp[0].isalpha() or temp[1] != ":"
            or temp[2] != "\\"):
        raise ValueError("guest TEMP is not an absolute path")
    if any(ch in temp for ch in '"<>|?*'):
        raise ValueError(
            "guest TEMP contains characters unsafe for the guest command line")
    return temp


def query_guest_temp(user, password):
    """Ask the guest shell for its TEMP directory (run + --wait-stdout)."""
    cmd = ["guestcontrol", V.VM, "run", "--username", user,
           "--password", password, "--wait-stdout", "--exe", CMD, "--",
           "/d", "/v:off", "/c", "set TEMP"]
    rc, out, err = V.vbx(cmd, timeout=90)
    if rc != 0:
        raise RuntimeError(
            "guest TEMP query failed (rc=%d); child output suppressed to "
            "avoid leaking credentials" % rc)
    return parse_guest_temp(out)


def write_probe(user, password, destination, marker):
    """Write the marker file inside the guest (start, asynchronous)."""
    cmd = ["guestcontrol", V.VM, "start", "--username", user,
           "--password", password, "--exe", CMD, "--",
           "/d", "/v:off", "/c", '> "%s" echo %s' % (destination, marker)]
    rc, out, err = V.vbx(cmd, timeout=90)
    if rc != 0:
        raise RuntimeError(
            "guest probe write failed (rc=%d); child output suppressed to "
            "avoid leaking credentials" % rc)


def main():
    user, password = V.require_credentials()
    guest_temp = query_guest_temp(user, password)
    token = uuid.uuid4().hex
    filename = "probe-%s.txt" % token
    marker = "PROBE_OK:%s" % token
    destination = guest_temp + "\\" + filename
    print(">>> guest TEMP = %s" % guest_temp)

    print("=== guestcontrol start (async) probe ===")
    write_probe(user, password, destination, marker)
    time.sleep(3)

    print("=== copyfrom %s ===" % filename)
    with tempfile.TemporaryDirectory(prefix="edr-vm-probe-") as host_temp:
        local_path = str(Path(host_temp) / filename)
        rc, out, err = V.guest_copyfrom(destination, local_path)
        if rc != 0:
            raise RuntimeError(
                "copyfrom failed (rc=%d); child output suppressed to avoid "
                "leaking credentials" % rc)

        with open(local_path, encoding="ascii") as fh:
            content = fh.read()
        if content != marker + "\n":
            raise RuntimeError(
                "guest probe marker mismatch; copied data is not from this run")
        print("PROBE CONTENT:", content.rstrip("\n"))


if __name__ == "__main__":
    main()
