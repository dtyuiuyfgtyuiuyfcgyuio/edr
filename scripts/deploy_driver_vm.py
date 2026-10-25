#!/usr/bin/env python3
"""
deploy_driver_vm.py - wait for an interactive admin session in VM '111', then
push the signed EDR driver package and run the elevated install/verify script.

Run from the host. Polls guestcontrol readiness; when a session appears it:
  1. checks whether the logged-in user is an administrator,
  2. copies the 4 package files into the guest,
  3. runs install_load_verify.ps1 elevated (best-effort; depends on UAC state),
  4. writes vm_results/driver_deploy_log.txt.

Exits with a clear message if no session appears within the timeout, or if the
user lacks admin rights (kernel drivers cannot be loaded without elevation).
"""
import sys, os, time, datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import vm_ctl as V

PKG = r"C:\Users\111\edr\deploy\vm_package\driver"
GUEST_USER = os.environ.get("EDR_VM_USER")
if not GUEST_USER:
    raise SystemExit("EDR_VM_USER is not set. The guest profile path follows the "
                     "test VM login name; credentials are not stored in this repo.")
GUEST_DIR = "C:\\Users\\" + GUEST_USER + "\\edrvm\\driver"
FILES = ["edrdrv.sys", "edrdrv.inf", "edr_test_signing.cer", "install_load_verify.ps1"]
LOG = r"C:\Users\111\edr\vm_results\driver_deploy_log.txt"
TIMEOUT = 60 * 60  # seconds
POLL = 10

def log(msg):
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")

def session_ready():
    rc, out, err = V.guest_cmd("echo READY_PROBE")
    return rc == 0 and "READY_PROBE" in out

def is_admin_session():
    rc, out, err = V.guest_cmd("whoami /groups")
    if rc != 0:
        return None  # unknown
    return "S-1-5-32-544" in out  # BUILTIN\Administrators

def main():
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    log("=== deploy_driver_vm started (timeout %ds) ===" % TIMEOUT)
    deadline = time.time() + TIMEOUT
    ready = False
    while time.time() < deadline:
        if session_ready():
            ready = True
            break
        time.sleep(POLL)
    if not ready:
        log("TIMEOUT: no interactive VM session appeared. Cannot deploy.")
        log("Action: log into VM '111' (VRDE :3389 or VirtualBox console) as an "
            "administrator, then re-run this script.")
        return

    log("session ready.")
    admin = is_admin_session()
    log("admin session: %s" % ({True: "yes", False: "no", None: "unknown"}[admin]))
    if admin is False:
        log("User is NOT an administrator -> kernel driver cannot be loaded.")
        log("Log in as an admin account (or disable UAC) and re-run.")
        return

    # copy package
    for fn in FILES:
        src = os.path.join(PKG, fn)
        dst = GUEST_DIR + "\\" + fn
        rc, out, err = V.guest_copyto(src, dst)
        log("copyto %s -> rc=%d %s" % (fn, rc, (err[:120] if rc else "ok")))
        if rc != 0:
            log("copyto failed; aborting deploy.")
            return

    # run elevated script
    log("running install_load_verify.ps1 ...")
    rc, out, err = V.guest_run(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ["-ExecutionPolicy", "Bypass", "-File", GUEST_DIR + "\\install_load_verify.ps1"])
    log("script rc=%d" % rc)
    for ln in (out + "\n" + err).splitlines():
        if ln.strip():
            log("  " + ln.strip()[:200])
    log("=== deploy_driver_vm finished ===")

if __name__ == "__main__":
    main()
