import subprocess, time
VBX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
USER = "vboxuser"
PASS = "111"

def run(args):
    p = subprocess.run([VBX] + args, capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout, p.stderr

print("=== guestcontrol start (session 0) ver > probe ===")
rc, out, err = run(["guestcontrol", "111", "start", "--username", USER, "--password", PASS,
                    "--exe", r"C:\Windows\System32\cmd.exe", "--",
                    "/c", r"ver > C:\Users\vboxuser\startprobe.txt 2>&1"])
print("RC", rc)
print("OUT", out.strip())
print("ERR", err.strip()[:300])
time.sleep(4)

print("\n=== copyfrom startprobe.txt ===")
rc, out, err = run(["guestcontrol", "111", "copyfrom", "--username", USER, "--password", PASS,
                    r"C:\Users\vboxuser\startprobe.txt", r"C:\Users\111\edr\vm_startprobe.txt"])
print("RC", rc)
print("OUT", out.strip())
print("ERR", err.strip()[:300])
try:
    print("CONTENT:", open(r"C:\Users\111\edr\vm_startprobe.txt", "rb").read())
except Exception as e:
    print("read err", e)
