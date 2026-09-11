import subprocess, time, sys
VBX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

def vbx(args, timeout=60):
    p = subprocess.run([VBX] + args, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr

def session_active():
    p = subprocess.run([VBX, "showvminfo", "111", "--machinereadable"],
                       capture_output=True, text=True, timeout=40)
    di = ""
    for line in p.stdout.splitlines():
        if "Desktop Integration" in line:
            di = line
    # active when integration level >= 90 (1=idle,50=inactive,100=active)
    try:
        lvl = int(di.split(",")[0].split("=")[1])
    except Exception:
        lvl = -1
    return lvl

# Ctrl+Alt+Del (make then break)
cad = ["1d", "38", "53", "d3", "b8", "9d"]
print(">>> sending Ctrl+Alt+Del")
rc, out, err = vbx(["controlvm", "111", "keyboardputscancode"] + cad)
print("rc", rc, err.strip()[:120])
time.sleep(3)

# type "111"
for _ in range(3):
    vbx(["controlvm", "111", "keyboardputscancode", "02", "82"])
    time.sleep(0.3)
time.sleep(1)
# Enter
vbx(["controlvm", "111", "keyboardputscancode", "1c", "9c"])
print(">>> typed 111 + Enter, waiting for session...")

for i in range(10):
    lvl = session_active()
    print(f"  t+{i*3}s integration level = {lvl}")
    if lvl >= 90:
        print(">>> SESSION ACTIVE")
        sys.exit(0)
    time.sleep(3)
print(">>> session did not activate (level stayed low)")
