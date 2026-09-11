import sys, time
sys.path.insert(0, r"C:\Users\111\edr\scripts")
import vm_ctl as V

print("=== try guestcontrol start (async) ===")
cmd = r"C:\Windows\System32\cmd.exe"
args = ["/c", "echo PROBE_OK > C:\\Users\\vboxuser\\probe.txt"]
rc, out, err = V.vbx(["guestcontrol", "111", "start", "--username", V.USER,
                      "--password", V.PASS, "--exe", cmd, "--"] + args)
print("RC", rc); print(repr(out)); print("ERR", err[:300])

time.sleep(3)

print("\n=== copyfrom probe.txt ===")
rc, out, err = V.guest_copyfrom(r"C:\Users\vboxuser\probe.txt",
                                r"C:\Users\111\edr\vm_probe.txt")
print("RC", rc); print(repr(out)); print("ERR", err[:300])
try:
    print("PROBE CONTENT:", open(r"C:\Users\111\edr\vm_probe.txt").read())
except Exception as e:
    print("read err", e)
