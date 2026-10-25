# EDR Kernel Driver — VM Deploy Package

Signed `edrdrv.sys` (minifilter + WFP "all" variant) plus the INF, test-signing
certificate, and an elevated install/load/verify script. Built and signed on the
host; ready to load in the VM **once an interactive ADMIN session exists**.

## Why this package exists
The prior VM test pass (`driver_protocol_tests`) only exercised user-mode
protocol/policy code — it never loaded the kernel driver. Loading `edrdrv.sys`
requires:
  1. An **interactive logon** in the VM (VirtualBox `guestcontrol run` cannot
     spawn processes in a headless VM with no logged-in user).
  2. **Administrator** rights — the device object is SDDL-restricted to
     `LocalSystem` + `Builtin Admins` (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`), and
     `pnputil`/`sc start` of a kernel driver need elevation.
  3. Windows **test-signing** mode ON (persisted via `bcdedit`).

## Files
- `edrdrv.sys`        — signed driver (45,056 B image + Authenticode sig)
- `edrdrv.inf`        — installs the `edrdrv` kernel service (demand start, FltMgr dep)
- `edr_test_signing.cer` — self-signed test root (install into Trusted Root CAs)
- `install_load_verify.ps1` — elevated deploy + smoke test (run AS ADMIN)

## Deploy (manual, in the VM, as Administrator)
```powershell
cd C:\Users\<VM-user>\edrvm\driver      # or wherever the package landed
.\install_load_verify.ps1
# If test-signing was previously OFF, reboot, then re-run (steps 4-6).
```

## Deploy (automated, from host)
From the host, once the VM has an interactive admin session:
```bash
python3 scripts/deploy_driver_vm.py     # starts HTTP server + polls guest session,
                                         # fetches package in-guest, runs script elevated
```
The in-guest fetch uses `http://10.0.2.2:8765/driver/` (VirtualBox NAT gateway).

## Verification
- `sc query edrdrv` → STATE should be `RUNNING` (4).
- `edr_driver_protocol_tests.exe` (already in `vm_package\`) → `ALL PASS`
  (protocol sanity; runs without the driver).
- Kernel event capture: once loaded, process/registry/file events flow into the
  driver's ring buffer and are retrievable by the user-mode collector over the
  secured device object (admin only).
