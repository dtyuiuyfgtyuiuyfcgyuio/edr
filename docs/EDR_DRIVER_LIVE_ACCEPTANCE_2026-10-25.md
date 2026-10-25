# Driver build and live acceptance — 2026-10-25

## Findings and implementation

- Added `/INTEGRITYCHECK` to the CMake driver link options and `driver/edr_driver_build.ps1`. The resulting four images report `DLLCharacteristics 0x1E0` with **Check integrity**.
- Added bounded startup-stage diagnostics to DriverEntry. Failures retain their original NTSTATUS and are recorded through the I/O error log and service-key DWORD values `EdrLastStartupStage` / `EdrLastStartupStatus`; diagnostic write failure does not replace the initialization result. Stage 12/status 0 represents successful publication.
- Fixed the registry callback call to pass `(Callback, Altitude, DriverObject, Context, Cookie, Reserved)`. The previous call passed a null DriverObject and placed the cookie address in Context.

## Build and signature evidence

All four current-source variants built successfully with MSVC 14.44, Windows SDK 10.0.22621.0, and WDK 10.0.26100.0. The host test certificate signed the staged images. Their local Authenticode status is `UnknownError`; importing its public certificate into guest Root and TrustedPublisher stores returned `ERROR_ACCESS_DENIED`. These are test-signed artifacts, not production-trusted drivers.

| Variant | Unsigned SHA-256 | Signed SHA-256 | Integrity flag |
| --- | --- | --- | --- |
| none | `7BDBD2810D2074A73B8F94A89F2B094618D7F2B6B97CB1060B7321DE9597E4DC` | `9DEE86ADE9A33D2B20839D806F8256BCA0C406F12BF08E3EF6BA38ABED85DA86` | present |
| minifilter | `FC16C8974FF63D43025CB261214ECF88BFE4DCD3E36E6DCDE46E6A8D52BFA9ED` | `7D319A7BF902BBA99959DFDD86CC5AAD38E302B831A2E6210017AAA2009A61F7` | present |
| wfp | `E4FB5A115098B7287CDF3EA9298C8E37A2129DF36DE55996EFD8BA3B1D1243BB` | `25552280FB561AFE6507AD657C73511ED5E6D48B7876EE377CA315C26EB46AFC` | present |
| all | `42C558DC1AF4B743077027A2DD21651B0EDA548EF8D88B7A75DD83472801C86A` | `D412707208050F5834B4BD74EBEB3A010B1EC0D663EF4A5FC1905AA392C406B1` | present |

The live `none` image loaded in `sandbox-w11`; SCM reported RUNNING and the stage values were 12/0. A read-only probe was assigned to verify event delivery and then stop the driver. Other feature variants were built and signed but not live-loaded in this acceptance pass.

## Sysmon result

Sysmon 15.22 accepted the schema 4.91 config containing an include rule for `raw_read.exe`. Independent Event Log queries found EventID 9 / Version 2 for PID 10880, image `raw_read.exe`, device `\Device\HarddiskVolume3`. This proves that the source generated and retained the native event. In the corresponding 15-second production collector probe, `events_pushed`, EventID 9 count, and EDR-544 alert count were all zero; render, parse, source, and queue errors were also zero. This leaves a live `EvtSubscribe` / event-signal / `EvtNext` delivery gap to isolate. The native parser and rule path are not implicated by the available counters, and the end-to-end collector requirement remains open.

## Environment limits and restoration

The guest has Bitdefender Endpoint Security Tools installed; no security product or policy was disabled. The guest initially denied certificate-store imports. Driver Verifier configuration returned exit code 2 and a reboot-required message; record that as configuration only, not as verified execution until a read-only probe reports the active state. The guest was initially configured with Secure Boot enabled; the test boot used Secure Boot off and TESTSIGNING on.

The host had insufficient free memory to start the VM at its configured 4 GiB startup allocation while another 4 GiB VM was running. Startup memory was temporarily reduced to 2 GiB; the original value is recorded in `.omo/evidence/edr-live-20261025/memory-before-live-retry.json`. The task-created checkpoint `edr-acceptance-20261025-090957` was restored, returning the VM to Off with 4 GiB startup memory and Secure Boot On. Both task-created checkpoints were then removed; the user's original `baseline` checkpoint remains. Host restoration evidence is `.omo/evidence/edr-live-20261025/host-restoration-verified.json`. Guest TESTSIGNING and Driver Verifier were restored from the checkpoint state; no post-restore guest boot query was made because PowerShell Direct began timing out during the final probe attempts.

## Evidence directory

Detailed host and guest evidence is in `.omo/evidence/edr-live-20261025/`, including the original stage-5 failure, corrected image hashes, build and signing outputs, independent EventID 9 XML, VM memory before/after records, and stage-12 load evidence. Probe executables and results are in `.omo/evidence/edr-live-20261025-probes/`. These local evidence directories are intentionally ignored by Git.

## Follow-up priorities

1. Instrument and exercise the exact production Sysmon query subscription path in the guest, recording subscription callback/signal, each `EvtNext` result/error, and rendered record IDs.
2. Re-run Driver Verifier after configuration activation and exercise normal open/close/start/stop sequences for `none`; separately validate minifilter/WFP behavior with feature-specific probes.
3. Harden exceptional `CmUnRegisterCallback` failure handling so queue destruction cannot race a still-registered callback.
4. Validate production catalog trust and Secure Boot behavior with the intended release signing chain.
