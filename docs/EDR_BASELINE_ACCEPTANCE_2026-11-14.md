# Reliable baseline acceptance procedure (2026-11-14)

This document describes the acceptance contract, not a claim that field tests passed. Task execution results live in `.omo/evidence/20261114-reliability-implementation/`; CI generates an independently verified source/build/test manifest. Preserve all pre-existing workspace edits.

## Source and local automation

Run `scripts/ci_windows.ps1 -BuildDir build-reliability-acceptance-20261114 -IMonitor OFF -DriverVariant ALL` from a shell with the required MSVC/WDK toolchain. CI configures and compiles under UTF-8, rebuilds generated objects, and requires actual Ninja header dependencies. CMake 3.20 remains supported; a corrupt old compiler-detection cache is an explicit failure and needs a new build directory. Do not reuse an old acceptance manifest after changing source.

Required scenarios:

- Startup: first selftest PROCESS_START is observed by the configured process tree; invalid automatic pre-isolation policy fails before response startup.
- EventBus/incident: idle and busy maintenance runs on the consumer; its idle watermark cannot advance past queued evidence. Historical event-time replay is separate from monotonic idle expiry. Bridge merges retain victim identity and publish the survivor only after folding the bridge. Updates, low-count expiry, eviction and shutdown have explicit durable lifecycle records. Earliest stage evidence retains a matching timestamp and rule ID.
- Audit: hash and semantic trust stay separate. Blank physical records and partial tails are rejected; CRLF and a proper final newline remain valid. Native response pairing/checkpoint rules are explicit; console phase executions may interleave by identity. Manifest reads are limited to the captured descriptor range even during concurrent growth.
- Capacity: preserve originals, include archived files and metadata in physical byte accounting, warn at 80%, stop new admission at quota/metadata boundaries, and reserve an admitted response's outcome. Restart must preserve pending identity and request replay protection. Readiness/health must report admission refusal before an action is attempted.
- Response: identity/policy checks precede durable attempt, isolation, snapshot and process action. Rejected or unknown isolation stops later steps. Dry-run performs no isolation. Outcomes remain auditable on early failure.
- Transport: stable spool identity, failure/recovery, slow durable Store without pre-publication POST/acknowledgment, and bounded queue behavior.

Run the standalone tray tests with a .NET 10 SDK:

```powershell
dotnet run --project console/tray/tests/EdrTray.Tests.csproj -c Release
powershell -NoProfile -File console/tray/tests/launcher.test.ps1
```

They cover loopback HTTP/HTTPS, invalid configuration, URL handoff, and refusal to forward credentials through redirects. They do not establish interactive WinForms acceptance or installer integration. The tray is not part of the installer payload.

## Performance evidence

After source freeze, use the same built load executable for all scenarios:

```powershell
powershell -NoProfile -File scripts/measure_edr_load.ps1 `
  -Executable build-reliability-acceptance-20261114/edr_pipeline_load_tests.exe `
  -Scenario all -EvidenceDirectory .omo/evidence/20261114-reliability-implementation/load-candidate
```

Keep the executable SHA-256, source digest, summary JSON, latency CSV and resource samples. The baseline is 1,800 seconds at 100 synthetic events/second; overload and disconnect have separate expectations. This runner measures EventBus → NtlmValidationDetector → RuleEngine → Alerter → Reporter. It excludes live collectors, the complete production detector graph, and real remote delivery. An interrupted or older binary run is preliminary evidence only.

## Dedicated Windows VM acceptance

Use a recoverable dedicated VM and the exact candidate hashes. Before changing state, verify administrative Hyper-V/PowerShell Direct access, an applicable clean checkpoint, signing prerequisites and a tested management/recovery channel.

Required evidence: IPv4/IPv6 isolation and allowed management traffic, transaction rejection/unknown state, EDR crash and guest reboot persistence, automatic isolate/snapshot/termination order, one Sysmon EventRecordID through source/subscription/parser/bus/rule, and installer install/upgrade/repair/uninstall interruption recovery. Full Production acceptance additionally requires four driver variants, Verifier, required signatures and the remote OFF/ON matrix.

If prerequisites or required native integration permissions are missing, record the exact blocker and affected cases. A skipped test is not field acceptance. Production packaging remains blocked until its existing release conditions are independently met.
