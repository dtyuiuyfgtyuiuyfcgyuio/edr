# EDR detection, delivery and hunt history implementation plan

> Execute with GPT-6 Luna workers in the current workspace; the primary agent owns shared integration and acceptance. The user explicitly requested autonomous implementation and parallel work.

**Goal:** Repair demonstrated collection, detection and historical-evidence gaps without duplicating existing capabilities.

**Architecture:** Keep the existing WinEvt -> EventBus -> detector -> RuleEngine pipeline and bounded Node history reader. No new dependency, event ABI, collector, detector or destructive action is needed.

**Constraints:** Preserve pre-existing dirty work. Workers own independent modules; CMake, main, rules, event fields, README and CODE_WIKI remain centrally owned. No commits, push or live environment changes are needed for this batch.

## Discovery and priorities

1. P1 Sysmon pull subscription: resetting the signal before draining and treating ERROR_TIMEOUT as completion can strand pending records. Exercise the production collector with intercepted source APIs; distinguish this deterministic defect from the unproven cause of an earlier VM observation. Use the documented WinEvt contract rather than another collector implementation.
2. P1 detection correctness: PortScanDetector retains an entire destination until idle, so its advertised sliding window can count expired ports and permanently suppress a later scan. PowerShellDownloadExecuteDetector groups reused parent PIDs without using available parent process identity.
3. P2 persisted hunt history: externally supplied JSON fields pass through to the API; a tail window starting exactly at a record boundary drops a valid record. Short or unstable reads must fail explicitly.

Sysmon 15/24 source expansion was considered but ranks below repairing delivery of already supported telemetry. New detectors duplicating existing coverage are excluded. Live driver/Verifier and Sysmon source acceptance need a separate environment operation; local fakes do not establish live collection.

## Owned tasks and validation

- [x] telemetry worker: `user/collector_sysmon.cpp`, `tests/sysmon_collector_pull_tests.cpp`; RED/GREEN for timeout then data, normal batching/drain, terminal failures, bounded stop and health counters. Reuse `CollectorHealthSnapshot::counters`. Added reset-race/restart regressions after independent review; nine scenarios pass.
- [x] detection worker: `user/port_scan_detector.*`, `user/powershell_download_execute_detector.*`, their tests and a dedicated test main; RED/GREEN for sliding expiry, duplicate refresh, late observations, rearming and distinct parent identities. Exercise production EDR-294/300.
- [x] console worker: `console/retro_hunt_history.js` and dedicated tests; RED/GREEN for summary projection, malformed types, complete-line boundaries, truncation/replacement and explicit I/O failures. Seventeen focused tests pass.
- [x] primary: add focused CTest targets, independently review all diffs, extend integration tests where needed, build Release with MSVC 14.44/SDK 22621/UTF-8 in a dedicated tree, run full CTest and console/MCP/product gates. Final CTest 97 pass/1 privilege skip/0 fail; console 300 pass/1 integration-environment skip/0 fail.
- [x] primary: update README/CODE_WIKI and a delivery record with exact current results, run README sync and whitespace checks, record source stability and residual environment boundaries.

## Evidence and review focus

Evidence root: `.omo/evidence/edr-next-20261025/`; workers use their own directories. Existing executable baseline: 95 CTests, 94 passed, one privilege skip after unrestricted execution; restricted-token failures are retained separately. Check timeout does not busy-spin; all received WinEvt handles close; per-port state remains bounded; parent identities remain provider/endpoint scoped; history never returns unvalidated arbitrary fields or a falsely complete changed snapshot.
