# Raw disk read evidence and detection-state integrity

**Goal:** Add Sysmon 9 evidence through the existing event pipeline and correct demonstrated parser/state defects.

**Architecture:** Reuse WinEvt subscription, Sysmon parser, AUDIT_LOG, EventBus, production RuleEngine and JSONL Alerter. Device is a target device, never a named file read. Existing collector switches and response gates remain the authority. No new dependency or driver ABI is needed; Windows native APIs and existing components implement these contracts.

**Method:** User explicitly requests autonomous parallel implementation. Preserve the dirty checkout; use a separate Release output directory because a clean worktree would omit the accepted prior functionality. GPT-6 Luna workers own disjoint modules; main owns shared integration and documentation.

## Tasks

- [x] Inspect repository instructions, current dirty files, recent completion records, feature inventory, TODOs and existing test wiring.
- [x] Sysmon worker: demonstrate duplicate-field conflict regression; apply a common conflict check retaining exact duplicates. Add native RawAccessRead 9 subscription and mapping with strict source, PID, Image, Device and optional GUID contracts.
- [x] Runtime worker: reproduce stale process-stop deletion of newer AttackChainDetector state; preserve newer state while retaining normal retirement and instance isolation.
- [x] Console worker: investigate an isolated evidence/query integrity gap, patch only a reproducible problem, run console and MCP regression.
- [x] Main: register standalone parser and native XML-to-EventBus-to-production-rule tests; add EDR-544 low/log T1006 evidence and product selftest behind enable_sysmon.
- [x] Main: validate all sixteen subscription combinations with WinEvt, negative rule predicates, downstream ancestry/semantic boundaries and product enable/disable profiles.
- [x] Reassess adjacent issues after first delivery; implement demonstrated related gaps with regression evidence.
- [x] Independent code review, Release build/full CTest, console/MCP, role configuration, README sync, whitespace and final source boundary verification.
- [x] Update README/CODE_WIKI and delivery evidence with permission skips and remaining live validation boundaries.

Acceptance: final Release build exit 0; full CTest 92 passed / one permission skip / zero failures (93 total); console 252/252 and MCP 29/29. Detailed evidence and live-source/VM privilege boundaries: `docs/EDR_RAW_READ_INTEGRITY_2026-10-25.md`.

## Review focus

Conflicting fields never select a process identity. Provider execution PID never becomes actor PID. Raw disk reads are observations and never prove a specific file/credential extraction. No new process ancestry is created from these observations. An older stop cannot delete newer instance evidence. Query expansion must remain valid at all four optional selector combinations. Tests use source-native XML and production rules, not fabricated enriched fields alone.

## Reference

Microsoft Sysmon documentation: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
Microsoft provider manifest: https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml
