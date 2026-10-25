# EDR Pending Integration Implementation Plan

> **For agentic workers:** Use superpowers:subagent-driven-development. Existing execution authorization is to continue implementation through validation without another planning approval.

**Goal:** Finish the interrupted NTLM 4776 implementation and integrate the existing IOC sweep and read-only triage increments without repeating the completed TLS/VM work.

**Architecture:** Keep native XML parsing separate from a bounded event enricher. The main agent owns shared configuration, subscription, dispatch, production rules, build targets and documentation. IOC sweep is an explicit one-shot CLI; triage uses the existing authenticated response pipe.

**Tech Stack:** C++17, Windows WinEvt/BCrypt, existing jsonlite/EventBus/RuleEngine, CMake/CTest, Node.js.

**Spec:** User-approved NTLM acceptance conditions in chat 01a1638f-5799-7053-a23b-9433381917c9, turn 01a16d53-fd05-7411-81a3-9d7a98319069; existing ioc_sweep.h and response_triage.h contracts.

## Global Constraints

- Preserve the dirty working tree. No broad staging, commits or publication.
- Subagents use GPT 6 Luna. Shared files have one writer, the main agent.
- NTLM: 60 seconds, 12 failures, 5 accounts; success follow-up 120 seconds; source cooldown 300 seconds; 1024 source states and 8192 retained failures.
- Native 4776 identifies credential validation, with no inferred IP, process identity or completed logon.
- Default disabled. New rules only alert. No real response actions.
- Reuse platform cryptography and existing parsing/dispatch/audit facilities; expose errors explicitly.
- VM target is sandbox-w11; record actual privilege/environment blockers separately from offline validation.

## Review Focus

- Duplicate records, out-of-order source timestamps and log-generation boundaries must not create false aggregation.
- Different endpoints and workstations must remain separate even for identical usernames.
- Time endpoints, eviction and capacity counters must match the accepted windows.
- File scanning must not follow reparse/device paths accidentally or report an incomplete scan as complete.
- Read-only triage must preserve audit replay and destructive-action pending state.

## Tasks

- [x] Parser owner: run existing security_ntlm_validation_tests against the old parser (RED), implement strict Version 0 native field contract, rerun (GREEN).
- [x] Detector owner: create standalone regression tests for thresholds/time/source identity/dedup/capacity; implement NtlmValidationDetector with Enrich/Inspects and observable bounded state.
- [x] IOC owner: audit existing sweep, replace handwritten SHA-256 with BCrypt, fix concrete file/CLI error cases and rerun standalone tests.
- [x] Main: register parser/detector/IOC/triage CMake targets, add 4776 subscription, configuration, dispatch and alert-only production rules; wire explicit IOC CLI.
- [x] Main: add native XML through EventBus/RuleEngine delivery tests and production selftest cases; verify all feature toggles and unchanged existing rules.
- [x] Main: build isolated Release tree with MSVC 14.44/SDK 22621; run targeted tests then complete CTest, console/MCP, README/agent/whitespace gates.
- [x] Independent Luna reviewer: inspect changed increment against spec, resolve findings, verify final source snapshot and document actual results plus environmental limits.

No checkpoint creation, VM rollback, service/driver installation or policy mutation is necessary for offline gates. Live VM checks depend on available privileges and existing sandbox access.
