# EDR evidence coverage implementation plan

> For agentic workers: use superpowers:subagent-driven-development, one owned task per worker, central shared-file integration and final verification.

**Goal:** Improve existing native coverage and LSASS monitoring accuracy while preserving current behavior and testability.

**Architecture:** Extend current Sysmon/Defender parsers and credential collector. Reuse Windows APIs, PHNT layout, current EventBus/RuleEngine and test targets; parent identity comes from lifecycle evidence.

**Spec:** `docs/superpowers/specs/2026-10-21-edr-evidence-coverage-design.md`.

## Constraints and review focus

- Preserve initial 215 dirty paths and all unrelated edits. Work in the current checkout because it contains the preceding integrated features; all build artifacts are isolated in build-edr-value-20261021 and scoped worker build directories.
- All child agents use GPT-6 Luna and choose analysis depth for their risks. The main agent owns shared integration, corrections and acceptance. No additional approval, push or commit is part of this task.
- Inspect genuine native fields and source licensing; do not infer behavior from provider PID or policy blocks. Reject incomplete snapshots rather than consume partial or old state.
- Exercise PID/handle width, reuse, unknown creation time, access changes, monotonic expiry, capacity, malformed native lengths, field conflicts and regex/path false positives.
- Prove parser-to-rule and actual product dispatch; standalone parser tests alone do not establish runtime delivery. Do not turn live-source permissions into test passes.

## Tasks

- [x] Baseline: snapshot initial files/diff, configure fresh MSVC/Ninja/SDK22621 Release with EDR_IMONITOR=OFF; run full CTest and console (69 pass, 1 permission skip; console203/203).
- [x] Sysmon worker: own user/sysmon_parser.cpp, optional .h and tests/sysmon_executable_tests.cpp. Test RED, implement native 27/28/29 contract, verify all subscription combinations. Shared operations: SYSMON_FILE_BLOCK_EXECUTABLE, SYSMON_FILE_BLOCK_SHREDDING, SYSMON_FILE_EXECUTABLE_DETECTED. EDR-534/535 only for 27/28.
- [x] LSASS worker: own user/collector_lsass_sam.cpp/.h, user/lsass_handle_state.h, tests/lsass_sam_state_tests.cpp. Add full-width snapshot parser, bounded query/instance-aware state, retained-handle attribution and truthful observations; standalone tests plus compile/link in product. Preserve dedup window anchored to actual emission.
- [x] Defender worker: own user/defender_parser.cpp, optional .h and tests/defender_exclusion_tests.cpp. Test native 5007/PID contract and exact anchored path classification; no add/remove guess. Fields defender_exclusion_kind, defender_exclusion_entry, defender_exclusion_registry_key. EDR-536 is an observational alert, not response authorization.
- [x] Main: tests/process_tree_observation_tests.cpp RED/GREEN, minimal user/process_tree_builder.cpp lifecycle-only observation. Central fields/CMake/rules and actual production selftest input integration; access-type publication preserves five submitted observations and prevents false READ enrichment. PROCESS_READ consumer behavior is unchanged.
- [x] Review worker changes, exchange independent scoped reviews, correct findings centrally or return to owner. Update README/CODE_WIKI and stage evidence document.
- [x] Run complete central gates, product matrix, source stability and unchanged-unowned-file check; report exact tested scope and remaining real environment boundaries.

Ruling: user-authorized implementation continues through review corrections without new approval. Native schema is obtained from Microsoft-signed Sysmon's read-only schema output, because the public SysmonCommon 4.90 manifest lacks IDs27-29. No Sysmon installation/configuration is performed. Ranges are used only for the added 27..29 selector so existing query tests and switches retain their original selectors.

Review corrections: conflicting 5007 duplicate values reproduced as four failures and fixed with a shared opt-in XML conflict validator. The LSASS worker corrected minimal-rights handle comparison, process object-type filtering and missing production sampler tests. Final cross-module review corrected the source event to PROCESS_ACCESS with shared permission normalization, and real consumers verify that handle observations do not produce completed reads. No live LSASS collector is used for tests.

Final acceptance: Release build and incremental verification exit0; CTest76 pass/1 permission skip/0 fail; console203/203; production matrix6/6; agent38/38 and9/9. No unresolved actionable review findings. Final source hash details and environment boundaries are in the stage acceptance record.
