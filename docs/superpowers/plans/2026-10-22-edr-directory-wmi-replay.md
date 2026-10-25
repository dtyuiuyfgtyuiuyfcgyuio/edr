# Directory/WMI evidence and replay diagnostics implementation plan

> For agentic workers: use superpowers:subagent-driven-development; the user
> explicitly selected autonomous parallel GPT-6 Luna workers and main integration.

**Goal:** Extend native detection evidence and make replay failure health truthful.

**Architecture:** Extend existing parsers and DcsyncDetector; retain existing
collectors, event types, configuration and response gates. Main owns shared files.

**Tech Stack:** C++17, WinEvt, MSVC14.44, SDK10.0.22621.0, Ninja, Node.js.

**Spec:** docs/superpowers/specs/2026-10-22-edr-directory-wmi-replay-design.md

## Global constraints

- Preserve the dirty checkout and all unrelated edits; do not commit or publish.
- All new workers use GPT-6 Luna; main reviews, integrates and verifies.
- No new collector/framework/configuration section; reuse existing components.
- Added production rules are medium/alert only; no real response or audit-policy changes.
- Follow native field contracts; provider PID never becomes a response target.
- Isolate build output; use EDR_IMONITOR=OFF and chcp65001 before MSVC/Ninja.

## Review focus

- Conflicting native data or misleading similarly named process fields must not become identity.
- Near-match GUIDs, malformed masks and unknown audit outcomes must not generate replication alerts.
- Deleted or unknown WMI operations must not be promoted to Created bindings or executed payloads.
- Every Sysmon switch combination and the expanded Security query must satisfy native XPath limits.
- Transient checkpoint I/O/API failures must stop replay and preserve the original file.

## Tasks and ownership

- [x] Discovery: initial source copies/hashes/diff, current architecture, TODOs,
  latest handoff, fresh build configuration, plugin sources and independent audits.
- [x] WMI owner: user/sysmon_parser.cpp and tests/sysmon_wmi_subscription_tests.cpp.
  RED: unsupported IDs and query omission. GREEN: native19/20/21 parsing,
  lifecycle fields, conflict/missing negatives, no identity, 16 native query combinations.
- [x] DCSync owner: user/dcsync_detector.cpp/.h and tests/dcsync_audit_tests.cpp.
  RED: native audit never enriches. GREEN: exact rights/mask/source/subject/outcome
  matching, separate observational fields, legacy command/script regression.
- [x] Bookmark owner: user/event_log_bookmark.cpp/.h and tests/event_log_bookmark_tests.cpp.
  RED: valid checkpoint runtime failure reported Corrupt. GREEN: typed classification,
  file preservation, inaccessible/shared file and WinEvt exceptions/resources, old suite.
- [x] Main: event_bus.h constants; Security4662 parser/subscription and dedicated
  parser/delivery/rule tests; CMake targets and production rules537/538; product selftest.
- [x] Main: scoped independent reviews and corrections, final acceptance, README/CODE_WIKI
  and stage evidence record with tested scope and remaining deployment boundaries.

Ruling: continue in the current feature checkout with a source snapshot and
independent build trees. A new Git worktree would omit the authorized dirty
implementation used as this phase's baseline. Existing explicit execution
authorization covers reversible implementation and review corrections.

Interface review: WMI and DCSync owners consume public constants from main;
neither edits them. Security parser produces the exact audit fields DCSync
consumes. Rules consume only new observational fields. Bookmark changes have
no detection dependency. Main serially owns CMake/rules/selftest/docs to avoid
parallel conflicts. The three worker implementation paths are disjoint.

Acceptance: Release integration and incremental builds exit0; full CTest has
79 passed, one privilege skip, zero failures; console203/203 and product8/8.
Independent scoped and final reviews have no unresolved actionable findings.
The initial-to-final changed-path manifest and final stable product-source
hashes are in build-edr-value-20261022. Details and live-source limits are in
docs/EDR_DIRECTORY_WMI_REPLAY_2026-10-22.md.
