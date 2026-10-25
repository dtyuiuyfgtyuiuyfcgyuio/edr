# EDR Sensor, Audit and Delivery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Track implementation and validation in the evidence directory.

**Goal:** Increase useful native telemetry coverage and expose HTTP reporting failures while preserving the current event, detector and response architecture.

**Architecture:** Extend the existing Security and Sysmon parsers and subscription queries; use existing AUDIT_LOG and TASK_SCHEDULER events and production RuleEngine rules. Add a mutex-consistent Reporter delivery snapshot consumed by HealthHeartbeat. The main agent owns shared fields, rules, CMake, product dispatch and documentation.

**Tech Stack:** C++17, Windows Event Log, WinHTTP, existing xml_util/jsonlite, CMake/Ninja, Node built-in tests. No new runtime dependencies.

**Spec:** The design and acceptance contract below implements the user's request to audit current capabilities, prioritize compatible high-value increments, implement in parallel with GPT-6 Luna agents and perform central integration and acceptance.

## Global Constraints

- Preserve existing dirty work, names, default-disabled features and dry-run response gates. Do not commit or publish unrelated work.
- All subagents use GPT-6 Luna; task complexity determines their reasoning depth. The main agent performs shared integration and final acceptance.
- Reuse existing public components; do not implement another collector framework, XML parser, HTTP stack or detection engine.
- Provider/client metadata is not a verified local process instance. New audit records have no behavior PID, PPID, creation time, process GUID or actor image.
- New rules only log or alert. Configuration or service changes alone do not prove malicious activity.
- Tests precede implementation. Run focused checks, full Release build/CTest, console tests, product selftests, agent configuration and README/whitespace gates.
- Source/config/test hashes and original files are preserved under build-edr-next-20261020-01a1593c; independent agents use private build subdirectories.

## Existing State and Selection

The current tree already contains 10/19 Task Scheduler runtime, CFA, DoH/DNS delivery and 10/20 Security field contracts, privilege correlation, Sysmon deletion and Syslog health work. Those are excluded from this batch. There are no actionable TODO markers in first-party runtime code; gaps were identified from subscriptions, mappings, rule predicates and health consumers.

| Priority | Increment | Evidence and value | Cost/compatibility |
| --- | --- | --- | --- |
| 1 | Reporter delivery outcomes | A running worker can repeatedly fail HTTP delivery while heartbeat reports only started/queue/spool | Small API and heartbeat addition; no transport behavior changes |
| 1 | Sysmon sensor events 4/16/255 | Parser allowlist and subscription omit service/configuration/error records | Extend the existing parser and subscription; reuse AUDIT_LOG |
| 2 | Security task creation/update | 4698/4702 omit task definition and audit subject evidence unavailable in Operational runtime events | Reuse TASK_SCHEDULER and existing name analysis; bounded raw definition |
| 2 | Audit policy/log capacity visibility | 4719 and 1104 are collected but have no standalone production rule; policy details are discarded | Preserve native fields; add precise low-noise observation rules |

Defender 5007 exclusions and PowerShell 4103 remain candidates requiring separate semantic and false-positive investigation. Driver/service live validation requires an enabled administrative token and appropriate environment; offline checks do not stand in for it.

## Review Focus

1. Sysmon service/configuration/error records must not create process-tree nodes or borrow System/Execution PID.
2. Security 4702 must read TaskContentNew; conflicting TaskContent must not overwrite it.
3. Oversized or invalid task content must be explicitly omitted rather than looking complete after truncation.
4. Reporter snapshots during a blocked request must satisfy attempts = succeeded + failed + inProgress; retries count attempts independently.
5. A successful HTTP POST with a failed durable ACK is still a transport success and a worker/spool failure; health must preserve that distinction.

## Task 1: Reporter Delivery Metrics

**Owner:** Luna engineering agent. **Files:** user/reporter.h, user/reporter.cpp, new tests/reporter_metrics_tests.cpp. Main agent owns user/health_heartbeat.cpp and tests/health_snapshot_tests.cpp.

**Interface:** Reporter::DeliveryStats with uint64_t attempts, succeeded, failed, consecutiveFailures, lastAttempt100ns, lastSuccess100ns and bool inProgress; DeliveryStats GetDeliveryStats() const. Times are FILETIME epoch; zero means no observation. Counters accumulate for the Reporter object's lifetime.

- [x] Add deterministic regression cases for blocked send, failure/retry/success, exceptions, restart and concurrent snapshots; record RED.
- [x] Increment attempt before Post/PostFn and record its result under the Reporter mutex. Preserve existing retry, capacity and durable ACK behavior.
- [x] Integrate reporter_* and event_reporter_* heartbeat counters, timestamps and disabled/null behavior; verify GREEN.

## Task 2: Sysmon Sensor Integrity Events

**Owner:** Luna telemetry agent. **Files:** user/sysmon_parser.cpp/.h, new tests/sysmon_sensor_health_tests.cpp. Main agent adds field constants, production rules and CMake target.

**Interface:** AUDIT_LOG with source=sysmon, sysmon_event_id and operation_type SYSMON_SERVICE_STATE_CHANGED / SYSMON_CONFIG_CHANGED / SYSMON_ERROR. Raw fields: sysmon_service_state/version, sysmon_schema_version, sysmon_configuration/configuration_file_hash, sysmon_error_id/description. Event process identity remains unknown.

- [x] Add tests for IDs 4/16/255, missing optional data, spoofed behavior identity and all 16 native subscription flag combinations; record RED.
- [x] Extend allowlist, subscription and mapping using existing xml_util and official Microsoft schema fields.
- [x] Verify production EDR-531/532/533 positive/negative cases and unchanged process tree; record GREEN.

## Task 3: Security Task and Policy Evidence

**Owner:** Luna coverage agent. **Files:** user/security_log_parser.cpp, user/security_log_subscription.h, new tests/security_audit_visibility_tests.cpp. Main agent owns fields, rules and CMake.

**Interface:** 4698/4702 become TASK_SCHEDULER, TASK_REGISTERED/TASK_UPDATED with required task_name, audit subject and logon_id. task_content contains the native TaskContent/TaskContentNew only; at most 32768 UTF-8 bytes. task_content_status is captured, missing, omitted_oversize or invalid_encoding. Optional client/RPC data remains task_client_* metadata. 4719 preserves audit_policy_category_id/subcategory_id/subcategory_guid/changes and subject logon_id.

- [x] Add native fixture, content status, conflicting alias, subject/identity and query regression tests; record RED.
- [x] Extend the existing parser/subscription, preserving subject versus task principal distinctions and raw task definition without executing or reparsing it.
- [x] Verify EDR-529/530 exact new rule matches and reuse existing EDR-032/033 for task registration/update, plus invalid and oversized inputs; record GREEN.

## Task 4: Central Integration and Acceptance

**Owner:** Main agent. **Files:** user/event_bus.h, user/event_bus.cpp if necessary, rules/rules.json, CMakeLists.txt, user/main.cpp, README.md, CODE_WIKI.md and delivery documentation.

- [x] Confirm subscriptions and parser mappings are both wired; no parser-only feature.
- [x] Add production rules 529 policy low/log, 530 log full medium/alert, 531 service low/log, 532 config low/log, 533 sensor error medium/alert. Match source, event ID, operation and type exactly. Reuse existing task rules EDR-032/033 without changing their severity/actions; do not add duplicate task rules.
- [x] Verify events with different task definitions, policy changes or sensor states are not incorrectly removed by semantic deduplication.
- [x] Exercise the product EventBus/dispatcher/RuleEngine path, not just direct parser tests.
- [x] Independently review each agent's diff against the initial source snapshot; correct issues and run covering checks.
- [x] Run final build, full CTest, console, selftest/config/README/whitespace gates and dependency/hash checks. Record permission skips separately.
- [x] Re-audit remaining candidates and document evidence boundaries and follow-up work.

