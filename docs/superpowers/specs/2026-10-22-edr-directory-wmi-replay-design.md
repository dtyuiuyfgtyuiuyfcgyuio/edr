# Directory access, WMI lifecycle, and replay diagnostics

Date: 2026-10-22 (Asia/Shanghai).

The user authorizes autonomous extension, parallel GPT-6 Luna implementation,
central integration and acceptance. The existing dirty checkout is the input;
no stash, reset, branch migration, commit or publication is needed.

## Discovery and priorities

The 10/21 delivery already implements Sysmon 27..29, Defender exclusions,
LSASS handle evidence, process-tree observation constraints, and their tests.
Earlier deliveries already cover DNS delivery, CFA, task runtime, sensor health,
HTTP delivery metrics, polling collector health, and console query streaming.

1. Native Security 4662 replication-right access: high security value, existing
   Security collector and DcsyncDetector, no process attribution required.
2. Sysmon 19..21 WMI subscription lifecycle: high persistence visibility value,
   existing Sysmon and WMI event route, low implementation cost.
3. Bookmark failure classification: preserve fail-closed replay while making
   unavailable APIs/files distinguishable from corrupted checkpoints.

Adding new collectors/frameworks would duplicate architecture. Adding generic
command-line heuristics has less value than these independently verifiable
native sources. Dependency reuse is the existing WinEvt/XML/STL infrastructure
and SigmaHQ's replication-right and WMI binding selection, rather than another
rule engine or npm dependency.

## Contracts

Security 4662 uses AUDIT_LOG, operation_type=DIRECTORY_OBJECT_ACCESS, existing
subject/logon/object/access fields and raw directory_access_properties. Native
OperationType is retained as directory_access_operation. System audit keyword
bits produce directory_access_outcome=success/failure/unknown; contradictory
bits are unknown. Execution PID is security_provider_pid metadata only.
The new subscription must constrain directory control-access records to avoid
subscribing to every AD property-read event; existing selectors remain intact.
The parser rejects conflicting duplicates and malformed required native data.

DcsyncDetector adds a stateless audit branch: Security 4662, DS object server,
Control Access bit, a complete replication-right GUID token, known outcome,
and a non-machine, non-system subject. The four GUIDs are the fixed SigmaHQ
non-machine-account rule's selection. Legitimate sync accounts remain possible
false positives. Audit evidence stamps dcsync_audit_signal/rights, never the
legacy dcsync_score or MALICIOUS verdict. EDR-537 is medium/alert only and means
replication-right access, not confirmed credential extraction.

Sysmon 19/20/21 use WMI_EVENT with operation_type SYSMON_WMI_FILTER,
SYSMON_WMI_CONSUMER, SYSMON_WMI_BINDING respectively. Native Operation,
names, query, namespace, consumer type/destination, and binding references
are retained in specific fields. They carry no behavioral process identity.
Existing WMI execution-correlation operations are not fabricated from these
records. EDR-538 is medium/alert for Created bindings only; Deleted and unknown
operations remain lifecycle telemetry. It is a subscription investigation cue.

Bookmark failure results are typed: missing is Empty; invalid content, identity,
or trust policy is Corrupt; operational I/O/API/resource/exception failures are
Unavailable. Both unhealthy states prohibit subscription, preserve checkpoint
bytes, and retain error detail. No reset, overwrite or future-only continuation.

## Verification and deployment limits

Each owner records failing regressions before implementation and passing focused
tests afterward. Main integrates public fields, CMake, alert-only rules, product
selftest input, README and CODE_WIKI. Main reviews all changes and runs fresh
Release build, full CTest, console tests, product switch matrix, documentation,
agent configuration, whitespace and source-stability checks.

Official Security provider templates are captured locally. Existing signed
Sysmon schema output is reused without installing or running its service.
Application-channel query checks prove XPath syntax, not a working Security or
Sysmon subscription. Real DC/SACL audit generation, WMI persistence creation,
privileged response, services, drivers and publication are outside this batch's
non-destructive acceptance.
