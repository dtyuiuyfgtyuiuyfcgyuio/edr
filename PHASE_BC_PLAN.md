# Phase B+C Fourth Pre-Work Plan

This is a planning document only. It supersedes the first three rejected revisions. It is grounded in current repository source, all three review files, installed WDK 10.0.26100.0 headers/libraries, Microsoft minifilter documentation checked on 2026-08-04, and isolated probes under `C:\Users\111\AppData\Local\Temp\opencode`. No implementation source was edited.

## Goals and non-goals

### Goals

1. Add successful file-create and accepted-delete-disposition telemetry through a real minifilter, with bounded pre-create enforcement.
2. Add IPv4 ALE authorization telemetry and blocking through WFP without weakening an incoming WFP decision.
3. Publish enable bits and all rules in one validated atomic generation, with BLOCK off by default.
4. Correct device publication and process/registry callback wiring.
5. Use exactly one unload owner per compile-time feature topology, with no runtime dual ownership or cross-wait.
6. Build and install NONE, MINIFILTER, WFP, and ALL variants under one exact target contract.

### Non-goals

- No synchronous user-mode verdict in kernel callbacks.
- No post-event user-mode `block` action; the rule engine continues rejecting it.
- No arbitrary substring rules, kernel hashing, rename/hard-link enforcement, IPv6, or durable audit guarantee.
- FILE_DELETE means successful acceptance of delete disposition, not proof of immediate final namespace removal.
- BLOCK audit is best-effort; queue saturation increments existing drop accounting and does not undo enforcement.

## Corrected architecture and key safety invariants

### Compile-time-exclusive unload ownership

There is no shared runtime unload coordinator and no WDM/FilterUnload collision protocol.

| Build | Minifilter registered | `DriverObject->DriverUnload` | Sole successful unload owner | Nonmandatory `fltmc unload` |
|---|---:|---|---|---|
| NONE | No | `EdrWdmDriverUnload` | WDM DriverUnload | Not applicable |
| WFP | No | `EdrWdmDriverUnload` | WDM DriverUnload | Not applicable |
| MINIFILTER | Yes | Must remain NULL/unassigned | Mandatory FilterUnloadCallback | Return `STATUS_FLT_DO_NOT_DETACH`, no state change |
| ALL | Yes | Must remain NULL/unassigned | Mandatory FilterUnloadCallback | Return `STATUS_FLT_DO_NOT_DETACH`, no state change |

The compile-time predicate is `EDR_ENABLE_MINIFILTER`: when it is 1, `DriverEntry` does not install a separate WDM unload routine. When it is 0, there is no FilterUnloadCallback registration and `DriverEntry` installs `EdrWdmDriverUnload`. Build/static tests inspect this assignment in every variant. No later WDM unload is expected or needed for MINIFILTER/ALL progress.

### Evidence for the minifilter topology

The installed `fltKernel.h` declares `FLTFL_FILTER_UNLOAD_MANDATORY`, states that a successful FilterUnloadCallback permits unload, and declares `FltUnregisterFilter` separately. Microsoft documentation states:

- `fltmc unload` is nonmandatory;
- `sc stop`, `net stop`, and `ControlService(...SERVICE_CONTROL_STOP...)` are mandatory FilterUnloadCallback paths;
- mandatory unload cannot be rejected;
- if DriverEntry returns failure, FilterUnloadCallback is not called;
- FilterUnloadCallback must call `FltUnregisterFilter`;
- `FltUnregisterFilter` unregisters minifilter callbacks, tears down instances and contexts, and waits for outstanding filter rundown references.

Therefore MINIFILTER/ALL follow the standard topology: FilterUnloadCallback owns all whole-driver teardown. NONE/WFP have no FltMgr unload callback and use WDM DriverUnload.

### Common lifetime state

Keep a small nonpaged state record with `INITIALIZING`, `RUNNING`, `QUIESCING`, `STOPPED`, `FAIL_STOP`, initialized phase bits, first teardown error, and fault counters. It contains no unload-owner arbitration events because each binary has one owner.

Core invariants:

1. `DO_DEVICE_INITIALIZING` remains set and the DOS link absent until queue, policy, proc/reg, selected optional modules, dispatch/remove lock, and minifilter start are complete.
2. Lifecycle state is set to RUNNING before DOS-link creation. The link is created only after all state is ready; `DO_DEVICE_INITIALIZING` is cleared last. CREATE and DEVICE_CONTROL require RUNNING plus published/not-quiescing state.
3. Every dispatch acquires one short-lived `IO_REMOVE_LOCK` reference before extension access and releases exactly once after the last access. A pending FETCH retains that same acquisition until producer completion, cancellation, or unload cancellation.
4. Every successful CREATE additionally owns one long-lived control-file lifetime represented by a per-file-object marker and an interlocked open count. IRP_MJ_CLEANUP releases it exactly once; CLOSE never owns or releases it.
5. Teardown cannot destroy policy/queue/device or return successful mandatory unload until open count is zero and short-lived dispatch/pending acquisitions are drained.
6. Producer gate closure is an optimization; successful unregister/rundown is the authority that proves a callback cannot return later.
7. Proc/reg unregister return NTSTATUS and retain queue/cookie ownership on failure.
8. WFP management cleanup is confirmed before runtime callout unregister; successful runtime unregister is required before image unload.
9. `FltUnregisterFilter` is called exactly once in MINIFILTER/ALL unload, from FilterUnloadCallback. It is also called on DriverEntry rollback after successful registration if start/later initialization fails; that rollback is not an unload callback path.
10. Queue/policy memory is destroyed only after open-file lifetime drain, dispatch drain, and WFP/proc/reg/minifilter callback rundown.
11. Device deletion is the final stateful operation. No code after `IoDeleteDevice` reads the device object, extension, queue, policy, remove lock, or any value stored in the extension.

## Whole-driver unload topology and ordering

### MINIFILTER and ALL: mandatory FilterUnloadCallback

`EdrFilterUnload(Flags)` is called at PASSIVE_LEVEL by the supported service-stop path.

Nonmandatory path:

1. If `(Flags & FLTFL_FILTER_UNLOAD_MANDATORY) == 0`, return `STATUS_FLT_DO_NOT_DETACH` immediately.
2. Do not close the producer gate, unpublish the link, alter state, or unregister anything.

Mandatory path:

1. Transition `RUNNING -> QUIESCING`. Mandatory unload is the sole unload entry in this binary, so no winner/loser or wait is needed.
2. Under the publication/open-state synchronization, mark quiescing/unpublished and reject every later CREATE; then delete the DOS symbolic link. CLEANUP and CLOSE remain dispatchable while quiescing solely to release/finish existing file objects.
3. Mark the queue stopping and cancel all pending FETCH IRPs. Every completion/cancel path releases its short-lived remove-lock acquisition after its final extension access. This wakes the normal collector so it closes its control handle.
4. Wait up to 5 seconds on `OpenCountZeroEvent`, which is signaled exactly when the long-lived open count reaches zero. CLEANUP is allowed to run during this pre-wait. If a noncooperative client retains an idle or duplicated handle past the bound, preserve all device/queue/policy state and enter FAIL_STOP; never proceed to `IoReleaseRemoveLockAndWait` or return successful mandatory unload with an open lifetime.
5. After open count is proven zero, call `IoReleaseRemoveLockAndWait` using the initialized removal reference/tag. This unbounded WDK drain is now entered only after the separately bounded open-lifetime precondition and after pending FETCH cancellation; it waits for residual CREATE/CLEANUP/CLOSE/DEVICE_CONTROL and pending dispatch acquisitions. Do not invent a second remove-lock lifetime acquisition.
6. Tear down WFP using the transactional/engine-close protocol below; runtime unregister is last and waits out classify callbacks.
7. Unregister process and registry callbacks, checking NTSTATUS, retaining ownership on failure, and relying on successful unregister for callback rundown. Neither unregister is called from its own callback.
8. Call `FltUnregisterFilter(Filter)` exactly once from FilterUnloadCallback, then immediately set the module filter pointer to NULL and mark minifilter callbacks absent. Per WDK guidance, the call unregisters minifilter callbacks, tears down instances/contexts, and waits for outstanding filter rundown references. No minifilter callback can use queue/policy after it returns.
9. Only after step 8, assert open count zero, zero policy readers, and no pending/cancel/dispatch acquisitions; destroy policy snapshots and queue storage.
10. Copy any final scalar diagnostic status needed for return into callback-local stack storage, clear extension/global state that does not require the device, and call `IoDeleteDevice` as the final stateful operation. The DriverObject and executing callback code remain legal until FilterUnloadCallback returns; deleting the control device does not delete the driver image. Do not dereference the deleted device or extension afterward.
11. Set only a static/non-extension STOPPED diagnostic if retained, and return `STATUS_SUCCESS`. FltMgr unloads the image only after the callback returns.

This order intentionally places policy/queue/device destruction after `FltUnregisterFilter`, not before it. Calling unregister from the callback is the WDK-prescribed operation and does not make the currently executing callback disappear mid-instruction. It stops other minifilter callbacks and tears down FltMgr-owned state while callback-local code continues to completion. The callback retains only stack/static code state needed to delete the control device and return.

### NONE and WFP: WDM DriverUnload

`EdrWdmDriverUnload` is installed only when `EDR_ENABLE_MINIFILTER == 0`. It performs the same common sequence, omitting step 7:

1. Transition RUNNING to QUIESCING, close producer gate, delete DOS link.
2. Stop/cancel pending FETCH, wait up to 5 seconds for `OpenCountZeroEvent`, and fail-stop on a noncooperative open lifetime.
3. Only after open count zero, drain short-lived dispatch ownership through `IoReleaseRemoveLockAndWait`.
4. If WFP is compiled, clean management state then unregister runtime callout.
5. Unregister proc/reg callbacks with checked ownership.
6. Assert no open lifetime, producers, readers, pending IRPs, or dispatch acquisitions; destroy policy and queue.
7. Delete device last and return without any subsequent extension access.

### Failure policy

Nonmandatory minifilter unload is safely rejectable. Mandatory FilterUnload and WDM DriverUnload are not recoverable cancellation points once teardown begins.

- Proc/reg unregister and WFP close/runtime-unregister preserve ownership and retry three times at PASSIVE_LEVEL with a bounded 10 ms delay, recording statuses.
- A successful retry clears ownership. No nonexistent callback cancellation is invented.
- Persistent failure enters FAIL_STOP and invokes a project-specific `KeBugCheckEx` code after preserving diagnostic ownership. The path must not destroy queue/policy/device, return from WDM unload, or return from mandatory FilterUnload while executable callback/callout registration remains.
- An open-count pre-wait timeout is handled by the same FAIL_STOP policy. Mandatory unload never reports success while a control file object remains live.
- DriverEntry rollback uses the same ownership discipline. If an established registration cannot be removed, fail-stop rather than return failure and permit image removal with a live callback.

## Minifilter initialization and event semantics

### Standard DriverEntry startup

No load-completion event, lifecycle mutex, or unload-during-LOADING protocol is introduced.

1. DriverEntry runs startup single-threaded with state INITIALIZING.
2. Create the control device unpublished; initialize remove lock, queue, fixed policy, and all callback-visible globals.
3. Register required process/registry callbacks and initialize selected WFP all-or-nothing.
4. `FltRegisterFilter` and save its pointer.
5. `FltStartFiltering`. Callbacks can begin before this call returns, so their globals were published in step 2.
6. If register fails, reverse prior modules. If start or any later pre-publication step fails, call `FltUnregisterFilter` exactly once, clear pointer, reverse prior modules, delete unpublished device, and return failure.
7. After successful start and all selected modules, set lifecycle state to RUNNING while the device is still externally unpublished.
8. Create the DOS symbolic link only after RUNNING and every callback-visible field are ready. Record publication success under the same state synchronization used by CREATE.
9. If link creation fails, atomically clear publication and change RUNNING to a non-running ROLLBACK state before any reverse cleanup; then unregister/rollback modules and delete the unpublished device. Dispatch never accepts this state.
10. On link success, clear `DO_DEVICE_INITIALIZING` as the final publication operation and return success. No initialization state write follows external publication.

The lifecycle assumption is the standard documented load serialization: external service stop is supported after DriverEntry succeeds and the service is running. Microsoft documentation explicitly says FilterUnloadCallback is not called when DriverEntry returns failure. The plan does not claim or design for an external FilterUnload callback racing FltStartFiltering during DriverEntry; no source checked documents that as a supported service state. DriverEntry rollback alone owns registration before successful return.

### File callbacks

- Register pre/post CREATE and SET_INFORMATION.
- Pre-create only enforces bounded case-insensitive normalized NT-path prefixes for SUPERSEDE, CREATE, OPEN_IF, and OVERWRITE_IF; a BLOCK match completes ACCESS_DENIED and emits best-effort audit.
- Pre-create telemetry captures nonpaged completion context. Post-create emits only on NT-success and `FILE_CREATED` or `FILE_SUPERSEDED`; OPEN_IF-existing is not create and OPEN_IF-new is. Version 1 includes directory creation rather than inferring type from requested attributes.
- Pre-set validates class, nonnull buffer, exact minimum structure length, and protected buffer access. Legacy requires `DeleteFile`; Ex requires `FILE_DISPOSITION_DELETE` and records `FILE_DISPOSITION_ON_CLOSE`.
- Post-set emits accepted-delete intent only on success. Successful CREATE with `FILE_DELETE_ON_CLOSE` emits selected creation plus delete intent as applicable.
- False/DO_NOT_DELETE, failed disposition, rename, and hard-link emit no delete. Reparse/tunneled pre-name limits are documented.
- Every draining/failed post path frees context and returns `FLT_POSTOP_FINISHED_PROCESSING`.

## Protocol definitions and validation

Retain the single packed 17,056-byte `EDR_POLICY_V1` and `IOCTL_EDR_SET_POLICY` design; replace SET_CONFIG and do not add a second rule IOCTL.

- Bits: PROCESS `0x1`, REGISTRY `0x2`, FILE `0x4`, NET `0x8`, BLOCK `0x10`; KNOWN_MASK `0x1f` validates only.
- Boot policy: PROCESS|REGISTRY. FILE, NET, and BLOCK off.
- Limits: 32 file prefixes, 64 IPv4/port rules, 512 file-rule bytes.
- Shared fields use built-in 1/2/4-byte types. IPv4 is four display-order octets; other integers are little-endian.
- Exact assertions: file rule 516, net rule 8, file offset 32, net offset 16,544, policy 17,056, event header 36, TLV header 4.
- Validate exact input size/version/struct size/nonzero generation/mask/counts, every flag/reserved/unused byte, even nonzero bounded valid UTF-16 with no NUL/unpaired surrogate, normalized leading backslash, duplicates, excluded IPv4 special addresses, and port semantics.
- Reject the entire malformed update before publication. Never truncate, skip, or repair.
- Validation and inactive-snapshot build allocate nothing. METHOD_BUFFERED storage is I/O-manager-owned. Any failed dispatch leaves committed generation unchanged.

Publication uses two fixed nonpaged immutable snapshots, per-slot reader pins, atomic active index, and PASSIVE writer mutex. Readers pin/barrier/recheck; writers wait only for inactive readers, fully build, release-barrier, and exchange. Matching holds no spin lock: file work is bounded to 32 x 256 UTF-16 prefix comparisons and WFP work to 64 fixed comparisons at DISPATCH. `policy.c` owns the private singleton.

Before first push, BLOCK is fail-open. Failed later push retains the last complete generation. Agent disconnect leaves that generation active. Unsupported operation/name/IPv6 and absent WFP write right are fail-open for new enforcement.

## WFP lifecycle and classify semantics

### Transactional initialization

Track these as distinct facts: engine handle owned, transaction state (`NONE`, `OPEN`, `OUTCOME_UNCERTAIN`), management publication confirmed, sublayer key, provisional/confirmed management callout and filter IDs, and FWPS runtime ID.

1. Open a dynamic FWPM session.
2. Register `FWPS_CALLOUT1`; capture runtime ID.
3. Begin transaction; add custom sublayer, management callout, and filter. IDs returned before commit are provisional only.
4. Commit. Only commit success changes publication to confirmed.
5. On known pre-commit failure, abort. Successful abort proves no transaction publication.
6. On uncertain commit/abort result, do not treat provisional IDs as proof and do not issue explicit deletes by those IDs. Preserve engine handle and use successful `FwpmEngineClose0` as authoritative cleanup; dynamic close aborts an active transaction/removes session objects.
7. Runtime unregister is attempted only after management cleanup is confirmed by successful transaction removal or successful engine close. Clear runtime ID only on successful unregister or a specifically documented/validated already-absent status.
8. Persistent engine-close or runtime-unregister failure triggers fail-stop, preventing image unload.

### Teardown of confirmed management state

Begin a delete transaction; delete confirmed filter, confirmed callout, then sublayer; commit. Commit success proves absence, after which close the empty engine and unregister runtime last. On failed/uncertain delete/commit/abort, preserve engine ownership and use successful dynamic engine close as authoritative management cleanup before runtime unregister. Already-absent/not-found statuses are interpreted only against transaction/engine state, not blindly as fatal or success.

### Classify truth table

Read typed `FWPS_FIELD_ALE_AUTH_CONNECT_V4_FLAGS`; use `FWP_CONDITION_FLAG_IS_REAUTHORIZE`. Never use the nonexistent incoming symbol.

| Incoming action | ACTION_WRITE | BLOCK enabled + match | Result action | Result rights | BLOCK audit |
|---|---:|---:|---|---|---|
| BLOCK | absent/present | any | Preserve BLOCK | Preserve | None newly generated |
| PERMIT/other | absent | any | Preserve incoming | Preserve | None |
| PERMIT/other | present | false | Preserve incoming | Preserve | None |
| PERMIT/other | present | true | Write BLOCK | Clear ACTION_WRITE | Best-effort |

No match does not manufacture PERMIT. Reauthorization uses the same enforcement table; suppress duplicate NET telemetry, but a reauthorization that newly writes BLOCK may audit it. Validate indices/types and metadata bits. Canonical IPv4 is four display-order octets; construct a real IN_ADDR by byte members for `RtlIpv4AddressToStringA`. Classify code/data and policy paths are nonpaged and allocation-free.

## Device, queue, and callback ownership

- `EdrCreateDevice` leaves `DO_DEVICE_INITIALIZING`; symbolic link creation/final clear are separate.
- Register CREATE, CLEANUP, CLOSE, and DEVICE_CONTROL. Every dispatch first acquires a short-lived remove lock using one mechanically auditable IRP tag and releases exactly once after final extension access.
- CREATE succeeds only when lifecycle is RUNNING, publication is committed, and quiescing is false under synchronized state. A rejected CREATE never increments open count.
- After CREATE has committed success, atomically mark that `FILE_OBJECT` as owning one open lifetime, increment `OpenCount`, and clear `OpenCountZeroEvent` on the zero-to-one transition before completing the IRP. The marker can use a driver-owned `FsContext` sentinel/context because this control device has no filesystem owner.
- IRP_MJ_CLEANUP checks and atomically clears the file-object marker, decrements OpenCount exactly once, and signals `OpenCountZeroEvent` on one-to-zero. CLEANUP is accepted during QUIESCING. This models Windows file-object cleanup after the last duplicated handle closes.
- IRP_MJ_CLOSE performs no open-lifetime decrement and is safe/idempotent after CLEANUP. Duplicated handles therefore do not cause double release, and CLOSE ordering cannot release early.
- Pending FETCH transfers that acquisition to its pending context; immediate success/failure, pending allocation failure, producer completion, cancel-before-pend, cancel callback, and unload cancellation each have one release.
- Unload marks QUIESCING/unpublished and deletes the link before waiting, rejects later CREATE, stops/cancels FETCH so cooperative clients close, then performs the bounded open-count pre-wait. Only after OpenCount is zero does it call `IoReleaseRemoveLockAndWait`; waiting before cancellation or before separately proving open lifetime zero is forbidden.
- Remove lock does not drain proc/reg/minifilter/WFP callbacks; their unregister APIs do.
- Proc/reg unregister return NTSTATUS and clear queue/cookie only after success. Retry/fail-stop applies as above.
- Policy destroy follows open-count proof, remove-lock drain, and all producer rundown. Queue destroy follows pending/cancel rundown.

## User-mode configuration, push, and parser

- Defaults: process/registry true; file/net/BLOCK false; rule arrays empty.
- Strict serializer rejects invalid UTF-8/UTF-16, NUL/surrogates, excess lengths/counts, duplicates, malformed/special IPv4, and invalid ports; all unused bytes are zero.
- Independent DriverPolicyPublisher opens/retries SET_POLICY on startup/reconnect even when iMonitor is active. Failure reports degraded/incompatible and never claims BLOCK readiness.
- Pure parser yields Event/callback without EventBus or process APIs. Collector receives Event, enriches command line, then calls EventBus::Push.
- Agent exit leaves last committed policy. Rule action `block` remains rejected.

## File-by-file changes

| File | Planned change |
|---|---|
| `common/edr_ioctl.h`, `common/edr_event.h` | Atomic portable policy and BLOCK wire event with exact assertions. |
| `driver/driver_entry.c` | Compile-time unload assignment; staged startup; common teardown helpers called by exactly one topology owner. |
| `driver/edrdrv.h` | Status-returning module contracts, remove-lock/lifetime declarations, opaque policy APIs. |
| `driver/device.c`, `driver/ioctl.c`, `driver/event_queue.c` | Delayed publication, CREATE/CLEANUP per-open ownership, exact transient remove-lock ownership, bounded open drain, quiesce/cancel/drain, no ConfigMask policy ownership. |
| `driver/policy.c` (new) | Private fixed snapshots, validation/publication/readers/bounded match, no allocation. |
| `driver/proc_notify.c`, `driver/reg_notify.c` | Policy checks; unregister returns status and retains ownership until success. |
| `driver/minifilter_skeleton.c` | Standard startup, mandatory whole teardown, nonmandatory rejection, post-success events, exact-once unregister. |
| `driver/wfp_skeleton.c` | Literal first-line INITGUID owner, transactional state, close authority, separate IDs, classify truth table. |
| `user/config.*`, `user/driver_policy_publisher.*` | Strict policy config/serialization and iMonitor-independent push. |
| `user/driver_event_parser.*`, `user/collector_driver.cpp` | Pure parser, enrichment, then publication. |
| `user/main.cpp`, `user/collector.h`, `user/event_bus.*`, `user/rule_engine.*` | Publisher lifecycle, BLOCK fields/name, retain block-action rejection. |
| `CMakeLists.txt`, `cmake/FindWdkKm.cmake`, `driver/build_driver.cmd` | Four variants, exact target macros/libs, no global INITGUID. |
| `driver/edrdrv.inf`, `deploy/deploy_to_vm.ps1` | Signed filesys package, FltMgr dependency, FSFilter group, modern instances. |
| Tests/lab harness | Protocol, topology, lifecycle, faults, classify, file semantics, Verifier. |

## Build/install integration

### Exact target and libraries

Minimum target is Windows 10 1607 RS1 x64. CMake/manual builds identically set:

```text
/D _AMD64_
/D _WIN32_WINNT=0x0A00
/D WINVER=0x0A00
/D NTDDI_VERSION=0x0A000002
/D NDIS630
```

Baseline libraries are `ntoskrnl.lib hal.lib wdmsec.lib BufferOverflowK.lib`.

| Build | Additional libraries |
|---|---|
| NONE | None |
| WFP | `fwpkclnt.lib` |
| MINIFILTER | `fltMgr.lib` |
| ALL | `fltMgr.lib fwpkclnt.lib` |

`netio.lib` is not required by the probed API set. `RtlIpv4AddressToStringA` resolves from baseline imports. RS1 macros expose `FILE_DISPOSITION_INFORMATION_EX` and `FILE_DISPOSITION_DELETE`.

### Exact GUID owner pattern and probe

`driver/wfp_skeleton.c` must begin literally as follows; no include, comment-controlled macro, or project header precedes the definition:

```c
#define INITGUID
#include "edrdrv.h"
#include <ndis.h>
#include <fwpmk.h>
#include <fwpsk.h>
#include <inaddr.h>
#include <ip2string.h>
```

`edrdrv.h` currently includes `ntddk.h`, so INITGUID is active before that first header establishes `DEFINE_GUID`. Do not pass `/DINITGUID` globally and do not define it in another translation unit.

Exact isolated probe `review4_wfp_guid_probe.c` used that literal arrangement and included the real repository `driver/edrdrv.h`. It referenced `FWPM_LAYER_ALE_AUTH_CONNECT_V4`, dynamic engine open/close, runtime callout register/unregister, transaction begin/commit/abort, management callout add, filter add, pointer-backed weight, IN_ADDR, and `RtlIpv4AddressToStringA`. It did not reference custom sublayer add/delete or management filter/callout/sublayer delete APIs. With MSVC 14.51.36231, WDK 10.0.26100.0, 28000 shared fallback, exact RS1/NDIS macros, baseline libraries plus only `fwpkclnt.lib`, compilation and link to `review4_wfp_guid_probe.sys` succeeded. No command-line INITGUID and no netio.lib were used. Full WFP and ALL project builds that compile/link the custom sublayer and all delete APIs remain mandatory implementation gates; the isolated probe is not evidence for those unreferenced APIs.

### Installation

Add signed INF/catalog using SERVICE_FILE_SYSTEM_DRIVER (2), FltMgr dependency, FSFilter Activity Monitor class/group, architecture decoration, default modern `Parameters\Instances`, and collision-checked nonproduction lab altitude. Prefer pnputil. Fallback uses `type= filesys` and matching dependency/group/keys. Validate `sc qc`, actual `fltmc` attachment, and idempotent cleanup.

## Test/VM/Driver Verifier strategy

### Four-build unload acceptance

| Build | Supported stop test | Expected callback | Required result |
|---|---|---|---|
| NONE | `sc stop edrdrv` | WDM DriverUnload | Complete common teardown; no FilterUnload |
| WFP | `sc stop edrdrv` | WDM DriverUnload | WFP cleanup/runtime unregister, then common teardown |
| MINIFILTER | `sc stop`, `net stop`, SERVICE_CONTROL_STOP | Mandatory FilterUnloadCallback | Whole teardown, exact-once FltUnregisterFilter, success |
| ALL | `sc stop`, `net stop`, SERVICE_CONTROL_STOP | Mandatory FilterUnloadCallback | WFP/proc/reg/dispatch drain, Flt unregister, state destruction, success |

For MINIFILTER/ALL, `fltmc unload edrdrv` must return failure corresponding to `STATUS_FLT_DO_NOT_DETACH`, and service remains RUNNING with no state change. It is not tested for NONE/WFP because no filter exists. Remove all concurrent dual-entry/WDM-versus-FilterUnload tests; topology excludes dual entry by construction.

### Fault and stress coverage

- Driver-owned allocations only: queue slots and pending FETCH context. No policy allocation fault.
- Proc/reg register and unregister transient/persistent failures.
- Flt register/start rollback and exact-once unregister instrumentation.
- WFP engine/runtime register/transaction begin/add/commit/abort/close/runtime unregister response boundaries, including uncertain outcome and provisional-ID behavior.
- Every immediate/pending/cancel/remove-lock release path under Driver Verifier.
- Full WFP truth table, rights absence, incoming BLOCK, typed reauthorization flags, byte order, interoperability.
- Complete file create/delete/disposition/delete-on-close matrix and malformed buffers.
- Delayed policy readers, repeated generation swaps, maximum near-match prefixes, 64 network rules, DISPATCH classify.
- Queue saturation: enforcement remains, BLOCK audit may drop, STATS count rises.
- Verifier: Special Pool, Pool Tracking, Force IRQL, I/O Verification, Deadlock Detection, Security, Miscellaneous, and supported DDI checks for edrdrv.sys only.
- Build/link/package/load/unload all four variants from both CMake and manual script; inspect actual command lines and DriverUnload assignment.

## Ordered implementation stages with gates

| Stage | Work | Gate |
|---|---|---|
| 1 | Protocol/fixed policy | Exact C/C++ layout, malformed rejection, generation/readers stress. |
| 2 | Device/remove-lock and proc/reg | No early publication; exact IRP releases; unregister failure ownership. |
| 3 | Compile-time unload topology/common teardown | Four-variant static/VM table; no dual entry; correct final-device access audit. |
| 4 | Minifilter startup/unload | Register/start rollback, nonmandatory rejection, mandatory whole teardown, callbacks drained before policy/queue free. |
| 5 | File semantics | Full post-success/disposition matrix under Verifier. |
| 6 | WFP lifecycle/classify | Transaction/engine authority, exact GUID pattern, all failure boundaries and truth table. |
| 7 | User publisher/parser | iMonitor-active push and enrichment-before-publication. |
| 8 | Exact builds and INF | Four builds, exact macros/libs, signed attachment/install cleanup. |
| 9 | Integrated VM/Verifier | No residue, hang, unsafe return, callback-after-free, or unaccounted drop. |

## Risks/rollback

| Risk | Mitigation | Rollback |
|---|---|---|
| Minifilter whole teardown ordering | Standard sole FilterUnload owner; Flt unregister before state free; device delete last | Ship NONE/WFP until minifilter gate passes. |
| Deregistration failure | Retain ownership, bounded retry, fail-stop without freeing | Diagnose lab dump; block release. |
| False-positive block | Prefix-only rules, BLOCK off, atomic generation | Push BLOCK-off generation or supported service stop. |
| WFP uncertain transaction | Engine handle/state authoritative; successful dynamic close proves cleanup | Disable WFP build pending fix. |
| Remove-lock imbalance | One tag/one release mechanical audit and Verifier | Keep device unpublished/fail test gate. |
| Target/GUID drift | Exact RS1 macros, literal source GUID owner, four builds | Fail configuration; NONE baseline remains. |

## Original review traceability rows 1-14

| Finding | Fourth-revision resolution | Verification |
|---:|---|---|
| 1 | Standard sole FilterUnload owner in minifilter builds; WDM only without minifilter | Four-build unload table; exact-once unregister |
| 2 | Register/start and rollback in single DriverEntry; callback globals prepublished | Start failure and attached-callback tests |
| 3 | One classify truth table, no rights grant, clear after new BLOCK | Truth-table/interoperability tests |
| 4 | Separate runtime, management callout, filter IDs | Transaction/fault residue checks |
| 5 | Delayed device publication, remove-lock dispatch, proc/reg wiring | Open/publication and rollback tests |
| 6 | BLOCK off; one policy IOCTL; iMonitor-independent publisher | Startup/reconnect/failure tests |
| 7 | Pre enforcement and post-success create/delete semantics | Full operation matrix |
| 8 | Immutable bounded prefix/fixed network lookup outside locks | Worst-case concurrent Verifier stress |
| 9 | Portable exact validated whole-update wire format | C/C++ assertions and malformed corpus |
| 10 | One private policy singleton | Four-build links/behavior |
| 11 | Complete transactional WFP objects/weight/IP/GUID/build | Exact probes and known values |
| 12 | Signed minifilter filesys package and modern instances | sc qc/fltmc/install cleanup |
| 13 | Parser yields before enrichment/publication | Hook-order tests |
| 14 | Verifier/fault/malformed/saturation/unload; best-effort audit | Integrated VM evidence |

## Second review traceability rows 1-7

| Finding | Fourth-revision resolution | Verification |
|---:|---|---|
| 1 | One unload owner per binary; complete teardown before return | Four-build acceptance, no dual waits |
| 2 | Single-thread DriverEntry register/start; no invented LOADING unload | Start/rollback/publication tests |
| 3 | Incoming BLOCK preserved; typed ALE reauthorization | Full classify table |
| 4 | Management transactions, close authority, runtime last | API-boundary fault tests |
| 5 | Proc/reg status and ownership retention/retry/fail-stop | Deterministic unregister injection |
| 6 | Exact RS1/NDIS macros, literal INITGUID source pattern, exact libs | Repeated feature builds/probe |
| 7 | No policy allocation fault; failed dispatch keeps generation | Real allocation and dispatch tests |

## Review-3 blocker traceability rows 1-4

| Review-3 blocker | Fourth-revision resolution | Verification |
|---:|---|---|
| 1 | Removed mandatory/WDM handshake and every cross-wait; compile-time sole owner calls unregister | Four-build unload table and static DriverUnload assignment inspection |
| 2 | Corrected service stop: mandatory FilterUnload owns MINIFILTER/ALL whole teardown; nonmandatory only is rejected | sc/net/ControlService and fltmc tests |
| 3 | Removed undefined load event and unload-during-LOADING machinery; standard DriverEntry startup/rollback | Register/start failure and publication tests |
| 4 | INITGUID is literally first definition before every include in sole WFP TU; exact source arrangement linked | `review4_wfp_guid_probe.sys` result and project WFP/ALL links |

## Pre-work approval gate

Implementation must not begin until an independent reviewer approves:

1. The four-build compile-time unload table and absence of a WDM DriverUnload assignment in MINIFILTER/ALL.
2. Mandatory FilterUnload ordering: quiesce dispatch and non-Flt producers, call FltUnregisterFilter, then destroy policy/queue, delete device last, and perform no extension access afterward.
3. Proc/reg/WFP failures retain ownership and fail-stop rather than returning with live registrations.
4. WFP transaction/engine authority and the single classify truth table.
5. Exact literal INITGUID source pattern, target macros, libraries, and all four generated command lines.
