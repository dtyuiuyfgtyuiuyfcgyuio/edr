# Second Independent Pre-Work Review of PHASE_BC_PLAN.md

Date: 2026-08-04

Verdict: **REJECT**

The revised plan resolves most of the first review, including the missing `FltStartFiltering` call, distinct WFP IDs, atomic policy wire format, post-success file event contract, private policy ownership, parser ordering, and minifilter-capable service type. It is not safe to implement yet. The remaining unload design can unload the image while non-minifilter callbacks and device state still exist, the minifilter start/teardown state machine has an unclosed race, and the WFP classify and management contracts remain internally inconsistent or incomplete.

## Evidence Reviewed

- Revised plan: `PHASE_BC_PLAN.md:1-501`.
- Prior review: `PHASE_BC_PLAN_REVIEW.md:1-175`.
- Current driver source: `driver/driver_entry.c`, `driver/device.c`, `driver/ioctl.c`, `driver/event_queue.c`, `driver/proc_notify.c`, `driver/reg_notify.c`, `driver/minifilter_skeleton.c`, `driver/wfp_skeleton.c`, and `driver/edrdrv.h`.
- Current shared/user source: `common/edr_ioctl.h`, `common/edr_event.h`, `user/collector_driver.cpp`, and `user/main.cpp`.
- Current build/deployment source: `CMakeLists.txt`, `cmake/FindWdkKm.cmake`, `driver/build_driver.cmd`, and `deploy/deploy_to_vm.ps1`.
- Installed WDK 10.0.26100.0 headers: `km/fltKernel.h`, `km/fwpsk.h`, `km/fwpmk.h`, `km/ntddk.h`, `shared/fwpstypes.h`, `shared/fwpmtypes.h`, `shared/fwptypes.h`, and `shared/ip2string.h`.
- Installed WDK 10.0.26100.0 x64 libraries: `fltMgr.lib`, `fwpkclnt.lib`, and `netio.lib` are present under `Lib/10.0.26100.0/km/x64`.

## Findings

### 1. Critical: `FilterUnloadCallback` still does not own whole-driver teardown

**References:** plan `PHASE_BC_PLAN.md:45-59,212-220,323,448,488`; source `driver/driver_entry.c:61-77`; source `driver/proc_notify.c:29,124-179,181-199`; source `driver/reg_notify.c:28-30,84-190,192-213`; installed `fltKernel.h:2016-2036,2527-2532`.

**Observation:** The revised plan correctly requires `FilterUnloadCallback` to call the shared minifilter teardown and correctly stops claiming that `FltUnregisterFilter` invokes the callback. However, `EdrMiniFilterUnload` is still specified to tear down only the minifilter and then return success (`PHASE_BC_PLAN.md:216`). Process notify, registry notify, WFP, pending device IRPs, the symbolic link/device, queue, and policy are owned by the same driver image. The current WDM unload path is the only place that stops those objects (`driver/driver_entry.c:61-77`). The installed header states that a successful filter unload callback permits the filter to be unloaded (`fltKernel.h:2027-2035`). Returning success before the other callback sources and state are stopped therefore leaves callback entry points and pointers into an image that FltMgr is allowed to unload.

**Risk:** `fltmc unload edrdrv` can produce callbacks into unloaded code, queue/policy use-after-free, a leaked WDM device or WFP callout, or a bugcheck. The proposed test that `fltmc unload` leaves no residue cannot pass safely under this ownership model.

**Required correction before implementation:** Define one whole-driver unload coordinator, not merely one minifilter teardown routine. Both `FilterUnloadCallback` and `DriverUnload` must enter that coordinator. The winning path must stop device/IOCTL reachability, WFP, process and registry callbacks, and minifilter callbacks in a documented deadlock-safe order; cancel pending FETCH IRPs; then destroy policy/queue/device state. The losing path must wait for a whole-driver STOPPED event and must not independently free state. The plan must explicitly state who returns the `FilterUnloadCallback` status, how nonmandatory unload failure is handled, and why no path returns success while any callback registration or device dispatch remains reachable.

### 2. Critical: Minifilter initialization can race teardown between registration and start

**References:** plan `PHASE_BC_PLAN.md:50-56,202-214,459`; installed `fltKernel.h:2517-2540`.

**Observation:** The plan publishes the sole `PFLT_FILTER`, then calls `FltStartFiltering`, while teardown can atomically claim that pointer and call `FltUnregisterFilter`. No synchronization is specified between the initializer's local pointer/use of `FltStartFiltering` and a concurrent transition from REGISTERED to STOPPING/STOPPED. The state list includes both transitions but does not define a legal interleaving or an initialization reference that prevents unregister while `FltStartFiltering` is about to use the pointer.

**Risk:** A concurrent unload can unregister the filter after publication but before or during the initializer's `FltStartFiltering` call. The initializer can then use an invalid filter object, mark a stopped module STARTED, or return successful `DriverEntry` after teardown has won.

**Required correction before implementation:** Specify a serialized initialization/teardown protocol. A PASSIVE-level lifecycle lock or equivalent state/refcount protocol must make REGISTERED-to-STARTED and REGISTERED/STARTED-to-STOPPING mutually safe. The plan must cover unload requests during `FltRegisterFilter`, after pointer publication, during `FltStartFiltering`, and immediately after start returns. Initialization must not return success after a stop request, and teardown must not unregister while another thread can still call `FltStartFiltering` with the pointer.

### 3. High: WFP classify behavior is contradictory and names a nonexistent reauthorization flag

**References:** plan `PHASE_BC_PLAN.md:287-299,490`; source `driver/wfp_skeleton.c:29-44`; installed `fwpsk.h:2419-2427`; installed `shared/fwpstypes.h:198-230`; installed `shared/fwptypes.h:303-325`.

**Observation:** Step 6 says that no-match plus action-write sets PERMIT, while step 7 says a preexisting BLOCK remains untouched. Those rules conflict when the incoming action is BLOCK and action-write is present. Step 8 refers to `FWPS_INCOMING_FLAG_IS_REAUTHORIZE`; that symbol is not present in the installed headers. The installed contract exposes `FWP_CONDITION_FLAG_IS_REAUTHORIZE` (`fwpstypes.h:318`) through the ALE layer's fixed FLAGS field, while `FWPS_INCOMING_FLAG_*` contains different flags (`fwpstypes.h:198-215`). The plan is otherwise correct that `FWPS_RIGHT_ACTION_WRITE` must be tested rather than granted and cleared after a terminating BLOCK (`fwpstypes.h:216-230`).

**Risk:** Implementers following step 6 can turn an existing BLOCK into PERMIT. Following step 8 literally will not compile or will cause the wrong field to be tested. Reauthorization telemetry suppression and enforcement can consequently be incorrect.

**Required correction before implementation:** Provide one action truth table covering incoming PERMIT/BLOCK/other action, action-write present/absent, rule match/no match, BLOCK enabled/disabled, and reauthorization. State explicitly that an incoming BLOCK is never weakened if that is the intended invariant. Replace the nonexistent incoming flag with validation of `FWPS_FIELD_ALE_AUTH_CONNECT_V4_FLAGS` as `FWP_UINT32` and test `FWP_CONDITION_FLAG_IS_REAUTHORIZE`. Retain the rule that no action is changed without `FWPS_RIGHT_ACTION_WRITE` and that a newly written BLOCK clears that right.

### 4. High: WFP management publication and failure cleanup are not transactional or failure-safe

**References:** plan `PHASE_BC_PLAN.md:256-278,461-462,491,498`; installed `fwpmk.h:3371-3386,3467-3494,3876-3892,4059-4085,4175-4192`; installed `fwpsk.h:2585-2606,2635-2643`; installed `shared/fwpmtypes.h:125-139,355-363,422-431,470-507`; installed `shared/fwptypes.h:165-190`.

**Observation:** The plan correctly separates the runtime callout ID, management callout ID, and filter ID; specifies a custom sublayer; and correctly describes pointer-backed `FWP_UINT64` weight storage. It nevertheless adds sublayer, management callout, and filter as independent operations without using the installed `FwpmTransactionBegin0`/`Commit0`/`Abort0` APIs. On teardown it zeroes IDs after a delete or unregister attempt rather than after success, then unregisters the runtime callout before closing the dynamic engine. If a management delete fails, a filter can still reference the runtime callout; runtime unregister can then fail with the object still in use. Clearing ownership after an unsuccessful attempt prevents deterministic retry. Dynamic-session close is called a safety net, but the prescribed order does not use it before runtime unregister when explicit management cleanup fails.

**Risk:** Initialization or unload can expose partial management state, lose track of undeleted objects, fail runtime unregister, and then continue toward driver-image unload with a live callout registration. Residue tests do not make this ordering safe.

**Required correction before implementation:** Specify an explicit WFP transaction for the management sublayer/callout/filter set. A safe shape is: open a session with `FWPM_SESSION_FLAG_DYNAMIC`; register the runtime callout; begin a management transaction; add sublayer, management callout, and filter; commit; and mark initialized only after commit. Abort the transaction on any pre-commit failure and unregister the runtime callout. For teardown, transactionally delete the filter/callout/sublayer where supported, preserve ownership on failed deletion, and define a fallback that closes the dynamic engine to remove session objects before retrying runtime unregister. Every return status from commit, abort, delete, close, and unregister must have a stated ownership consequence. Do not zero an ID merely because deletion was attempted.

### 5. High: Process and registry unregister failure ownership remains unspecified

**References:** plan `PHASE_BC_PLAN.md:21-24,50-57,171-177,421,493`; source `driver/proc_notify.c:181-199`; source `driver/reg_notify.c:192-213`; installed `ntddk.h:11246-11260`; installed `wdm.h:28819`.

**Observation:** The revised plan makes process and registry registration required and requests idempotent unregister, which fixes the missing registration intent. It does not state how an unregister failure is handled. Current source ignores both statuses and clears callback-visible ownership (`proc_notify.c:193-198`, `reg_notify.c:207-212`). Idempotence alone does not make that safe; an unsuccessful removal can leave the callback registered.

**Risk:** Rollback or unload can free the queue/policy and unload the image while a process or registry callback remains registered. Clearing the cookie/queue pointer after failure also removes the ability to retry or accurately fail the unload.

**Required correction before implementation:** Change the plan's unregister contracts to return/record `NTSTATUS`, retain registration ownership until confirmed removal, and integrate failures into the whole-driver unload state machine. DriverEntry rollback must not return from a failed load while a callback remains registered, and an unload path must not proceed to queue/policy/image destruction after failed removal. Fault tests must include injected unregister failures, not only registration failures.

### 6. High: The build contract still defers required target macros and exact WFP link inputs

**References:** plan `PHASE_BC_PLAN.md:366-377,482`; source `CMakeLists.txt:167-221`; source `driver/build_driver.cmd:47-62`; installed `ntddk.h:4998-5011`; installed `fwpsk.h:2416-2442,2528-2562,2596-2633`; installed libraries `Lib/10.0.26100.0/km/x64/{fltMgr,fwpkclnt,netio}.lib`.

**Observation:** The feature matrix says to use a "verified NDIS target define if required" and to add only other import libraries proven by link output. That is an investigation task, not a fully revised implementation contract. `FILE_DISPOSITION_INFORMATION_EX` is guarded by `_WIN32_WINNT >= _WIN32_WINNT_WIN10_RS1`, and versioned WFP declarations are guarded by `NTDDI_VERSION`. Current CMake/manual flags set neither an explicit `_WIN32_WINNT` nor `NTDDI_VERSION`. The plan also does not settle whether `netio.lib` is actually required for the exact selected API set, despite the current skeleton comment claiming it is and the revised table naming only `fwpkclnt.lib`.

**Risk:** Feature variants can compile against unintended default target levels, lose the Ex disposition declarations, select inconsistent WFP declarations, or differ between CMake and the manual script. The build gate cannot objectively compare four variants until exact flags and libraries are fixed.

**Required correction before implementation:** Record the minimum supported Windows target and the exact, identical `_WIN32_WINNT`, `WINVER`, `NTDDI_VERSION`, architecture, and any required NDIS macros for CMake and `build_driver.cmd`. Perform a compile/link probe now against WDK 10.0.26100.0 and record the exact MINIFILTER, WFP, and ALL import libraries. Remove `netio.lib` if link evidence proves it unnecessary, or include it consistently if required. Keep `fltMgr.lib` casing/path probing and `fwpkclnt.lib` explicit.

### 7. Medium: The policy allocation-failure test is not tied to an injectable allocation

**References:** plan `PHASE_BC_PLAN.md:129,133,314-323,409-421,457`; source `driver/ioctl.c:20-73`.

**Observation:** The policy store is specified as two fixed nonpaged snapshots. The 17,056-byte `METHOD_BUFFERED` system buffer is allocated by the I/O manager before dispatch, not by `EdrPolicyValidateAndPublish`. The plan nevertheless requires tests for policy allocation failure and a lab fault point for "policy buffered allocation/build where applicable" without identifying any implementation allocation that the driver controls.

**Risk:** A mandatory gate is not deterministically executable as written, or implementation may add an unnecessary allocation solely to satisfy the test, weakening the otherwise fixed-snapshot design.

**Required correction before implementation:** State that policy validation/build performs no dynamic allocation if that remains the design. Test I/O-manager buffering failure only through an appropriate external fault mechanism if available; otherwise classify it as non-deterministic environmental coverage rather than a driver fault point. Retain deterministic fault injection only for allocations actually performed by the driver and verify that any failed `DeviceIoControl` leaves the committed generation unchanged.

## Prior 14 Findings Status

| Prior finding | Status in revised plan | Independent result |
|---:|---|---|
| 1. Minifilter unload ownership | **Not resolved** | Exactly-once minifilter unregister is substantially improved, but `FilterUnloadCallback` can still return success without whole-driver teardown, and init versus teardown is not serialized. See findings 1-2. |
| 2. Missing `FltStartFiltering` | **Resolved in plan, subject to finding 2** | The API and start-failure rollback are present at `PHASE_BC_PLAN.md:202-210`; concurrency with teardown must still be corrected. |
| 3. WFP action rights | **Partially resolved** | Rights are no longer granted and BLOCK clears the right, but the incoming-BLOCK/no-match rules conflict and reauthorization uses the wrong symbol. See finding 3. |
| 4. Distinct WFP IDs | **Resolved** | Separate `UINT32` runtime ID, `UINT32` management callout ID, and `UINT64` filter ID are explicit at `PHASE_BC_PLAN.md:260-265`. |
| 5. Device publication/proc-reg/optional rollback | **Partially resolved** | Final symbolic-link/device publication and required registrations are explicit, and compiled optional modules are deliberately load-required. Unregister-failure ownership is still missing. See finding 5. |
| 6. BLOCK default/atomic policy/iMonitor independence | **Resolved** | BLOCK is off at boot, one exact policy IOCTL atomically replaces all state, failure semantics are stated, and policy publication is independent of collector selection. |
| 7. File create/delete semantics | **Resolved in plan** | Post-success create outcomes, disposition buffer validation, delete bits, delete-on-close intent, and limitations are explicitly stated at `PHASE_BC_PLAN.md:226-254`. |
| 8. Path scan under spin lock | **Resolved in plan** | Fixed nonpaged snapshots, bounded prefix work, reader pins, and no publication/queue lock during comparison are specified. |
| 9. Portable protocol/whole rejection | **Resolved** | Built-in field types, exact packed layout, byte semantics, offsets/sizes, and whole-input validation are specified. Independent arithmetic confirms offsets 32 and 16,544 and total size 17,056. |
| 10. Single policy owner | **Resolved** | One private `static` singleton and opaque APIs are explicit at `PHASE_BC_PLAN.md:301-312`. |
| 11. Complete WFP objects/weight/IPv4/build | **Partially resolved** | Object fields, sublayer, IDs, pointer-backed weight, and real `IN_ADDR` are corrected. Transaction/failure cleanup and exact build inputs remain open. See findings 4 and 6. |
| 12. Minifilter installation | **Resolved in plan** | The plan uses `ServiceType = 2`, FltMgr dependency, FSFilter group, modern `Parameters\Instances`, INF packaging, and attachment verification. |
| 13. Parser enrichment ordering | **Resolved** | Pure parser callback/returned events allow enrichment before `EventBus::Push`, matching current behavior in `user/collector_driver.cpp:294-301`. |
| 14. Kernel tests/audit semantics | **Partially resolved** | Verifier, fault, rights, malformed input, queue saturation, unload, and concurrency coverage is broad, and BLOCK audit is best-effort. Unregister-failure tests and the allocation-failure feasibility correction remain required. See findings 5 and 7. |

## Implementation-Time Checks After Plan Approval

These checks do not replace the required plan corrections above:

- Use nonpaged code and data for every policy acquire/release path reachable from WFP classify, and verify active-index publication with explicit interlocked acquire/release ordering rather than relying on `volatile` alone.
- Assert that no policy slot is reused while a validated reader pin remains; stress delayed readers across repeated 0-to-1-to-0 active-index changes.
- In minifilter post callbacks, free completion context on every `FLTFL_POST_OPERATION_DRAINING` and failed-status path and return `FLT_POSTOP_FINISHED_PROCESSING`; do not resolve names or touch pageable buffers at DPC.
- Read `SetFileInformation.InfoBuffer` only after exact class/length checks and under the buffer-access protection required by the finalized callback contract. Keep all captured context nonpaged.
- Decode create disposition from the high byte of `Create.Options` and `FILE_DELETE_ON_CLOSE` from the create-options bits; test OPEN_IF existing/new and delete-on-close on both newly created and opened existing objects.
- Verify ALE remote address and port field types and byte order with `1.2.3.4:0x1234` before using them for matching or `IN_ADDR` text conversion.
- Confirm `FWPS_CALLOUT1` uses `FWPS_CALLOUT_CLASSIFY_FN1`, `FWPS_CALLOUT_NOTIFY_FN1`, and `FWPS_FILTER1` exactly as declared in installed `fwpsk.h:2419-2427,2470-2474,2530-2543`.
- Create the DOS symbolic link only after all dispatch-visible state and callback modules are initialized; clear `DO_DEVICE_INITIALIZING` only as the final successful publication operation. Roll back the link if final publication is faulted.
- Verify the generated INF, not only the prose: class/class GUID, `ServiceType=2`, dependency, load-order group, default instance, `Parameters\Instances`, altitude, catalog, architecture decoration, and copy destination.
- Treat the lab altitude as non-production and verify collision detection on the actual target; production release remains gated on an allocated altitude.

## Exact Rejection Gate

Do not begin implementation until a third plan revision satisfies all of these conditions:

1. One whole-driver unload coordinator is entered by both FltMgr and WDM unload paths, with complete producer/device/queue/policy teardown and a defined failure policy.
2. Minifilter REGISTERED-to-STARTED initialization is serialized against teardown, including unload during `FltStartFiltering`.
3. WFP classify has one noncontradictory action truth table and uses `FWP_CONDITION_FLAG_IS_REAUTHORIZE` from the ALE FLAGS fixed field.
4. WFP management objects are published and removed transactionally, and every cleanup failure retains or transfers ownership safely before runtime unregister/image unload.
5. Process and registry unregister statuses are owned, checked, retryable where valid, and able to stop unsafe unload/rollback progression.
6. Exact Windows/NDIS target macros and exact feature-specific import libraries are fixed and compile/link-probed against installed WDK 10.0.26100.0.
7. The policy allocation-failure gate is rewritten around allocations that actually exist, and unregister-failure injection is added.

No implementation code was edited during this review.
