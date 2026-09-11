# Third Independent Pre-Work Review of PHASE_BC_PLAN.md

Date: 2026-08-04

Verdict: **REJECT**

The third revision resolves five of the seven rejection gates in substance, but it is not safe to implement as written. The mandatory/WDM minifilter coordinator still contains a real cyclic-wait race and is based on an incorrect statement about how `sc stop` reaches a minifilter driver. The exact `INITGUID` include recipe also fails to emit the built-in WFP layer GUID when followed literally. These are pre-work blockers, not implementation-time details.

No implementation source was edited during this review. The only repository file created is this review. Isolated probe output was written under `C:\Users\111\AppData\Local\Temp\opencode`.

## Evidence Reviewed

- Current plan: `PHASE_BC_PLAN.md:1-352`.
- Second rejection: `PHASE_BC_PLAN_REVIEW_2.md:1-137`.
- Current source: `driver/driver_entry.c`, `driver/device.c`, `driver/ioctl.c`, `driver/event_queue.c`, `driver/proc_notify.c`, `driver/reg_notify.c`, `driver/minifilter_skeleton.c`, `driver/wfp_skeleton.c`, and `driver/edrdrv.h`.
- Current build source: `CMakeLists.txt:160-232`, `cmake/FindWdkKm.cmake`, and `driver/build_driver.cmd`.
- Installed WDK 10.0.26100.0 headers: `km/fltKernel.h`, `km/fwpsk.h`, `km/fwpmk.h`, `km/ntddk.h`, `km/wdm.h`, `km/ndis.h`, `shared/fwpstypes.h`, `shared/fwpmtypes.h`, `shared/fwptypes.h`, `shared/guiddef.h`, `shared/initguid.h`, and `shared/sdkddkver.h`.
- Microsoft WDK documentation checked on 2026-08-04 for `PFLT_FILTER_UNLOAD_CALLBACK`, when `FilterUnloadCallback` is called, unregistering a minifilter, `FltUnregisterFilter`, `PsSetCreateProcessNotifyRoutineEx`, `CmUnRegisterCallback`, WFP object management, `FwpmTransactionAbort0`, `FwpmTransactionCommit0`, `FwpmEngineClose0`, and `FwpsCalloutUnregisterById0`.
- Existing temporary probe source/artifacts: `C:\Users\111\AppData\Local\Temp\opencode\edr_phase_bc_probe.c`, `mini.sys`, `wfp_guid.sys`, and `all_guid.sys`.
- Independent WFP probe rerun with MSVC 14.51 x64, WDK 10.0.26100.0 headers/libraries, the plan's exact target macros, command-line `/DINITGUID`, baseline libraries plus `fwpkclnt.lib`: compile and link succeeded as `review3_wfp.sys`.
- Independent literal include-order probe using `ntddk.h`, `ndis.h`, then `#define INITGUID`, then `fwpmk.h`/`fwpsk.h`: compile succeeded, but link failed with unresolved `FWPM_LAYER_ALE_AUTH_CONNECT_V4`.

## Findings

### 1. Critical: the mandatory/WDM handshake can deadlock inside `FltUnregisterFilter`

**References:** plan `PHASE_BC_PLAN.md:39-55,57-82,129-143,276-277,293-295,344-352`; installed `fltKernel.h:2016-2036,2517-2540`; Microsoft documentation, “Unregistering the Minifilter.”

**Observation:** The plan permits this interleaving:

1. The WDM path wins `RUNNING -> QUIESCING` and atomically claims the filter pointer because `ActiveFltUnloadCallbacks` is zero.
2. Before or while WDM calls `FltUnregisterFilter`, a mandatory `FilterUnloadCallback` enters and increments `ActiveFltUnloadCallbacks`.
3. Because WDM already claimed the pointer, the callback follows the plan's loser branch and waits first for `FltStoppedEvent` and then `StoppedEvent`.
4. WDM signals `FltStoppedEvent` only after `FltUnregisterFilter` returns.

The plan asserts that “FltMgr serialization” makes this safe, but neither the installed declaration nor the checked WDK documentation provides that serialization guarantee. The documentation instead states that `FltUnregisterFilter` unregisters callbacks and may wait for outstanding filter rundown references. A `FilterUnloadCallback` that is currently executing is callback code in the same filter lifetime. The plan therefore has not excluded `FltUnregisterFilter` waiting for that callback while the callback waits for `FltUnregisterFilter` to signal `FltStoppedEvent`.

**Risk:** A concurrent WDM/mandatory unload can hang permanently. Because both unload initiators are synchronous and the plan intentionally never returns before `STOPPED`, the timeout-free event waits make the deadlock unrecoverable except by bugcheck or reboot.

**Required correction before implementation:** Remove the callback/WDM cross-wait protocol. Use one unload topology with no path calling `FltUnregisterFilter` while another entered `FilterUnloadCallback` waits for that call to finish. The revised plan must provide a state-transition table for WDM-first, mandatory-first, and nonmandatory-first interleavings and identify the sole thread that invokes `FltUnregisterFilter`. It must justify every wait using a documented lifetime guarantee. If simultaneous WDM and FltMgr initiators cannot be shown to occur, remove the invented collision machinery rather than depending on an undocumented serialization claim.

### 2. Critical: the coordinator is based on the wrong service-stop path and leaves mandatory semantics internally inconsistent

**References:** plan `PHASE_BC_PLAN.md:43-48,50-55,74-82,140-143,255,276,306,336-337`; installed `fltKernel.h:2016-2036,2273`; Microsoft documentation, “When the FilterUnloadCallback Routine Is Called” and `PFLT_FILTER_UNLOAD_CALLBACK`.

**Observation:** The plan says a normal SCM stop reaches WDM `DriverUnload`, while `fltmc unload` reaches `FilterUnloadCallback`. WDK documentation says otherwise for a registered minifilter: `fltmc unload` is nonmandatory, while `sc stop`, `net stop`, and `SERVICE_CONTROL_STOP` are mandatory unloads that call `FilterUnloadCallback`; mandatory unload cannot be failed. The optional `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP` flag changes service-stop behavior, but the plan neither selects that flag nor reconciles it with the required `sc stop` path.

The plan also says the mandatory callback “calls `FltUnregisterFilter` exactly once as required” but describes that callback as claiming the pointer and then waiting for whole teardown. The checked WDK guidance requires the unload callback itself to call `FltUnregisterFilter`, perform global cleanup, and return. Calling it from the callback is correct; treating a later WDM `DriverUnload` as a normal independent participant in the same stop is not supported by evidence in the plan.

The fail-stop policy is the only honest response to a persistent deregistration failure once mandatory unload or `DriverUnload` has begun: neither operation offers a recoverable unload-failure return. However, the current cyclic wait can prevent the coordinator from ever reaching that policy.

**Risk:** Tests and ownership decisions are designed around an unload route that does not match FltMgr's documented service-stop behavior. The implementation could recurse into overlapping teardown, wait for a WDM callback that is not the initiating path, or attempt to impose failure semantics that mandatory unload does not provide.

**Required correction before implementation:** Make mandatory `FilterUnloadCallback` the documented `sc stop` whole-driver teardown path. State whether `DriverUnload` is expected after successful mandatory callback processing and cite the basis; regardless, make any later `DriverUnload` a strictly passive idempotent observation, not a concurrent co-owner required for progress. Retain `STATUS_FLT_DO_NOT_DETACH` only for nonmandatory unload. If service stop is intentionally disabled instead, set and test `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP` and define a different supported unload mechanism; that would be a material design change.

### 3. High: minifilter load/start serialization is asserted but not fully specified

**References:** plan `PHASE_BC_PLAN.md:29-37,129-143`; installed `fltKernel.h:2517-2540`; Microsoft documentation, “When the FilterUnloadCallback Routine Is Called.”

**Observation:** The revised plan correctly initializes callback-visible state before `FltRegisterFilter`, calls `FltStartFiltering`, unregisters on start failure, withholds device publication, and states that start and unregister cannot overlap. This fixes the prior unsafe local-pointer sequence in intent. However, the mechanism is incomplete: the lifetime singleton lists `StoppedEvent` and `FltStoppedEvent`, but the initialization section relies on a separate “DriverEntry load/rollback completion event” that is neither included in the singleton nor assigned a signal/wait protocol. It also proposes handling a mandatory callback before `RUNNING`, although the checked WDK documentation states that if `DriverEntry` returns failure, FltMgr does not call `FilterUnloadCallback`, and the plan does not establish when a service stop can actually enter that callback while `DriverEntry` is still active.

**Risk:** Implementers still have to invent synchronization around `LOADING`, `FltStartFiltering`, stop requests, and rollback. Adding a mutex or event ad hoc can deadlock with the mandatory callback or permit start-after-stop.

**Required correction before implementation:** Define the actual lifecycle primitive and complete state table. Specify who signals load completion on every successful and failed `DriverEntry` exit, whether FilterUnload can observably enter during `LOADING`, and which documented condition proves it. Never hold a lifecycle mutex across `FltStartFiltering`, `FltUnregisterFilter`, or a wait that can require FltMgr callback progress unless reentrancy is explicitly excluded.

### 4. High: the prose-prescribed `INITGUID` placement fails the exact link probe

**References:** plan `PHASE_BC_PLAN.md:217-249`; installed `guiddef.h:55-66`, `initguid.h:15-16`; temporary `edr_phase_bc_probe.c:34-40`; independent `review3_initguid_order.c` probe.

**Observation:** The recorded WFP and ALL artifacts are credible evidence that `fwpkclnt.lib` is sufficient and `netio.lib` is unnecessary for the selected API set. The independent rerun also compiled and linked with baseline libraries plus only `fwpkclnt.lib`. The target values are credible: `_WIN32_WINNT=0x0A00` exposes the RS1-guarded disposition declarations in this WDK, `NTDDI_VERSION=0x0A000002` equals `NTDDI_WIN10_RS1`, and `ndis.h` explicitly instructs generic kernel code to define `NDIS630`.

The GUID recipe is not yet exact. The plan's include order is `ntddk.h`, `ndis.h`, `fwpmk.h`, `fwpsk.h` and says one translation unit defines `INITGUID` “before `fwpmk.h`.” Defining `INITGUID` after `ntddk.h`/`ndis.h` but immediately before `fwpmk.h` compiled yet failed to link on `FWPM_LAYER_ALE_AUTH_CONNECT_V4`. `guiddef.h` had already defined `DEFINE_GUID` as an extern declaration. The successful recorded/rerun probe used command-line `/DINITGUID`, which makes it active before the first header and is not equivalent to the prose recipe.

**Risk:** An implementation following the include paragraph literally will reproduce the unresolved built-in layer GUID. Defining `INITGUID` globally for all translation units would avoid that error but create unnecessary GUID definitions broadly and violate the stated single-owner contract.

**Required correction before implementation:** State one exact proven pattern for the sole WFP GUID-owner translation unit: either define `INITGUID` before the first header in that translation unit, or include `initguid.h` at the correct point that deliberately redefines `DEFINE_GUID`, then compile/link that exact source arrangement. Do not pass `/DINITGUID` to every driver source. Preserve the proven library sets: MINIFILTER adds `fltMgr.lib`; WFP adds `fwpkclnt.lib`; ALL adds both; `netio.lib` is not required by the probed API set.

### 5. Medium: WFP cleanup is implementable, but ownership wording must not treat IDs as proof of publication

**References:** plan `PHASE_BC_PLAN.md:156-175,267-268,279`; installed `fwpmk.h:3371-3386,3467-3494,3876-3892,4059-4085,4175-4192`; installed `fwpsk.h:2585-2643`; Microsoft WFP object-management documentation.

**Observation:** The proposed dynamic session, explicit add/delete transactions, separate runtime/management IDs, commit-only publication, successful abort semantics, engine-close fallback, and runtime-unregister-last order are implementable. WFP documentation confirms that ending a dynamic session first aborts an active transaction and removes objects added through that session. It also confirms that the driver cannot unload until runtime callouts are successfully unregistered.

The phrase “retain all IDs/ownership” after uncertain commit is conservative but must not turn a provisional output ID into proof that an object was published. The session handle is the authoritative cleanup capability in that state. Repeating `FwpmTransactionAbort0` after a failed abort can legitimately report no transaction in progress if the first operation actually completed despite a lost/uncertain reply; blindly treating every non-success as persistent ownership failure would produce a false fail-stop. Similar already-absent/not-found results need state-aware handling rather than unconditional success or unconditional fatality.

**Risk:** Fault injection at response boundaries can produce false leaks, invalid repeated transaction operations, or unnecessary bugchecks even though dynamic-session close can prove cleanup.

**Required implementation contract:** Track transaction state separately from object IDs and engine-handle ownership. After any uncertain commit/abort outcome, preserve the engine handle and use successful `FwpmEngineClose0` as the authoritative dynamic-management cleanup result. Do not issue explicit deletes on merely provisional IDs unless publication is confirmed. Only clear the runtime ID after successful runtime unregister or a specifically documented already-absent result whose meaning is validated. This is not a rejection blocker if incorporated into the stage-6 design before coding that module.

### 6. Medium: remove-lock and pending-IRP ordering is feasible but creates strict completion obligations

**References:** plan `PHASE_BC_PLAN.md:57-72,108-112,196-203,274-277`; current `driver/event_queue.c:94-115,208-226,233-295,298-352,359-412`; installed `wdm.h:35550-35636`.

**Observation:** Unpublishing the link, marking the queue stopping, canceling pending FETCH IRPs, and only then calling `IoReleaseRemoveLockAndWait` is a feasible quiesce order. Holding one remove-lock acquisition for each pended FETCH protects the device extension while its cancel/completion routine executes. `IoReleaseRemoveLockAndWait` is PASSIVE-only and blocks until all acquired references are released, matching the planned coordinator context.

The new remove lock does not itself quiesce callbacks, and it does not represent user handle lifetime. Its safety depends on every immediate, pending, producer-completed, canceled-before-pend, cancel-routine, and unload-canceled IRP path releasing exactly its own acquisition, after its last access to the device extension. The plan's step 3/4 ordering is necessary: waiting before actively canceling pended FETCH requests would hang. The initial remove-lock lifetime/tag semantics also need to follow the WDK contract exactly; do not add a second unexplained “lifetime reference” on top of the lock's initialized removal reference.

**Risk:** A single missing release hangs unload; an early release permits device-extension deletion while cancellation/completion still runs; a double release corrupts remove-lock accounting.

**Required implementation-time checks:** Centralize or mechanically audit IRP completion ownership, use the same acquisition tag on release, release only after the last extension access, and test all cancel/detach races under Driver Verifier. Keep policy destruction after remove-lock drain and all non-dispatch producer deregistration.

## Seven-Gate Disposition

| Gate from second rejection | Result | Evidence-based disposition |
|---:|---|---|
| 1. Whole-driver unload coordinator and failure policy | **Failed** | Nonmandatory `STATUS_FLT_DO_NOT_DETACH` is WDK-correct, and fail-stop avoids impossible unload-failure semantics, but the WDM/mandatory collision protocol has a cyclic wait and misidentifies the normal `sc stop` path. |
| 2. Minifilter register/start serialization | **Failed** | Initialization order is correct in intent, but the load-completion primitive and legal interleavings are not actually specified, and the design is entangled with the failed unload coordinator. |
| 3. WFP classify truth table and reauthorization | **Passed** | The table never weakens incoming BLOCK, never writes without `FWPS_RIGHT_ACTION_WRITE`, clears the right only when creating BLOCK, and reads `FWP_CONDITION_FLAG_IS_REAUTHORIZE` from typed `FWPS_FIELD_ALE_AUTH_CONNECT_V4_FLAGS`. |
| 4. WFP transactional publication/cleanup ownership | **Passed with implementation clarification** | Dynamic-session transaction and close-before-runtime-unregister ordering are safe and implementable; provisional IDs and uncertain transaction replies must be tracked as described in finding 5. |
| 5. Process/registry unregister failures | **Passed** | Status-returning unregister, ownership retention, bounded retry at permitted IRQL, no queue/policy free, and persistent fail-stop prevent return with live callbacks. Process removal is documented to wait for in-flight callbacks. `CmUnRegisterCallback` must not be called from its callback; the coordinator is external and PASSIVE. |
| 6. Exact target macros and feature link inputs | **Failed narrowly** | RS1/NDIS macros and `fltMgr.lib`/`fwpkclnt.lib`/no-`netio.lib` results are credible and independently supported. The stated translation-unit `INITGUID` placement is ambiguous and the literal post-`ntddk.h` placement fails to link. |
| 7. Feasible fault/tests after removing policy allocation fault | **Passed** | Fixed policy snapshots require no driver allocation injection; external I/O-manager buffer failure remains environmental. Queue/pending allocations, unregister failures, WFP failure boundaries, remove-lock races, unload initiators, and generation-unchanged assertions are feasible, subject to correcting the unload harness topology. |

## Required Changes Before Implementation

1. Replace the mandatory/WDM minifilter ownership handshake with a no-cross-wait design and provide a complete interleaving/state table that excludes `FltUnregisterFilter` waiting on a callback that is waiting on it.
2. Correct the service-stop model: `sc stop` is a mandatory `FilterUnloadCallback` path for a normally registered minifilter. Make that callback own complete teardown, or explicitly select and design around `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP`.
3. Specify the actual minifilter load/start synchronization primitive, every signal path, and evidence for any claimed unload entry during `DriverEntry`; do not leave a referenced load-completion event undefined.
4. Fix and reprobe the exact one-translation-unit GUID-definition pattern. `INITGUID` must take effect before `DEFINE_GUID` is first established, or `initguid.h` must deliberately reset it. Do not apply `/DINITGUID` globally.
5. Update unload tests to reflect the documented topology: `fltmc unload` is the rejected nonmandatory path; `sc stop`/service control is the mandatory callback path; any direct/concurrent WDM invocation must use a justified kernel harness rather than being assumed to be SCM behavior.

## Implementation-Time Checks

- Preserve the WFP truth table exactly; validate fixed-value index bounds and `FWP_UINT32` before reading FLAGS, and preserve all incoming action/rights fields unless this callout creates BLOCK.
- Track WFP transaction-open state, confirmed publication, provisional IDs, dynamic engine ownership, and runtime registration as distinct facts. Treat successful dynamic-engine close as authoritative management cleanup after uncertain transaction outcomes.
- Keep classify code/data and policy reader paths nonpaged and allocation-free; release policy pins before queue push.
- Verify `FwpsCalloutUnregisterById0` completion/rundown behavior in the target VM under classify load; never unload after an unsuccessful runtime unregister.
- Clear process queue and registry queue/cookie ownership only after confirmed unregister. Never invoke either unregister routine from its own callback.
- Audit every remove-lock acquisition to exactly one release across synchronous completion, pending FETCH completion, cancellation, unload cancellation, and allocation failure. Run the races under Driver Verifier.
- Ensure queue producer gating is checked under synchronization that prevents a callback from passing the gate before teardown and touching destroyed queue/policy state afterward; unregister/rundown remains the authoritative drain.
- Use `fltKernel.h` as the minifilter translation unit's primary kernel header and avoid incompatible include composition with the shared `edrdrv.h` until an exact feature build proves the final arrangement.
- Build and link NONE, MINIFILTER, WFP, and ALL from both CMake and `build_driver.cmd` with identical target macros and exact feature libraries. Inspect the generated command lines, not only CMake variables.
- Retain deterministic fault injection only for driver-owned allocations and API boundaries. Do not add policy allocation solely to manufacture a removed test.

## Final Decision

**REJECT.** Gates 1, 2, and the GUID-definition portion of gate 6 remain unsatisfied. Implementation must not begin until the unload topology is rewritten around documented mandatory service-stop behavior, the cyclic wait is removed, minifilter start synchronization is concrete, and the exact single-owner `INITGUID` arrangement links under the prescribed include order.
