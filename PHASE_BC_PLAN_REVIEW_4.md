# Fourth Independent Pre-Work Review of PHASE_BC_PLAN.md

Date: 2026-08-04

Verdict: **APPROVE WITH REQUIRED CHANGES**

The fourth revision resolves the third review's unload-topology, service-stop, initialization-race, and `INITGUID` blockers. The plan is close to executable, but one control-device lifetime gap must be closed before implementation: draining active IRPs does not account for an already-open device handle whose file/device-object reference can outlive `IoDeleteDevice` and the mandatory minifilter unload callback. Two narrow plan corrections are also required: make `RUNNING` precede external device publication, and correct the reported GUID probe's API-coverage claim.

No implementation source was edited. This review is the only repository file added.

## Findings

### 1. High, blocker: mandatory unload does not account for open control-device file references

**References:** plan `PHASE_BC_PLAN.md:58-65,80-91,190-196,276-283`; current source `driver/device.c:26-47,50-58`, `driver/ioctl.c:10-17`, and `user/collector_driver.cpp:104-187`; installed `wdm.h:35504-35506,35534-35563,35624-35629`; Microsoft documentation for `IoDeleteDevice` and remove locks.

**Observation:** The plan gives each CREATE, CLOSE, and DEVICE_CONTROL IRP a remove-lock acquisition only for the duration of that IRP. A successful CREATE therefore leaves no remove-lock acquisition representing the resulting open file object. The current collector normally keeps the control device open while running and repeatedly issues a pending FETCH (`collector_driver.cpp:113-187`). Other administrative clients can open the secured device and hold it without an outstanding IOCTL.

The planned unload sequence deletes the link, cancels pending FETCH IRPs, drains active dispatches with `IoReleaseRemoveLockAndWait`, and finally calls `IoDeleteDevice`. Microsoft documents that `IoDeleteDevice` only deletes immediately when no outstanding references remain; otherwise it marks the device delete-pending and deletion occurs after references are released. The installed remove-lock contract likewise counts only reasons the driver explicitly acquires.

**Inference:** The planned drain can complete while a file object still references the control device. `IoDeleteDevice` can then return with the device object delete-pending. In MINIFILTER/ALL, the mandatory `FilterUnloadCallback` cannot reject unload and the checked FltMgr documentation says the minifilter is unloaded after that callback. The plan has not established that a later cleanup/close of the surviving file object cannot require this driver's dispatch code or device extension after image unload. The statement that device deletion is the final stateful operation is therefore insufficient by itself.

**Risk:** An open idle handle can leave a device/file-object lifetime extending beyond the sole mandatory unload owner, potentially causing callback into unloaded code or access to deleted state. At minimum, the mandatory stop behavior with an open handle is unspecified and untestable as written.

**Required plan change before implementation:** Add one explicit open-file lifetime contract:

1. Register `IRP_MJ_CLEANUP` and distinguish per-IRP dispatch acquisitions from one long-lived acquisition/count for each successful CREATE.
2. Reject new CREATE requests once quiescing starts. Publish the open lifetime only after CREATE has committed success, and release it exactly once from CLEANUP, not CLOSE, so duplicated handles are covered by file-object cleanup semantics.
3. During teardown, delete the link and mark quiescing first, cancel pending FETCH IRPs so the normal collector wakes and closes its handle, then prove all open-file lifetimes and active dispatch/pending acquisitions have drained before policy/queue destruction and `IoDeleteDevice`.
4. Define the noncooperative-client policy. Because mandatory FilterUnload cannot return failure safely, teardown must either wait for cleanup or use a bounded pre-wait followed by the existing fail-stop policy; it must not return success with an open-file lifetime. Do not call an unbounded `IoReleaseRemoveLockAndWait` and simultaneously claim bounded fail-stop unless the open-count precondition is checked separately.
5. Add MINIFILTER and ALL VM tests for service stop with the normal collector's pending FETCH, an open idle handle, a duplicated handle, cleanup racing cancellation, and attempted CREATE after quiesce. Add equivalent NONE/WFP coverage for consistency.

This is a contained device-lifetime addition to the existing remove-lock design. It does not require changing the compile-time unload topology.

### 2. Medium, required: `RUNNING` is set after the operation described as final device publication

**References:** plan `PHASE_BC_PLAN.md:54-59,119-127,188-193`; current source `driver/device.c:39-47`.

**Observation:** The plan's invariant says the DOS link is absent and `DO_DEVICE_INITIALIZING` remains set until initialization is complete. Startup step 7 instead says to create/publish the link, clear `DO_DEVICE_INITIALIZING` as the final publication operation, and then set `RUNNING`. Once the link exists and the flag is clear, user mode can enter CREATE/IOCTL dispatch before the later state write.

**Inference:** This does not recreate the rejected FltMgr `LOADING` race because all callback-visible modules are already initialized. It does, however, contradict the stated publication invariant and requires implementers to guess whether dispatch accepts `INITIALIZING` or requires `RUNNING`.

**Required plan change before implementation:** Set all callback-visible and lifecycle state, including `RUNNING`, before external publication. Create the DOS link only after that state is ready, and clear `DO_DEVICE_INITIALIZING` last. If link creation fails, restore a non-running rollback state before reversing modules. Dispatch must reject access unless publication/running state permits it. Do not add a load-completion event or unload-during-DriverEntry protocol.

### 3. Low, required evidence correction: the review4 GUID probe did not cover every API claimed by the plan

**References:** plan `PHASE_BC_PLAN.md:250-266`; probe `C:\Users\111\AppData\Local\Temp\opencode\review4_wfp_guid_probe.c:1-72`.

**Observation:** The probe uses the exact literal first-definition arrangement:

```c
#define INITGUID
#include "edrdrv.h"
```

It references `FWPM_LAYER_ALE_AUTH_CONNECT_V4`, dynamic engine open/close, runtime callout register/unregister, transaction begin/commit/abort, management callout add, filter add, pointer-backed weight, `IN_ADDR`, and `RtlIpv4AddressToStringA`. It does not reference a custom sublayer add/delete operation or any management callout/filter/sublayer delete API, despite `PHASE_BC_PLAN.md:266` claiming register/add/delete coverage.

The existing source, object, and SYS artifacts are present. I independently compiled the unchanged probe with MSVC 14.51.36231, WDK 10.0.26100.0 headers plus the documented 10.0.28000.0 shared-header fallback, and the exact `_AMD64_`, `_WIN32_WINNT`, `WINVER`, `NTDDI_VERSION`, and `NDIS630` macros. I then linked it with only the baseline libraries plus `fwpkclnt.lib`; `review4_independent.sys` linked successfully without command-line `INITGUID` and without `netio.lib`.

**Disposition:** The literal first-definition pattern and selected library conclusion are validated. Correct the plan's probe description to list only the APIs actually referenced. Treat full WFP/ALL project builds, including sublayer and delete APIs, as the implementation gate already required by the plan rather than as completed probe evidence.

## Passed Review Areas

### Compile-time unload topology and service model

The four-feature table at `PHASE_BC_PLAN.md:30-37` is internally consistent and matches the checked FltMgr service-stop model:

| Build | `DriverUnload` assignment | Whole-driver stop owner | Disposition |
|---|---|---|---|
| NONE | `EdrWdmDriverUnload` | WDM DriverUnload | Pass |
| WFP | `EdrWdmDriverUnload` | WDM DriverUnload | Pass |
| MINIFILTER | NULL/unassigned | Mandatory FilterUnloadCallback | Pass subject to finding 1 |
| ALL | NULL/unassigned | Mandatory FilterUnloadCallback | Pass subject to finding 1 |

The source currently assigns `DriverUnload` unconditionally and publishes the control device early (`driver/driver_entry.c:39-58`, `driver/device.c:39-47`), but the plan explicitly replaces both behaviors. A `SERVICE_FILE_SYSTEM_DRIVER` package with FltMgr dependency and normal service-stop support is compatible with mandatory FilterUnload ownership. NONE/WFP can continue using the legacy control-device plus WDM DriverUnload model even if packaged as file-system-driver service variants, subject to actual four-package load/stop tests.

No WDM/FilterUnload collision or later WDM progress dependency remains in MINIFILTER/ALL. This removes the review-3 cyclic wait. The compile-time assignment must be verified in source, symbols/disassembly, and all generated command lines as planned.

### Mandatory versus nonmandatory unload

The immediate `STATUS_FLT_DO_NOT_DETACH` return for nonmandatory unload, with no state or registration change, matches Microsoft documentation. `fltmc unload` is nonmandatory. `sc stop`, `net stop`, and `ControlService(...SERVICE_CONTROL_STOP...)` are mandatory and cannot be rejected. The plan correctly reserves whole teardown for the mandatory path and does not set `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP`.

The failure policy is also coherent: after mandatory/WDM teardown starts, persistent callback/callout deregistration cannot be converted into a recoverable unload failure, so ownership is retained and fail-stop prevents return into unsafe image removal.

### Teardown ordering and self-deadlock review

Subject to the open-file correction, the sequence is sound:

1. Stop publication and dispatch reachability; cancel pending FETCH; drain dispatch ownership.
2. Remove WFP management state and unregister the runtime callout last within WFP; unregister process and registry callbacks.
3. Call `FltUnregisterFilter` exactly once from mandatory FilterUnloadCallback.
4. Destroy policy and queue only after all producer/rundown authorities have completed.
5. Delete the control device last and perform no extension access afterward.

The previous self-deadlock is gone because no WDM unload path exists in minifilter builds and no second owner waits on FilterUnloadCallback. Calling `FltUnregisterFilter` from the callback is the documented pattern. The checked documentation says it unregisters callbacks, tears down instances and contexts, invokes teardown/cleanup callbacks, and waits for outstanding filter rundown references. Therefore all instance/context teardown callbacks must obey the same producer gate and must not wait on the currently executing unload callback or on state destroyed before unregister returns.

WFP/proc/reg teardown before Flt unregister does not create an inherent cycle in the planned feature set because file callbacks do not wait for those unregister operations. Implementation must preserve that independence and must not call proc/reg unregister from their own callbacks.

### Initialization, start, and rollback

The revision appropriately removes the invented `LOADING` collision protocol. DriverEntry initializes all callback-visible globals before `FltRegisterFilter`, calls `FltStartFiltering`, and uses DriverEntry rollback if registration/start or later pre-publication work fails. Microsoft documentation confirms that FilterUnloadCallback is not called when DriverEntry returns failure. No checked source establishes a supported external service-stop callback racing an incomplete DriverEntry, so declining to invent synchronization for that race is reasonable.

Rollback ownership is executable: unregister the filter exactly once after successful registration, then reverse WFP/proc/reg/queue/device initialization while retaining ownership or fail-stopping on persistent deregistration failure. Finding 2 only changes the final publication state order.

### WFP ownership and teardown

The revision now separates engine-handle ownership, transaction state, confirmed publication, provisional IDs, management IDs, and runtime callout ID. Commit success is the only proof of transaction publication. After uncertain commit/abort outcomes, the dynamic session handle, not provisional IDs, remains the authoritative cleanup capability; explicit deletion is limited to confirmed state. Management cleanup or successful dynamic engine close precedes runtime unregister. A failed runtime unregister retains ownership and prevents image unload.

This resolves review 3's ownership clarification. Implementation-time fault handling must remain state-aware: do not treat a repeated abort's no-transaction result as independent proof of publication or leakage, and clear IDs/handles only after the API result and current ownership state justify it.

### Exact target and GUID arrangement

The target table is coherent for Windows 10 RS1 x64: `_AMD64_`, `_WIN32_WINNT=0x0A00`, `WINVER=0x0A00`, `NTDDI_VERSION=0x0A000002`, and `NDIS630`. The feature libraries are correctly partitioned as baseline only, `fwpkclnt.lib`, `fltMgr.lib`, or both. The independent probe confirms that the selected WFP symbols and `RtlIpv4AddressToStringA` link without `netio.lib` for the probed API set.

Defining `INITGUID` literally before the first include in the sole WFP translation unit fixes review 3's failed post-`ntddk.h` recipe. No global `/DINITGUID` is needed or permitted. The final WFP and ALL project command lines must still prove exactly one definition owner.

## Required Changes Before Implementation

1. Add and test explicit successful-CREATE through CLEANUP control-device lifetime ownership; do not return from mandatory FilterUnload with an open file-object lifetime.
2. Set `RUNNING` before DOS-link publication and clear `DO_DEVICE_INITIALIZING` last; specify rollback if link publication fails.
3. Correct the review4 probe description so it does not claim sublayer/delete API coverage that the probe source lacks.

These changes are narrow and do not require a fifth architecture revision. Implementation may proceed once they are incorporated into the working plan or treated as binding addenda to it.

## Implementation-Time Checks

- Prove the four compile-time unload variants by inspecting `DriverObject->DriverUnload`, registration callbacks, imports, generated compile/link lines, service configuration, and actual VM stop behavior.
- Exercise nonmandatory `fltmc unload` before and during traffic and verify byte-for-byte/state-counter evidence of no state change.
- Audit every per-IRP and per-open lifetime acquisition to one release. Include cancel-before-pend, producer completion, unload cancellation, CLEANUP/CLOSE ordering, duplicated handles, and late CREATE under Driver Verifier.
- Ensure no callback or teardown helper reads extension/global state after `IoDeleteDevice`; copy return diagnostics to stack/static storage first.
- Verify all minifilter instance/context cleanup callbacks complete without waiting on FilterUnloadCallback and finish before queue/policy destruction.
- Keep WFP management cleanup authoritative before runtime unregister; retain engine/runtime ownership on failure and run every transaction response boundary under fault injection.
- Independently build and link final NONE, MINIFILTER, WFP, and ALL binaries from both CMake and `build_driver.cmd`; the isolated GUID probe does not replace those builds.
- Resolve the existing WDK 10.0.26100.0 missing `specstrings_strict.h` dependency consistently in both build systems. The independent probe required the same 10.0.28000.0 shared-header fallback reported by the plan.
- Run mandatory stop under active file, process, registry, WFP classify, policy-reader, pending FETCH, cancel, and open-idle-handle load. A successful command return alone is not proof of callback rundown or object deletion.

## Final Decision

**APPROVE WITH REQUIRED CHANGES.** The fourth revision is architecturally implementable and resolves all four review-3 blockers. Before coding, bind the control-device file-object lifetime to teardown, move `RUNNING` before publication, and correct the probe evidence statement. The remaining listed items are implementation-time verification checks, not additional pre-work blockers.
