# Independent Pre-Work Review of PHASE_BC_PLAN.md

Date: 2026-08-04

Verdict: **REJECT**

The plan must be revised and reviewed again before implementation. It contains multiple unload, initialization, WFP authorization, policy-publication, and event-semantics defects that can produce a nonfunctional minifilter, an unload failure or crash, unauthorized WFP action writes, transient enforcement of stale policy, and misleading audit events.

## Evidence Reviewed

- Plan: `PHASE_BC_PLAN.md`.
- Shared protocol: `common/edr_ioctl.h`, `common/edr_event.h`.
- Driver: every current `driver/*.c` file and `driver/edrdrv.h`.
- User mode: `user/collector_driver.cpp`, `user/config.h`, `user/config.cpp`, `user/event_bus.h`, `user/event_bus.cpp`, `user/rule_engine.cpp`, `user/rule_engine.h`, `user/main.cpp`, and `user/collector.h`.
- Build/deployment: `CMakeLists.txt`, `cmake/FindWdkKm.cmake`, `driver/build_driver.cmd`, and `deploy/deploy_to_vm.ps1`.
- Tests: the current `tests/*.cpp` set, including `tests/native_tests.cpp`.
- Installed WDK 10.0.26100.0 headers: `km/fltKernel.h`, `km/fwpsk.h`, `km/fwpmk.h`, `km/ntddk.h`, `shared/fwpstypes.h`, `shared/fwpmtypes.h`, `shared/fwptypes.h`, and `shared/ip2string.h`.
- Microsoft driver documentation was checked for `FilterUnloadCallback`, `FltUnregisterFilter`, `FltStartFiltering`, `FltGetFileNameInformation`, WFP classify rights, management callout IDs, and minifilter installation.

## Findings

### 1. Critical: The minifilter unload model is reversed and leaves no correct FltMgr unload path

**References:** plan lines 144-146, 174, 239, 393, and 441; source `driver/minifilter_skeleton.c:42-49,67-72`; source `driver/driver_entry.c:61-77`; installed `fltKernel.h:2016-2036,2315-2342,2527-2532`; Microsoft documentation for `PFLT_FILTER_UNLOAD_CALLBACK`, `FltUnregisterFilter`, and "When the FilterUnloadCallback Routine Is Called."

**Observation:** The plan says that `FltUnregisterFilter` synchronously invokes `FilterUnloadCallback`, and therefore changes `EdrMiniUnload` to return success without unregistering. The checked WDK header describes `FilterUnloadCallback` as the callback called before FltMgr unloads the filter. Microsoft documentation explicitly says that this callback must call `FltUnregisterFilter`. The `FltUnregisterFilter` contract instead says it unregisters callbacks and tears down instances; it does not say it invokes `FilterUnloadCallback`. Service stop and `fltmc unload` enter through `FilterUnloadCallback`, not through the plan's `EdrMinifilterSkeletonUnload` helper. The current source's two unregister sites are unsafe as written, but the plan removes the unregister from the wrong site.

**Risk:** A FltMgr-initiated unload can return from `EdrMiniUnload` while the filter remains registered, or normal `DriverUnload` can race/double-clean global state depending on how the combined WDM/minifilter unload sequence is reached. Either outcome is unacceptable in a kernel driver and can cause unload failure, callbacks into unloaded code, double unregister, or queue lifetime violations.

**Required plan correction:** Define one idempotent minifilter teardown routine and one ownership/state transition. `FilterUnloadCallback` must invoke that teardown and call `FltUnregisterFilter` exactly once. The WDM `DriverUnload` path may call the same idempotent routine, but it must observe that the filter pointer has already been atomically claimed/cleared. Document and test both `sc stop edrdrv` and `fltmc unload edrdrv`, plus repeated stop/unload attempts. Do not claim that `FltUnregisterFilter` invokes `FilterUnloadCallback`.

### 2. Critical: The planned minifilter never starts filtering

**References:** plan lines 174, 393, and implementation step 4 at line 423; source `driver/minifilter_skeleton.c:62-65`; installed `fltKernel.h:2517-2540`; Microsoft `FltStartFiltering` documentation.

**Observation:** Section 3.2 specifies only `FltRegisterFilter`. It never calls `FltStartFiltering`. The WDK exposes these as separate operations, and the documentation states that `FltStartFiltering` is what makes the registered minifilter attach to volumes and receive I/O. It can begin delivering callbacks before the call returns.

**Risk:** The feature can build and the service can report RUNNING while no create or set-information callback is delivered. All file monitoring and blocking acceptance tests would fail.

**Required plan correction:** After all callback-visible globals are initialized and after successful `FltRegisterFilter`, call `FltStartFiltering`. If it fails, atomically clear callback-visible state, call `FltUnregisterFilter`, clear the filter pointer, and return the failure. Add a static-review item and a VM assertion that the instance is attached and callbacks are observed, not merely that the service is running.

### 3. Critical: The WFP classify rights handling violates the classify contract

**References:** plan lines 184, 190-194, and 395; source `driver/wfp_skeleton.c:29-44`; installed `fwpsk.h:2419-2427`; installed `shared/fwpstypes.h:216-230`; Microsoft `FWPS_CALLOUT_CLASSIFY_FN1` documentation.

**Observation:** The plan says to set `ClassifyOut->rights |= FWPS_RIGHT_ACTION_WRITE` before writing BLOCK. A callout does not grant itself this right. It must first test whether `FWPS_RIGHT_ACTION_WRITE` is present. The WFP documentation also requires clearing that right after setting `FWP_ACTION_BLOCK`. The plan writes PERMIT on early and normal paths without specifying a rights check and never clears the right after BLOCK.

**Risk:** The callout can overwrite an action when a higher-priority filter has removed action-write authority, defeating WFP arbitration. Failing to clear the right after a terminating block can also allow a later callout to override the decision. This is an enforcement-correctness and interoperability defect.

**Required plan correction:** At classify entry, if action-write is absent, do not modify `actionType`; only perform telemetry if that is intentionally supported. If it is present, set PERMIT or BLOCK as appropriate. After BLOCK, clear `FWPS_RIGHT_ACTION_WRITE`. Specify behavior for reauthorization and for filters that arrive with a preexisting action. Add unit/static checks and a VM interoperability test with a higher-weight filter that clears action rights.

### 4. Critical: The WFP teardown uses the runtime registration ID as a management object ID

**References:** plan lines 196-217 and 395; source `driver/wfp_skeleton.c:24-26,56-65`; installed `fwpsk.h:2512-2543,2596-2606`; installed `fwpmk.h:4059-4076`; installed `shared/fwpmtypes.h:422-431`; Microsoft `FwpmCalloutAdd0` and `FwpmCalloutDeleteById0` documentation.

**Observation:** `FwpsCalloutRegister1` returns the runtime callout registration ID used by `FwpsCalloutUnregisterById0`. `FwpmCalloutAdd0` has a separate output parameter for the management callout object's ID, which is the ID required by `FwpmCalloutDeleteById0`. The plan passes `NULL` to `FwpmCalloutAdd0` and later supplies `g_ConnectCalloutId`, obtained from `FwpsCalloutRegister1`, to `FwpmCalloutDeleteById0`.

**Risk:** Explicit rollback/unload deletes the wrong object or returns `STATUS_FWP_CALLOUT_NOT_FOUND`. Cleanup then depends accidentally on dynamic-session close, and error paths can leave inconsistent state while the runtime callout is being unregistered.

**Required plan correction:** Store distinct IDs, for example `g_FwpsCalloutId`, `g_FwpmCalloutId`, and `g_FwpmFilterId`. Capture the output of `FwpmCalloutAdd0`. Delete the filter by its management filter ID, delete the management callout by its management callout ID (or key), unregister the runtime callout by its runtime ID, then close the engine. Apply the same distinct-ID discipline to every partial-init rollback branch and add fault-injection tests after each WFP initialization step.

### 5. High: Driver publication and module initialization/rollback ordering are incomplete

**References:** plan lines 132, 206, 226-239, 250, and 398; source `driver/device.c:26-47`; source `driver/driver_entry.c:39-58`; source `driver/proc_notify.c:181-190`; source `driver/reg_notify.c:192-204`.

**Observation:** `EdrCreateDevice` currently clears `DO_DEVICE_INITIALIZING` at `device.c:46`, before `EdrQueueInit` and before the proposed `EdrBlockListInit`. Thus IOCTL dispatch can become reachable while the queue lock, queue storage, and block-list lock are uninitialized. The plan says block-list init must occur before any IOCTL is reachable, but retains the current create-device sequence. Separately, current `DriverEntry` never calls `EdrProcNotifyRegister` or `EdrRegNotifyRegister`, despite the comments and the plan's claim that process/registry monitoring continues. Finally, optional init is only safe to ignore if each init function fully rolls itself back before returning failure and exposes no callback-visible partial state; this is not specified for all minifilter/WFP failure points.

**Risk:** An early user request can acquire an uninitialized spin lock or access a null queue. The claimed degraded process/registry functionality is not actually registered in the checked source. Partial feature initialization can leave callbacks or global pointers live even though `DriverEntry` reports success and treats the module as disabled.

**Required plan correction:** Keep the device non-public until queue, block policy, and all dispatch-visible state are initialized; move clearing of `DO_DEVICE_INITIALIZING` to the end of successful `DriverEntry` (or split device creation/publication). Explicitly decide whether process and registry callbacks are in scope and add their registration with reverse rollback if they are meant to work. Require every optional module init to provide all-or-nothing semantics, and track initialized states for unload. Add DriverEntry fault-injection tests at queue allocation, process registration, registry registration, Flt register/start, and every WFP step.

### 6. High: BLOCK defaults and the two-IOCTL update sequence can enforce unintended or stale policy

**References:** plan lines 52-57, 250, 270, 290-295, 332-335, 444-447; source `driver/event_queue.c:117-130`; source `user/main.cpp:381-409`; source `config/edr.config.json:2,22`; source `user/collector_driver.cpp:60-86,116-127`.

**Observation:** Expanding `EDR_ENABLE_KNOWN_MASK` to `0x1f` while retaining `Q->ConfigMask = EDR_ENABLE_KNOWN_MASK` enables BLOCK before user policy is established, contrary to the Config defaults that set `driverEnableBlock=false`. `TrySendConfig` sends SET_CONFIG first and block rules second, so enabling BLOCK can expose the previously installed table before replacement succeeds. Failure is only logged and collection continues with an unknown kernel policy. In addition, `user/main.cpp:394-409` starts the driver collector only when iMonitor did not start, so a successful iMonitor startup prevents the planned configuration push entirely.

**Risk:** Reconnect or future runtime reconfiguration can transiently enforce stale rules. A failed second IOCTL leaves blocking enabled with old policy. Depending on which collector starts, the kernel can retain its default mask indefinitely. The result is neither a defined fail-open nor a defined fail-closed policy.

**Required plan correction:** Default kernel enforcement to off independently of `KNOWN_MASK`; `KNOWN_MASK` is a validation mask, not a safe default policy. Define an atomic policy publication protocol. At minimum, disable BLOCK, replace/clear the table successfully, then publish the final enable mask, with explicit recovery if any step fails. Prefer one versioned policy IOCTL if atomic mask-plus-rules replacement is required. Separate driver configuration ownership from telemetry collector fallback selection so config is pushed whenever the driver is available, even if iMonitor is active. State and test exact fail-open/fail-closed behavior for startup, reconnect, partial IOCTL failure, agent exit, and old-driver compatibility.

### 7. High: File-delete and file-create event semantics are incorrect

**References:** plan lines 147-173, 317, 393, and VM tests at 405-407; installed `fltKernel.h:399-416`; installed `ntddk.h:4992-5010`; Microsoft `FltGetFileNameInformation` documentation.

**Observation:** The proposed pre-set-information callback treats the information class alone as a delete. It does not validate `SetFileInformation.Length` or `InfoBuffer`, does not test `FILE_DISPOSITION_INFORMATION.DeleteFile`, and does not test `FILE_DISPOSITION_INFORMATION_EX.Flags & FILE_DISPOSITION_DELETE`. Clearing disposition would therefore be reported as deletion. Because it emits in pre-op and has no post-op, a request that the file system rejects is also reported as a completed delete. The pre-create monitor similarly reports FILE_CREATE before success and treats `FILE_OPEN_IF` as creation even when it opens an existing file. The directory check uses requested create attributes, which do not reliably describe an existing target. `FILE_DELETE_ON_CLOSE` create options are not covered.

**Risk:** Audit records can assert that files were created/deleted when no such operation succeeded, and real delete-on-close paths can be missed. Security rules and VM validation based on these records become misleading.

**Required plan correction:** Inspect and length-check the correct disposition buffer and only treat set/delete intent as such when the delete bit is set. Use a post-operation callback and successful `IoStatus` to emit completed FILE_DELETE, with a clearly documented limitation if final namespace removal cannot be guaranteed at that point. Cover `FILE_DELETE_ON_CLOSE` or explicitly exclude it from the event contract. For FILE_CREATE telemetry, use post-create success and `IoStatus.Information` (`FILE_CREATED`, `FILE_SUPERSEDED`, and other deliberately selected outcomes) rather than only the requested disposition. Keep enforcement in pre-create, but separate enforcement-request semantics from successful monitoring semantics. Add tests for set true, set false, EX delete, EX do-not-delete, failed delete, delete-on-close, OPEN_IF-existing, OPEN_IF-new, directory, rename, hard link, and reparse/tunneled names.

### 8. High: Holding a spin lock for arbitrary path substring scans is not bounded or acceptably fast

**References:** plan lines 121-136, 321-323, and 396-397; source `driver/reg_notify.c:34-70`; installed `fltKernel.h:2749-2840`.

**Observation:** The plan calls file matching "lock内不做任何慢操作," but proposes scanning up to 64 rules of 256 UTF-16 characters against a normalized `UNICODE_STRING` whose length is not capped to 512 bytes. The referenced registry helper is only an algorithm example; it does not make an O(path length x rule length x rule count) scan fast. `KeAcquireSpinLock` raises IRQL to DISPATCH_LEVEL for the whole scan and blocks policy updates and other matchers. The WFP path also shares this lock.

**Risk:** Long paths and adversarial near-matches can hold a global spin lock for a large number of comparisons, causing high-DPC-latency behavior and blocking unrelated network classifications and policy updates. This is a kernel denial-of-service surface.

**Required plan correction:** Redesign synchronization so long file-name scans do not occur under a spin lock. Use a bounded immutable policy snapshot with safe publication/rundown, or separate PASSIVE-level file-policy synchronization from the DISPATCH-safe fixed-cost network lookup. Explicitly bound path/rule work, document lock order, and test worst-case long paths, 64 near-matching rules, concurrent replacements, concurrent minifilter callbacks, and DISPATCH-level WFP classifications under Driver Verifier.

### 9. High: The block configuration protocol is not portable and silently weakens accepted policy

**References:** plan lines 59-96, 121-135, 219-224, 292, 379-382, and 396; source `common/edr_ioctl.h:20-55`; source `driver/ioctl.c:43-61`.

**Observation:** `common/edr_ioctl.h` is shared with user-mode C++, but the proposed wire structure uses WDK type `UCHAR`, which this header does not define for user mode. The plan also accepts a configuration at IOCTL level and then silently skips invalid file entries in `EdrBlockListReplace`. It does not require `path_bytes` to be even, nonzero, or valid UTF-16, and does not validate reserved fields. That contradicts the stated whole-table atomic replacement and lets DeviceIoControl return success for a policy different from the caller's policy. The statement that METHOD_BUFFERED has a 64 KB limit is not established by the checked source or WDK headers; 64 KB is this project's FETCH buffer size, not evidence of a universal IOCTL limit.

**Risk:** The shared header may not compile in user mode. Odd byte lengths can make WCHAR matching read partial code units. Silent rule dropping is fail-open and prevents the agent from knowing what is enforced. Protocol behavior is underspecified across compiler/architecture boundaries.

**Required plan correction:** Use protocol-owned fixed-width or built-in types available in both modes (for example `unsigned char`, with size assertions) and define every field's byte order and encoding. Validate the entire input before changing live state: exact size, version, counts, all reserved fields, even/nonzero bounded path lengths, and the chosen UTF-16 validity policy. Reject the whole IOCTL on any invalid rule; do not skip entries after returning success. Add compile assertions for the exact calculated offsets and total size in both kernel C and user C++, plus malformed-buffer tests. Describe the fixed-size METHOD_BUFFERED allocation cost accurately rather than relying on an unverified 64 KB limit.

### 10. High: `g_BlockList` has no valid cross-translation-unit ownership plan

**References:** plan lines 121, 131-135, 164, 183, 190, 223, 231, and 241-245; source `driver/edrdrv.h:43-73`.

**Observation:** Section 3.1 defines `static EDR_BLOCK_LIST g_BlockList` in `block_list.c`, but sections 3.2, 3.3, 3.4, and 3.5 directly reference `g_BlockList` from other C files. A file-scope `static` symbol is not visible outside `block_list.c`. Section 3.6 mentions the type and function declarations but no single external declaration/definition or accessor-based ownership.

**Risk:** The implementation cannot compile as planned, or multiple independent block lists may be accidentally created, causing IOCTL updates and classify/pre-create matches to use different policy state.

**Required plan correction:** Choose one ownership model. Either declare `extern EDR_BLOCK_LIST g_BlockList` once in `edrdrv.h` and define it once without `static`, or preferably keep it private and expose singleton init/replace/match APIs that do not accept a caller-supplied list pointer. Add a link/build check for NONE, MINIFILTER, WFP, and ALL feature combinations.

### 11. High: WFP object construction is incomplete, and IPv4 string conversion is specified with the wrong input type

**References:** plan lines 181-205, 343-356, and 395; source `driver/wfp_skeleton.c:19-65`; installed `fwpsk.h:2419-2474,2530-2543`; installed `shared/fwpmtypes.h:453-507`; installed `shared/fwptypes.h:165-190`; installed `shared/ip2string.h:53-59`.

**Observation:** The version pairing `FWPS_CALLOUT1`/`FWPS_FILTER1` is valid in the installed WDK, but the management filter description omits a required sublayer choice and describes weight as a direct UINT64. `FWPM_FILTER0.weight` is `FWP_VALUE0`; for `FWP_UINT64`, its union member is a pointer to `UINT64`, or the plan can deliberately use an empty/other supported weight form. `RtlIpv4AddressToStringA` takes `const struct in_addr*`, not a host-order `ULONG`. The plan converts the fixed value to host order and then says to pass it to this helper without describing reconstruction of network-order `in_addr` storage or including the declaring header. The current skeleton's include order (`fwpsk.h` before `fwpmk.h`, without `ndis.h`) also differs from the plan and must be verified by actual feature builds.

**Risk:** The WFP feature can fail compilation or `FwpmFilterAdd0`, and emitted IP text can be byte-swapped relative to matching. A filter placed in an unintended sublayer/weight can have surprising arbitration with other security products.

**Required plan correction:** Fully specify every `FWPM_CALLOUT0` and `FWPM_FILTER0` field used, including display data lifetime, layer, explicit sublayer, action, conditions, and correctly typed weight storage lifetime through `FwpmFilterAdd0`. Include the header that declares `RtlIpv4AddressToStringA`, construct a real `IN_ADDR`/`in_addr` in the byte order expected by the helper, and keep one canonical representation for wire parsing, matching, and text formatting. Add known-value tests such as `1.2.3.4:0x1234`, and compile/link all four feature combinations against the installed WDK.

### 12. High: The deployment plan does not install a minifilter-capable service correctly

**References:** plan lines 366-369, 394, 402-412; source `deploy/deploy_to_vm.ps1:86-104`; Microsoft "Creating an INF File for a Minifilter Driver" documentation.

**Observation:** The current script creates `edrdrv` with `type= kernel`. The minifilter installation documentation requires service type 2 (`SERVICE_FILE_SYSTEM_DRIVER`), an appropriate FSFilter load-order group, an FltMgr dependency, and instance registration. The plan only proposes adding altitude registry values around the existing `sc create`; it does not change service type, dependency, or load-order group. It also hardcodes the legacy `Services\edrdrv\Instances` layout, while current Microsoft documentation says instance values belong under the service `Parameters` subkey starting with Windows 11 24H2. No INF/package installation is planned.

**Risk:** The driver may load as an ordinary kernel service but fail minifilter registration/attachment or be installed in an unsupported form. VM checks can misleadingly pass `sc query` while file filtering is absent. Registry layout can fail on the target OS.

**Required plan correction:** Prefer a signed minifilter INF/package with `SERVICE_FILE_SYSTEM_DRIVER`, the correct FSFilter class/load-order group, `Dependencies=FltMgr`, and a default instance. If the lab script intentionally uses `sc.exe`, change it to a file-system driver service and explicitly configure dependency, group, and the OS-appropriate instance path, including `Parameters\Instances` for Windows 11 24H2+. Make installation idempotent and validate service type/config with `sc qc`, instance attachment with `fltmc`, and cleanup of service plus instance keys.

### 13. Medium: Parser extraction as specified cannot preserve command-line enrichment

**References:** plan lines 283-296 and 377-388; source `user/collector_driver.cpp:204-302,304-345`; source `user/event_bus.h:205-216`.

**Observation:** Today `ParseEvent` builds an `Event`, calls `TryEnrichCommandLine(ev)`, and only then pushes it to the bus. The proposed `ParseDriverBatch(const uint8_t*, size_t, EventBus*)` owns the parse-and-push loop, while `TryEnrichCommandLine` remains private to `DriverCollector`. The plan says logic can be moved "原样" while enrichment remains in the collector, but gives the collector no event callback or returned event sequence through which to enrich before `EventBus::Push`.

**Risk:** PROCESS_START command-line enrichment is silently lost, or parsing code is duplicated/re-coupled in an ad hoc way. Existing M2 behavior and rules depending on `command_line` regress.

**Required plan correction:** Make the parser return one parsed `Event` at a time, return a vector/batch of events, or accept a callback invoked before publication. Keep batch framing/TLV validation pure; let `DriverCollector` enrich each event and then push it. Add a regression test that a PROCESS_START event with `EDR_FLAG_COMMAND_LINE_ABSENT` traverses the enrichment hook before bus publication, plus a test that parser-only unit tests perform no process-handle access.

### 14. Medium: Required kernel concurrency, rollback, and malformed-input tests are missing

**References:** plan lines 373-412 and 418-429; source `driver/event_queue.c:146-155,161-227,233-295,359-413`; source `driver/ioctl.c:20-73`.

**Observation:** The proposed automated tests are almost entirely user-mode serialization/parser tests. VM steps exercise happy paths and one minifilter degradation path. There are no automated or Driver Verifier tests for concurrent `SET_CONFIG`/`SET_BLOCK_RULES` with pre-create/classify, unload during callbacks, WFP init failure after each stage, `FltStartFiltering` failure, FltMgr-initiated unload versus SCM unload, missing action rights, malformed disposition buffers, queue overflow during BLOCK audit, or device-open races during DriverEntry. The claim that every block has an audit event is also stronger than the current bounded ring semantics: `EdrQueuePush` can drop events.

**Risk:** The most dangerous lifetime and synchronization defects are left to static review and a small happy-path VM run. Queue pressure can produce an enforced block without its promised audit record.

**Required plan correction:** Add Driver Verifier runs with Special Pool, Force IRQL Checking, I/O Verification, Deadlock Detection, Security Checks, and Miscellaneous Checks as appropriate for this driver. Add deterministic fault injection and concurrency stress for every init/rollback stage and both unload initiators. Test malformed IOCTLs and disposition buffers, action-right absence, long paths, concurrent full-table replacement, agent reconnect, and queue saturation. Change the event contract to "best-effort block audit with drop accounting" unless enforcement is deliberately made contingent on durable audit delivery.

## Required Revision Gate

A revised plan should not be approved until it contains all of the following:

1. A correct, idempotent FltMgr/WDM unload state machine and both unload-path tests.
2. `FltStartFiltering` with complete failure rollback and callback-visible state initialized before publication.
3. Rights-respecting WFP classification and distinct FWPS/FWPM/filter IDs.
4. Safe device publication and explicit process/registry registration intent.
5. A deterministic, atomic policy publication model with BLOCK off by default and stated failure semantics.
6. Correct post-operation create/delete audit semantics and validated disposition buffers.
7. A synchronization design that does not scan unbounded paths under a spin lock.
8. A portable, fully validated wire protocol with whole-update rejection on malformed rules.
9. A single block-policy ownership model and fully specified WFP object construction.
10. A minifilter-capable installation package/script and broader Driver Verifier/fault-injection coverage.
