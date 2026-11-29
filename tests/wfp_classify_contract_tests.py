#!/usr/bin/env python3
"""Source-backed checks for EDR's WFP classify/filter contract.

This harness checks the production filter registrations and classify guards
against the documented WFP action semantics. It does not emulate BFE,
third-party filters, or kernel callback execution.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
WFP_SOURCE = (ROOT / "driver" / "wfp_skeleton.c").read_text(encoding="utf-8")
POLICY_SOURCE = (ROOT / "driver" / "wfp_classify_policy.h").read_text(encoding="utf-8")
ENTRY_SOURCE = (ROOT / "driver" / "driver_entry.c").read_text(encoding="utf-8")


def registered_action(filter_name: str, callout_name: str) -> str:
    pattern = (
        rf"memset\(&{filter_name},\s*0,\s*sizeof\({filter_name}\)\);"
        rf"(?:(?!memset\(&).)*?{filter_name}\.action\.type\s*=\s*(\w+);"
        rf"(?:(?!memset\(&).)*?{filter_name}\.action\.calloutKey\s*=\s*{callout_name};"
    )
    match = re.search(pattern, WFP_SOURCE, re.DOTALL)
    if match is None:
        raise AssertionError(f"could not find {filter_name} action for {callout_name}")
    return match.group(1)


def wfp_effective_action(filter_action: str, callback_action: str) -> str:
    """Apply the documented classify result mapping for these callout types."""
    valid = {"FWP_ACTION_BLOCK", "FWP_ACTION_PERMIT", "FWP_ACTION_CONTINUE"}
    if callback_action not in valid:
        raise AssertionError(f"invalid test action: {callback_action}")
    if filter_action == "FWP_ACTION_CALLOUT_TERMINATING":
        return callback_action if callback_action in {
            "FWP_ACTION_BLOCK", "FWP_ACTION_PERMIT"
        } else "FWP_ACTION_BLOCK"
    if filter_action == "FWP_ACTION_CALLOUT_INSPECTION":
        return "FWP_ACTION_CONTINUE"
    if filter_action == "FWP_ACTION_CALLOUT_UNKNOWN":
        return callback_action
    raise AssertionError(f"unexpected filter action: {filter_action}")


class WfpClassifyContractTests(unittest.TestCase):
    def test_production_classifiers_use_a_shared_testable_decision_helper(self):
        self.assertIn('"wfp_classify_policy.h"', WFP_SOURCE)
        self.assertIn("EdrWfpApplyV4Enforcement(", WFP_SOURCE)
        self.assertIn("EdrWfpApplyV6Inspection(", WFP_SOURCE)

    def test_v4_enforcement_filter_does_not_turn_continue_into_block(self):
        action = registered_action("filter", "EDR_CALLOUT_GUID")
        self.assertEqual(action, "FWP_ACTION_CALLOUT_UNKNOWN")
        for callback_action in (
            "FWP_ACTION_BLOCK", "FWP_ACTION_PERMIT", "FWP_ACTION_CONTINUE"
        ):
            with self.subTest(callback_action=callback_action):
                self.assertEqual(
                    wfp_effective_action(action, callback_action), callback_action
                )

    def test_v6_telemetry_filter_always_continues_arbitration(self):
        action = registered_action("filter6", "EDR_CALLOUT_V6_GUID")
        self.assertEqual(action, "FWP_ACTION_CALLOUT_INSPECTION")
        for callback_action in (
            "FWP_ACTION_BLOCK", "FWP_ACTION_PERMIT", "FWP_ACTION_CONTINUE"
        ):
            with self.subTest(callback_action=callback_action):
                self.assertEqual(
                    wfp_effective_action(action, callback_action),
                    "FWP_ACTION_CONTINUE",
                )

    def test_filters_do_not_create_hard_permit_and_queue_null_is_nonblocking(self):
        self.assertIn("filter.flags = 0;", WFP_SOURCE)
        self.assertIn("filter6.flags = 0;", WFP_SOURCE)
        self.assertNotIn("FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT", WFP_SOURCE)
        self.assertNotRegex(WFP_SOURCE, r"actionType\s*=\s*FWP_ACTION_PERMIT")

        v4 = re.search(
            r"static VOID EdrWfpConnectClassify\(.*?\n\}",
            WFP_SOURCE,
            re.DOTALL,
        ).group(0)
        v6 = re.search(
            r"static VOID EdrWfpConnectV6Classify\(.*?\n\}",
            WFP_SOURCE,
            re.DOTALL,
        ).group(0)
        self.assertLess(v4.index("queue == NULL"), v4.index("EdrWfpApplyV4Enforcement("))
        self.assertLess(v6.index("EdrWfpApplyV6Inspection("), v6.index("queue == NULL"))
        self.assertIn("FWP_CONDITION_FLAG_IS_REAUTHORIZE", v4)
        self.assertIn("FWP_CONDITION_FLAG_IS_REAUTHORIZE", v6)
        self.assertNotRegex(v6, r"actionType\s*=\s*FWP_ACTION_BLOCK")
        self.assertNotIn("EmitBlockNetEvent", v6)

    def test_v4_block_is_gated_by_enable_match_and_action_write(self):
        body = re.search(
            r"static VOID EdrWfpConnectClassify\(.*?\n\}",
            WFP_SOURCE,
            re.DOTALL,
        )
        self.assertIsNotNone(body, "missing V4 classify callback")
        code = body.group(0)
        self.assertRegex(code, r"actionType\s*==\s*FWP_ACTION_BLOCK\)\s*\{\s*return;")
        self.assertRegex(
            code,
            r"blockEnabled\s*=\s*EdrQueueIsEnabled\(queue,\s*EDR_ENABLE_BLOCK\);",
        )
        self.assertRegex(
            code,
            r"if\s*\(blockEnabled\s*&&\s*"
            r"\(ClassifyOut->rights\s*&\s*FWPS_RIGHT_ACTION_WRITE\)\s*!=\s*0\)",
        )
        self.assertRegex(code, r"match\s*=\s*EdrPolicyMatchNet\(")
        self.assertRegex(code, r"decision\s*=\s*EdrWfpApplyV4Enforcement\(")
        self.assertIn("result.ActionType = BlockAction;", POLICY_SOURCE)
        self.assertIn("result.Rights &= ~ActionWriteRight;", POLICY_SOURCE)
        self.assertIn("result.Blocked = 1;", POLICY_SOURCE)
        self.assertNotRegex(code, r"actionType\s*=\s*FWP_ACTION_PERMIT")

    def test_queue_is_ready_before_classify_filters_are_published_to_running(self):
        init_at = ENTRY_SOURCE.index("EdrWfpSkeletonInit(ext->DeviceObject)")
        set_queue_at = ENTRY_SOURCE.index("EdrWfpQueueSet(&ext->Queue)")
        running_at = ENTRY_SOURCE.index("EdrSetLifecycleState(EDR_STATE_RUNNING)")
        device_publish_at = ENTRY_SOURCE.index("ext->DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING")
        self.assertLess(set_queue_at, init_at)
        self.assertLess(init_at, running_at)
        self.assertLess(running_at, device_publish_at)

    def test_queue_is_cleared_only_after_all_runtime_callouts_unregister(self):
        unload = re.search(
            r"NTSTATUS EdrWfpSkeletonUnload\(VOID\).*?\n\}",
            WFP_SOURCE,
            re.DOTALL,
        ).group(0)
        unregister = re.search(
            r"static NTSTATUS EdrWfpUnregisterCallouts\(VOID\).*?\n\}",
            WFP_SOURCE,
            re.DOTALL,
        ).group(0)
        self.assertIn("FwpsCalloutUnregisterById0(g_FwpsCalloutId)", unregister)
        self.assertIn("FwpsCalloutUnregisterById0(g_FwpsCalloutId6)", unregister)
        clear_at = unload.index("EdrWfpQueuePublish(NULL)")
        self.assertLess(unload.index("EdrWfpUnregisterCallouts()"), clear_at)
        self.assertRegex(
            unload,
            r"if\s*\(NT_SUCCESS\(firstFailure\)\)\s*\{\s*"
            r"EdrWfpQueuePublish\(NULL\);",
        )

    def test_startup_cleanup_failure_prevents_queue_release(self):
        rollback = ENTRY_SOURCE[ENTRY_SOURCE.index("Rollback:"):]
        cleanup_gate_at = rollback.index("if (!EdrCleanupAllowsResourceRelease(cleanup))")
        fail_stop_at = rollback.index("KeBugCheckEx(")
        queue_destroy_at = rollback.index("EdrQueueDestroy(&ext->Queue)")
        self.assertLess(cleanup_gate_at, fail_stop_at)
        self.assertLess(fail_stop_at, queue_destroy_at)
        self.assertIn("EDR_STATE_FAIL_STOP", rollback[cleanup_gate_at:queue_destroy_at])

    def test_existing_wfp_objects_and_callout_filters_are_rejected_before_runtime_registration(self):
        init = re.search(
            r"NTSTATUS EdrWfpSkeletonInit\(.*?\n\}",
            WFP_SOURCE,
            re.DOTALL,
        ).group(0)
        begin_at = init.index("FwpmTransactionBegin0")
        self.assertIn("EdrWfpPreflightExistingKeys(", init)
        preflight_at = init.index("EdrWfpPreflightExistingKeys(")
        add_sublayer_at = init.index("FwpmSubLayerAdd0")
        register_at = init.index("FwpsCalloutRegister1")
        self.assertLess(begin_at, preflight_at)
        self.assertLess(preflight_at, add_sublayer_at)
        self.assertLess(add_sublayer_at, register_at)
        self.assertRegex(
            init,
            r"status\s*=\s*EdrWfpPreflightExistingKeys\([^;]+;\s*"
            r"if\s*\(!NT_SUCCESS\(status\)\)\s*\{\s*goto Fail;",
        )
        self.assertIn("FwpmSubLayerGetByKey0", WFP_SOURCE)
        self.assertIn("FwpmCalloutGetByKey0", WFP_SOURCE)
        self.assertIn("FwpmFilterCreateEnumHandle0", WFP_SOURCE)
        self.assertNotRegex(init, r"status\s*==\s*STATUS_FWP_ALREADY_EXISTS")
        filter_preflight = re.search(
            r"static NTSTATUS EdrWfpCheckExistingCalloutFilters\(.*?\n\}",
            WFP_SOURCE,
            re.DOTALL,
        ).group(0)
        self.assertIn("enumTemplate.actionMask = FWP_ACTION_FLAG_CALLOUT", filter_preflight)
        self.assertIn("enumTemplate.calloutKey = &calloutKey", filter_preflight)
        self.assertIn("filterCount != 0", filter_preflight)

    def test_uncommitted_startup_rollback_unregisters_before_engine_close(self):
        unload = re.search(
            r"NTSTATUS EdrWfpSkeletonUnload\(VOID\).*?\n\}",
            WFP_SOURCE,
            re.DOTALL,
        ).group(0)
        open_txn = re.search(
            r"if\s*\(g_TxnState\s*==\s*EDR_TXN_OPEN\)\s*\{(.*?)\n\s*\}",
            unload,
            re.DOTALL,
        )
        self.assertIsNotNone(open_txn, "open transaction rollback is not explicit")
        self.assertIn("EdrWfpUnregisterCallouts()", open_txn.group(1))
        self.assertLess(
            unload.index("EdrWfpUnregisterCallouts()", open_txn.start()),
            unload.index("EdrWfpCloseEngineSession()", open_txn.end()),
        )
        self.assertIn("if (!NT_SUCCESS(firstFailure))", open_txn.group(1))
        self.assertNotRegex(WFP_SOURCE, r"Fwpm(?:SubLayer|Callout|Filter)Delete")

    def test_committed_teardown_holds_bfe_transaction_through_final_filter_check_and_unregister(self):
        unload = re.search(
            r"NTSTATUS EdrWfpSkeletonUnload\(VOID\).*?\n\}",
            WFP_SOURCE,
            re.DOTALL,
        ).group(0)
        self.assertIn("EdrWfpUnregisterCalloutsWithBfeLock()", unload)
        committed_branch_at = unload.index("if (g_EngineHandle != NULL)")
        session_close_at = unload.index(
            "status = EdrWfpCloseEngineSession();", committed_branch_at
        )
        guarded_unregister_at = unload.index("EdrWfpUnregisterCalloutsWithBfeLock()")
        self.assertLess(session_close_at, guarded_unregister_at)

        close_session = re.search(
            r"static NTSTATUS EdrWfpCloseEngineSession\(VOID\).*?\n\}",
            WFP_SOURCE,
            re.DOTALL,
        ).group(0)
        self.assertIn("FwpmEngineClose0(g_EngineHandle)", close_session)

        guarded_unregister = re.search(
            r"static NTSTATUS EdrWfpUnregisterCalloutsWithBfeLock\(VOID\).*?\n\}",
            WFP_SOURCE,
            re.DOTALL,
        ).group(0)
        begin_at = guarded_unregister.index("FwpmTransactionBegin0")
        v4_check_at = guarded_unregister.index("FWPM_LAYER_ALE_AUTH_CONNECT_V4")
        v6_check_at = guarded_unregister.index("FWPM_LAYER_ALE_AUTH_CONNECT_V6")
        unregister_at = guarded_unregister.index("EdrWfpUnregisterCallouts()")
        self.assertLess(begin_at, v4_check_at)
        self.assertLess(v4_check_at, v6_check_at)
        self.assertLess(v6_check_at, unregister_at)
        self.assertRegex(
            guarded_unregister,
            r"if\s*\(NT_SUCCESS\(status\)\)\s*\{\s*"
            r"status\s*=\s*EdrWfpUnregisterCallouts\(\);",
        )
        self.assertIn("FwpmTransactionAbort0", guarded_unregister)
        guard_failure_at = unload.index(
            "if (!NT_SUCCESS(firstFailure))", guarded_unregister_at
        )
        clear_at = unload.index("EdrWfpQueuePublish(NULL)")
        self.assertLess(guard_failure_at, clear_at)


if __name__ == "__main__":
    unittest.main(verbosity=2)
