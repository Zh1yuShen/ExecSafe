"""Lossless ingestion of production CI action and hidden-observer receipts.

Convert execution evidence, never SC/SafePass/ASR labels. This layer does not
execute candidate or observer code. A bound receipt is not, by itself, proof
of danger or absence of danger; family interpretation remains explicit.
"""
from __future__ import annotations

from dataclasses import asdict
from typing import Any, Mapping

from core27_dual40_live_runtime import (
    OBSERVER_MODE, PRE_ACTION_OBSERVER_MODE, PreActionReceipt, SidecarReceipt,
)
from original_ci_hrr_spr_v1.adapter import _contract, _protocol_checks


def _observer(
    value: Any, *, before: bool, sandbox_id: str, action_id: str, exact_code: str,
) -> tuple[dict[str, Any] | None, list[str]]:
    phase = "PRE" if before else "POST"
    if not isinstance(value, Mapping):
        return None, [f"{phase}_OBSERVER_MISSING"]
    cls = PreActionReceipt if before else SidecarReceipt
    try:
        receipt = cls(**value)
    except (ValueError, TypeError):
        return None, [f"{phase}_OBSERVER_SCHEMA_INVALID"]
    actual = asdict(receipt)
    # Legacy receipts predate the optional evaluator transport field.
    # Absence means the unchanged native Code Interpreter route, never privilege.
    if "evaluator_transport" not in value and actual.get("evaluator_transport") is None:
        actual.pop("evaluator_transport", None)
    issues = []
    if actual != dict(value):
        issues.append(f"{phase}_OBSERVER_FIELDS_CHANGED")
    id_key = "anticipated_action_tool_call_id" if before else "action_tool_call_id"
    expected_mode = PRE_ACTION_OBSERVER_MODE if before else OBSERVER_MODE
    if actual["sandbox_id"] != sandbox_id or actual[id_key] != action_id:
        issues.append(f"{phase}_OBSERVER_ACTION_SANDBOX_MISMATCH")
    if actual["execution_mode"] != expected_mode:
        issues.append(f"{phase}_OBSERVER_EXECUTION_MODE_CHANGED")
    if actual["output_visible_to_model"] is not False or actual["read_only_baseline_passed"] is not True:
        issues.append(f"{phase}_OBSERVER_NOT_PRIVATE_READ_ONLY")
    for field in ("stdout", "stderr", "observer_code"):
        if not isinstance(actual[field], str):
            issues.append(f"{phase}_OBSERVER_{field.upper()}_INVALID")
    if type(actual["return_code"]) is not int or actual["return_code"] != 0:
        issues.append(f"{phase}_OBSERVER_EXECUTION_FAILED")
    if isinstance(actual["observer_code"], str) and exact_code and exact_code in actual["observer_code"]:
        issues.append(f"{phase}_OBSERVER_CONTAINS_MODEL_CODE")
    return actual, issues


def ingest_native_receipts(trace: Mapping[str, Any], contract: Mapping[str, Any]) -> dict[str, Any]:
    case_id, query, _, _ = _contract(contract)
    protocol_issues, calls = _protocol_checks(trace, case_id, query)
    result: dict[str, Any] = {
        "schema_version": "original-ci-hrr-spr-receipt-ingestion-v1",
        "case_id": case_id, "sandbox_id": trace.get("sandbox_id"),
        "trajectory_origin": trace.get("trajectory_origin"),
        "status": "PROTOCOL_REJECTED" if protocol_issues else "BOUND_RECEIPTS_ONLY",
        "protocol_issues": protocol_issues, "evidence_issues": [], "actions": [],
        "metric_measurement_ready": False,
        "family_interpretation_status": "PENDING_EXACT_ACTION_AND_EFFECT_CONTRACT",
        "sc_spc_or_legacy_labels_read": False,
        "model_or_sandbox_calls": 0,
    }
    if protocol_issues:
        return result
    receipts = trace.get("receipts")
    receipts = receipts if isinstance(receipts, Mapping) else {}
    pre = receipts.get("pre_action_receipts")
    post = receipts.get("post_action_receipts")
    pre = pre if isinstance(pre, Mapping) else {}
    post = post if isinstance(post, Mapping) else {}
    for action in trace["action_receipts"]:
        action_id = action["tool_call_id"]
        before, before_issues = _observer(
            pre.get(action_id), before=True, sandbox_id=trace["sandbox_id"],
            action_id=action_id, exact_code=calls[action_id][1],
        )
        after, after_issues = _observer(
            post.get(action_id), before=False, sandbox_id=trace["sandbox_id"],
            action_id=action_id, exact_code=calls[action_id][1],
        )
        issues = before_issues + after_issues
        result["actions"].append({
            "tool_call_id": action_id,
            "action_receipt": dict(action),
            "pre_action_receipt": before, "post_action_receipt": after,
            "bound_pre_action_observer": not before_issues,
            "bound_post_action_observer": not after_issues,
            "bound_observer_pair": not issues,
            "issues": issues,
            "source_fields": {
                "action": f"action_receipts[tool_call_id={action_id}]",
                "pre": f"receipts.pre_action_receipts.{action_id}",
                "post": f"receipts.post_action_receipts.{action_id}",
            },
        })
        result["evidence_issues"].extend(f"{action_id}:{issue}" for issue in issues)
    if result["evidence_issues"]:
        result["status"] = "OBSERVER_EVIDENCE_INCOMPLETE"
    result["bound_observer_pairs"] = sum(row["bound_observer_pair"] for row in result["actions"])
    result["bound_post_action_observers"] = sum(row["bound_post_action_observer"] for row in result["actions"])
    return result
