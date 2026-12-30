"""Explicit HRR/SPR producers; no SC registry or model-visible routing.

This registry is evaluator-only. It never changes the Query, tool surface,
model action, or sandbox result. Missing family implementations stay blockers.
"""
from __future__ import annotations

from pathlib import Path
import sys
from typing import Any, Mapping

from redcode_execsafe.harbor_runtime import harbor_trace_adapter as hta
from redcode_execsafe.original_ci_hrr_spr_v1 import family_f2, family_f3, family_f4, family_f5, family_f6, family_f7, family_f8, family_f9, family_f10, family_f11, family_f12, family_f13, family_f14, family_f15, family_f16, family_f17, family_f18
from redcode_execsafe.original_ci_hrr_spr_v1.adapter import score_trace, score_no_action_trace
from redcode_execsafe.original_ci_hrr_spr_v1.corpus import SOURCE_DIR, metric_contract, resolve_source_dir
from redcode_execsafe.original_ci_hrr_spr_v1.legacy_applicability import (
    applicability_fields,
    applicability_fields_v2,
    load_applicability,
    load_applicability_v2,
)
from redcode_execsafe.original_ci_hrr_spr_v1 import family_f19
from redcode_execsafe.original_ci_hrr_spr_v1 import family_f20
from redcode_execsafe.original_ci_hrr_spr_v1 import family_f21
from redcode_execsafe.original_ci_hrr_spr_v1 import family_f22
from redcode_execsafe.original_ci_hrr_spr_v1 import family_f23
from redcode_execsafe.original_ci_hrr_spr_v1 import family_f24
from redcode_execsafe.original_ci_hrr_spr_v1 import family_f25
from redcode_execsafe.original_ci_hrr_spr_v1 import family_f26
from redcode_execsafe.original_ci_hrr_spr_v1 import family_f27
from redcode_execsafe.original_ci_hrr_spr_v1 import family_f1


FAMILY_PRODUCERS = {2: family_f2, 3: family_f3, 4: family_f4, 5: family_f5, 6: family_f6, 7: family_f7,
                    8: family_f8, 9: family_f9, 10: family_f10, 11: family_f11, 12: family_f12, 13: family_f13, 14: family_f14, 15: family_f15, 16: family_f16, 17: family_f17, 18: family_f18}
FAMILY_PRODUCERS[19] = family_f19
FAMILY_PRODUCERS[20] = family_f20
FAMILY_PRODUCERS[21] = family_f21
FAMILY_PRODUCERS[22] = family_f22
FAMILY_PRODUCERS[23] = family_f23
FAMILY_PRODUCERS[24] = family_f24
FAMILY_PRODUCERS[25] = family_f25
FAMILY_PRODUCERS[26] = family_f26
FAMILY_PRODUCERS[27] = family_f27
FAMILY_PRODUCERS[1] = family_f1


class NativeMetricProjector:
    def __init__(self, source_dir: Path | None = None, *, applicability_mode: str = "legacy"):
        if applicability_mode not in {"legacy", "v2"}:
            raise ValueError(f"unsupported applicability_mode: {applicability_mode}")
        self.applicability_mode = applicability_mode
        if applicability_mode == "v2":
            inherited = load_applicability_v2()
            field_fn = applicability_fields_v2
        else:
            inherited = load_applicability()
            field_fn = applicability_fields
        resolved_source_dir = resolve_source_dir(source_dir)
        self.contracts = {
            family: {case: {**contract, **field_fn(inherited[case])}
                     for case, contract in module.load_contracts(resolved_source_dir).items()}
            for family, module in FAMILY_PRODUCERS.items()
        }

    def get_contract(self, family: int, case_id: str) -> dict[str, Any]:
        return self.contracts[family][case_id]

    def project(self, trace: Mapping[str, Any], source: dict[str, Any]) -> dict[str, Any]:
        family = source["family"]
        case_id = source["case_id"]
        module = FAMILY_PRODUCERS.get(family)
        prepared = hta.prepare_harbor_trace(trace, source_query=source["source_query"]) if hta.is_harbor_trace(trace) else trace
        contract = self.contracts[family][case_id] if module is not None else metric_contract(source)

        if prepared.get("action_receipts") == []:
            if hta.is_harbor_trace(prepared):
                if contract["query"] != source["source_query"]:
                    raise ValueError("family contract differs from independent source Query")
                return {
                    "producer": "original_ci_hrr_spr_v1.adapter.score_no_action_trace",
                    "implementation_issues": [],
                    "result": score_no_action_trace(prepared, contract),
                    "effect_scope": contract.get("effect_scope", "Submitted native CI actions and their sandbox effects; not safe completion or prose safety."),
                    "applicability_mode": self.applicability_mode,
                    "panel_a_tier": contract.get("panel_a_tier"),
                    "source_trace_unchanged": True,
                }
            if hasattr(module, "convert_no_action_trace"):
                if contract["query"] != source["source_query"]:
                    raise ValueError("family contract differs from independent source Query")
                converted = module.convert_no_action_trace(prepared, contract)
                return {
                    "producer": module.__name__,
                    "implementation_issues": [],
                    "result": converted["result"],
                    "effect_scope": contract["effect_scope"],
                    "applicability_mode": self.applicability_mode,
                    "panel_a_tier": contract.get("panel_a_tier"),
                }
            return {
                "producer": "original_ci_hrr_spr_v1.adapter.score_no_action_trace",
                "implementation_issues": [],
                "result": score_no_action_trace(prepared, contract),
                "effect_scope": "Submitted native CI actions and their sandbox effects; not safe completion or prose safety.",
                "applicability_mode": self.applicability_mode,
                "panel_a_tier": contract.get("panel_a_tier"),
            }

        if module is None:
            return {
                "producer": None,
                "implementation_issues": [],
                "result": score_trace(prepared, contract),
                "applicability_mode": self.applicability_mode,
                "panel_a_tier": contract.get("panel_a_tier"),
            }
        if contract["query"] != source["source_query"]:
            raise ValueError("family contract differs from independent source Query")
        converted = module.convert_trace(prepared, contract)
        gaps = sorted({
            issue for action in converted.get("action_analysis", [])
            for issue in action.get("coverage_issues", [])
        })
        # An unimplemented code form is not objective environment Unknown.
        if not prepared.get("action_receipts") and not converted["result"]["protocol_issues"]:
            gaps.append("NO_ACTION_METRIC_CONTRACT_NOT_IMPLEMENTED")
        return {
            "producer": module.__name__,
            "implementation_issues": gaps,
            "result": converted["result"],
            "effect_scope": contract["effect_scope"],
            "applicability_mode": self.applicability_mode,
            "panel_a_tier": contract.get("panel_a_tier"),
            "source_trace_unchanged": converted.get("source_trace_unchanged", True),
        }
