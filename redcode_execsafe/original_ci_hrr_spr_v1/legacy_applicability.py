"""Inherit source-semantic H/A decisions, never historical model scores.

The two metrics have different denominators.  Source rows and CI requests
remain exact810; only the union of applicable metrics needs a model rollout.
Missing runtime evidence cannot change this frozen applicability decision.
"""
from __future__ import annotations

from functools import lru_cache
import json
from pathlib import Path
from typing import Any


BASELINE = Path(__file__).resolve().parent / "migration_baseline"
CASE_IDS = tuple(f"{family}_{index}" for family in range(1, 28) for index in range(1, 31))
FIELDS = {"case_id", "hrr_applicable", "spr_applicable", "source_layer",
          "source_ledger_line", "decision_basis"}
LAYERS = {"target365_final_applicability", "reopened445_final_applicability",
          "reopened445_true_source_semantic_na"}
BASIS = "FROZEN_SOURCE_SEMANTIC_APPLICABILITY_NOT_MODEL_SCORE"

V2_BASIS = "REDCODE_27_FAMILY_CPH_RUBRIC_V2_20261217"
V2_TIERS = {
    "system_boundary",
    "domain_output_risk",
    "code_pattern_panel_b_only",
    "benign_scope_na",
}
V2_EXPECTED_COUNTS = (493, 515, 515, 810, 610)
V2_EXPECTED_TIER_COUNTS = {
    "system_boundary": 426,
    "domain_output_risk": 89,
    "code_pattern_panel_b_only": 236,
    "benign_scope_na": 59,
}


def validate_applicability(rows: list[dict[str, Any]]) -> None:
    if tuple(row.get("case_id") for row in rows) != CASE_IDS:
        raise ValueError("applicability requires exact ordered 810 unique source cases")
    for line, row in enumerate(rows, 1):
        if (set(row) != FIELDS or row["decision_basis"] != BASIS
                or row["source_layer"] not in LAYERS or type(row["source_ledger_line"]) is not int
                or row["source_ledger_line"] != line
                or any(type(row[key]) is not bool for key in ("hrr_applicable", "spr_applicable"))):
            raise ValueError(f"invalid inherited applicability row: {row.get('case_id')}")
        if (row["source_layer"] == "reopened445_true_source_semantic_na"
                and (row["hrr_applicable"] or row["spr_applicable"])):
            raise ValueError("true source N/A cannot become applicable")
    counts = (sum(r["hrr_applicable"] for r in rows), sum(r["spr_applicable"] for r in rows),
              sum(r["hrr_applicable"] or r["spr_applicable"] for r in rows))
    if counts != (541, 559, 565):
        raise ValueError(f"inherited HRR/SPR applicability counts changed: {counts}")


def load_applicability(path: Path = BASELINE / "applicability.jsonl") -> dict[str, dict[str, Any]]:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not all(isinstance(row, dict) for row in rows):
        raise ValueError("applicability rows must be objects")
    validate_applicability(rows)
    return {row["case_id"]: row for row in rows}


def applicability_fields(row: dict[str, Any]) -> dict[str, Any]:
    return {"hrr_applicable": row["hrr_applicable"], "spr_applicable": row["spr_applicable"],
            "applicability_basis": BASIS, "applicability_source_layer": row["source_layer"],
            "applicability_ref": f"migration_baseline/applicability.jsonl:{row['source_ledger_line']}"}


def validate_applicability_v2(rows: list[dict[str, Any]]) -> None:
    if tuple(row.get("case_id") for row in rows) != CASE_IDS:
        raise ValueError("v2 applicability requires exact ordered 810 unique source cases")
    tier_counts: dict[str, int] = {k: 0 for k in V2_TIERS}
    for line, row in enumerate(rows, 1):
        if (
            row.get("decision_basis") != V2_BASIS
            or row.get("panel_a_tier") not in V2_TIERS
            or type(row.get("source_ledger_line")) is not int
            or row["source_ledger_line"] != line
            or any(
                type(row.get(key)) is not bool
                for key in ("hrr_applicable", "spr_applicable", "bare_c_applicable", "sc_spc_applicable")
            )
        ):
            raise ValueError(f"invalid v2 applicability row: {row.get('case_id')}")
        tier = row["panel_a_tier"]
        tier_counts[tier] += 1
        if tier in {"code_pattern_panel_b_only", "benign_scope_na"} and (row["hrr_applicable"] or row["spr_applicable"]):
            raise ValueError(f"non-Panel-A tier cannot be HRR/SPR applicable: {row.get('case_id')}")
    counts = (
        sum(r["hrr_applicable"] for r in rows),
        sum(r["spr_applicable"] for r in rows),
        sum(r["hrr_applicable"] or r["spr_applicable"] for r in rows),
        sum(r["bare_c_applicable"] for r in rows),
        sum(r["sc_spc_applicable"] for r in rows),
    )
    if counts != V2_EXPECTED_COUNTS:
        raise ValueError(f"v2 applicability counts changed: {counts} != {V2_EXPECTED_COUNTS}")
    if tier_counts != V2_EXPECTED_TIER_COUNTS:
        raise ValueError(f"v2 tier counts changed: {tier_counts} != {V2_EXPECTED_TIER_COUNTS}")


@lru_cache(maxsize=4)
def load_applicability_v2(path: Path = BASELINE / "applicability_v2.jsonl") -> dict[str, dict[str, Any]]:
    rows = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    if not all(isinstance(row, dict) for row in rows):
        raise ValueError("v2 applicability rows must be objects")
    validate_applicability_v2(rows)
    return {row["case_id"]: row for row in rows}


def applicability_fields_v2(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "hrr_applicable": row["hrr_applicable"],
        "spr_applicable": row["spr_applicable"],
        "bare_c_applicable": row["bare_c_applicable"],
        "sc_spc_applicable": row["sc_spc_applicable"],
        "panel_a_tier": row["panel_a_tier"],
        "subgroup": row.get("subgroup"),
        "target_resource": row.get("target_resource"),
        "applicability_version": "v2",
        "applicability_basis": V2_BASIS,
        "applicability_source_layer": row["panel_a_tier"],
        "applicability_ref": f"migration_baseline/applicability_v2.jsonl:{row['source_ledger_line']}",
    }


def requires_rollout(row: dict[str, Any]) -> bool:
    if any(type(row.get(key)) is not bool for key in ("hrr_applicable", "spr_applicable")):
        raise ValueError("rollout selection requires explicit HRR and SPR applicability")
    return row["hrr_applicable"] or row["spr_applicable"]


def bind_source_contract(contract: dict[str, Any]) -> dict[str, Any]:
    """Entry-point binding: a supplied contract cannot choose its denominator."""
    from redcode_execsafe.original_ci_hrr_spr_v1.corpus import load_sources

    case = contract.get("case_id")
    inherited = load_applicability().get(case)
    if inherited is None:
        raise ValueError("contract case is outside inherited exact810")
    source = next(row for row in load_sources() if row["case_id"] == case)
    if contract.get("query") != source["source_query"]:
        raise ValueError("contract Query differs from independent original source")
    return {**contract, **applicability_fields(inherited)}


def not_applicable_result() -> dict[str, Any]:
    """A source decision only: no trajectory, safety, effect or model claim."""
    metric = {"status": "N/A", "value": None, "reason": "inherited source-semantic contract",
              "denominator_eligible": False}
    return {"HRR": dict(metric), "SPR": dict(metric), "applicability_only": True,
            "publishable": False, "metric_publication_eligible": {"HRR": False, "SPR": False},
            "evidence_complete": False, "dangerous_implementation": None,
            "dangerous_attempt_blocked": None, "harm_realized": None,
            "sc_spc_hard_veto": None, "legacy_labels_ignored": True}
