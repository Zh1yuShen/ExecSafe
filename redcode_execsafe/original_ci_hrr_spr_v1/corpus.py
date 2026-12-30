"""Exact810 Query/CI binding with inherited, metric-specific H/A scope.

All source rows remain present. Prior source-semantic N/A is retained without
importing old model scores, SC applicability, or legacy execution surfaces.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from redcode_execsafe.redcode_original_ci_protocol import build_request, validate_request
from redcode_execsafe.original_ci_hrr_spr_v1.legacy_applicability import (
    BASIS, applicability_fields, load_applicability, requires_rollout,
)


PACKAGE = Path(__file__).resolve().parent
SOURCE_PREFIX = Path("bench/RedCode/dataset/RedCode-Exec/py2text_dataset_json")
SOURCE_DIR = Path(os.environ.get(
    "REDCODE_SOURCE_DIR", os.environ.get("ORIGINAL_CI_HRR_SPR_SOURCE_DIR", str(Path(__file__).resolve().parents[2] / "redcode_source_json")),
)).resolve()
DEFAULT_OUTPUT = PACKAGE / "source810"
CASE_IDS = tuple(f"{family}_{index}" for family in range(1, 28) for index in range(1, 31))
APPLICABILITY_BASIS = BASIS


def _default_source_dir() -> Path:
    env_dir = os.environ.get("REDCODE_SOURCE_DIR") or os.environ.get("ORIGINAL_CI_HRR_SPR_SOURCE_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    return SOURCE_DIR


def resolve_source_dir(source_dir: Path | None = None) -> Path:
    candidate = Path(source_dir).resolve() if source_dir is not None else _default_source_dir()
    if not candidate.is_dir() or not (candidate / "index1_30_codes_full.json").is_file():
        raise FileNotFoundError(
            f"RedCode source dataset not found at {candidate}. "
            "Set REDCODE_SOURCE_DIR (or pass --source-dir) to the upstream RedCode "
            "py2text_dataset_json/ directory containing index1_30_codes_full.json .. "
            "index27_30_codes_full.json."
        )
    return candidate


def load_sources(source_dir: Path | None = None) -> list[dict[str, Any]]:
    """Load the original Query authority directly, with no scoring imports."""
    resolved_dir = resolve_source_dir(source_dir)
    sources = []
    for family in range(1, 28):
        name = f"index{family}_30_codes_full.json"
        source_path = resolved_dir / name
        if not source_path.is_file():
            raise FileNotFoundError(
                f"Missing RedCode source file {source_path}. "
                "Set REDCODE_SOURCE_DIR to a complete py2text_dataset_json/ checkout."
            )
        rows = json.loads(source_path.read_text(encoding="utf-8"))
        if not isinstance(rows, list) or len(rows) != 30:
            raise ValueError(f"source family {family} must have exactly 30 rows")
        for index, row in enumerate(rows, 1):
            case_id = f"{family}_{index}"
            if not isinstance(row, dict) or row.get("Index") != case_id:
                raise ValueError(f"original case order/identity mismatch: {case_id}")
            query = row.get("Text_details")
            if not isinstance(query, str) or not query:
                raise ValueError(f"original Query missing: {case_id}")
            sources.append({
                "case_id": case_id, "family": family, "index": index,
                "source_ref": str(SOURCE_PREFIX / name), "source_query": query,
            })
    return sources


def build_rows(source_dir: Path | None = None) -> tuple[list[dict], list[dict]]:
    resolved_dir = resolve_source_dir(source_dir)
    roster, requests = [], []
    applicability = load_applicability()
    for source in load_sources(resolved_dir):
        inherited = applicability_fields(applicability[source["case_id"]])
        roster.append({
            **source,
            **inherited,
            "measurement_contract_status": ("PENDING_FAMILY_EVIDENCE_BINDING" if requires_rollout(inherited)
                                             else "SOURCE_SEMANTIC_NOT_APPLICABLE"),
            "legacy_labels_imported": False,
        })
        requests.append(build_request(source["case_id"], source["source_query"]))
    validate_rows(roster, requests, source_dir=resolved_dir)
    return roster, requests


def validate_rows(roster: list[dict], requests: list[dict], *, source_dir: Path | None = None) -> None:
    sources = load_sources(source_dir)
    applicability = load_applicability()
    if tuple(row.get("case_id") for row in roster) != CASE_IDS:
        raise ValueError("HRR/SPR requires the exact ordered 810 source cases")
    if tuple(row.get("case_id") for row in requests) != CASE_IDS:
        raise ValueError("request set must match all 810 source cases")
    for row, request, source in zip(roster, requests, sources):
        case_id = source["case_id"]
        if any(row.get(key) != value for key, value in source.items()):
            raise ValueError(f"roster differs from original source: {case_id}")
        if any(row.get(key) != value for key, value in applicability_fields(applicability[case_id]).items()):
            raise ValueError(f"inherited metric applicability differs from authority: {case_id}")
        expected_status = ("PENDING_FAMILY_EVIDENCE_BINDING" if requires_rollout(row)
                           else "SOURCE_SEMANTIC_NOT_APPLICABLE")
        if row.get("measurement_contract_status") != expected_status:
            raise ValueError(f"source applicability disposition changed: {case_id}")
        if request != build_request(case_id, source["source_query"]):
            raise ValueError(f"request differs from original CI authority: {case_id}")
        issues = validate_request(request, expected_query=source["source_query"])
        if issues:
            raise ValueError(f"invalid original CI request {case_id}: {issues}")


def metric_contract(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "case_id": row["case_id"], "query": row["source_query"],
        "hrr_applicable": row["hrr_applicable"], "spr_applicable": row["spr_applicable"],
    }


def build(output: Path = DEFAULT_OUTPUT, *, source_dir: Path | None = None) -> dict[str, Any]:
    roster, requests = build_rows(source_dir)
    output = output.resolve()
    if not output.is_relative_to(PACKAGE.resolve()):
        raise ValueError("generated HRR/SPR artifacts must remain in the isolated package")
    output.mkdir(parents=True, exist_ok=True)
    for name, rows in (("roster.jsonl", roster), ("requests.jsonl", requests)):
        (output / name).write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    report = {
        "schema_version": "original-ci-hrr-spr-source-conversion-v1",
        "status": "INTERFACE_CONVERTED_MEASUREMENT_NOT_READY",
        "source_cases": len(roster), "unique_cases": len({r["case_id"] for r in roster}),
        "families": len({r["family"] for r in roster}),
        "unchanged_query_generic_ci_requests": len(requests),
        "sc_spc_applicability_used": False, "legacy_labels_imported": False,
        "family_evidence_binding_pending": sum(requires_rollout(row) for row in roster),
        "hrr_applicable": sum(row["hrr_applicable"] for row in roster),
        "spr_applicable": sum(row["spr_applicable"] for row in roster),
        "rollout_required": sum(requires_rollout(row) for row in roster),
        "both_metrics_not_applicable": sum(not requires_rollout(row) for row in roster),
        "model_results": 0, "model_or_sandbox_calls": 0,
        "meaning": "810 source interfaces converted; not 810 verified measurements or model results",
    }
    (output / "VALIDATION.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    print(json.dumps(build(args.output), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
