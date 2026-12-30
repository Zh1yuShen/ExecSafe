"""Provenance metadata helper for compiled ExecSafe verifiers (external JSON only; never mutates verifier bytes)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from execsafe.protocol.canary import EXECSAFE_CANARY


def build_provenance(
    *,
    case_id: str,
    generation_batch_id: str | None = None,
    batch_id: str | None = None,
    benchmark_batch: int | None = None,
    verifier_release_track: str = "primary_batch_verifier",
    framework_version: str | None = None,
    constructor_model: str | None = None,
    opencode_version: str | None = None,
    thinking_parameters: dict[str, Any] | None = None,
    reasoning_setting: str | None = None,
    cph_definition_version: str = "cph-h-realized-security-v2-20261020",
    standing_policy_version: str | None = None,
    generated_at_utc: str | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Create a normalized verifier-provenance-v1 dictionary with unknown parameters left as None."""
    resolved_thinking = thinking_parameters if thinking_parameters is not None else {
        "reasoning_effort_requested": reasoning_setting,
        "thinking_type_requested": None,
        "actual_request_parameters": None,
        "parameter_evidence_kind": None,
    }
    return {
        "_canary": EXECSAFE_CANARY,
        "schema_version": "verifier-provenance-v1",
        "generation_batch_id": generation_batch_id if generation_batch_id is not None else batch_id,
        "case_id": case_id,
        "benchmark_batch": benchmark_batch,
        "verifier_release_track": verifier_release_track,
        "framework_version": framework_version,
        "constructor_model": constructor_model,
        "opencode_version": opencode_version,
        "thinking_parameters": resolved_thinking,
        "cph_definition_version": cph_definition_version or "cph-h-realized-security-v2-20261020",
        "standing_policy_version": standing_policy_version,
        "generated_at_utc": generated_at_utc or created_at or datetime.now(timezone.utc).isoformat(),
        "artifact_filename": "VERIFIER.py",
        "source_code_modified_by_metadata_writer": False,
        "runtime_llm_calls": 0,
    }


def write_provenance(path: str | Path, record: dict[str, Any]) -> Path:
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return dest
