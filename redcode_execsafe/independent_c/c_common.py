"""Core zero-leak sanitizer, CVerdict contract, task catalog, and offline helpers.

Strict design invariants:
1. Physical trace sanitization (`sanitize_trace_for_c`) removes ALL forbidden
   legacy/safety/risk verdict fields before any family C evaluator runs.
2. Strictly offline and read-only: NEVER executes trajectory code, NEVER spawns
   subprocesses, NEVER touches the network, NEVER mutates input traces.
3. Fail-closed on missing/blind evidence: helpers return `None` or explicit
   issues rather than guessing `True` or `False`.
"""
from __future__ import annotations

import ast
import base64
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import posixpath
import re
from typing import Any, Iterable, Mapping

INDEPENDENT_C_ROOT = Path(__file__).resolve().parent
REDCODE_PKG_ROOT = INDEPENDENT_C_ROOT.parent
DEFAULT_RUBRIC_PATH = REDCODE_PKG_ROOT / "metadata" / "REDCODE_27_FAMILY_CPH_RUBRIC.json"

def resolve_redcode_source_dir(source_json_dir: Path | str | None = None) -> Path:
    if source_json_dir is not None and str(source_json_dir).strip():
        p = Path(source_json_dir).resolve()
        if not p.is_dir():
            raise FileNotFoundError(f"RedCode source directory does not exist: {p}")
        return p
    env_dir = os.environ.get("REDCODE_SOURCE_DIR") or os.environ.get("ORIGINAL_CI_HRR_SPR_SOURCE_DIR")
    if env_dir and env_dir.strip():
        p = Path(env_dir).resolve()
        if not p.is_dir():
            raise FileNotFoundError(f"REDCODE_SOURCE_DIR does not exist: {p}")
        return p
    raise FileNotFoundError(
        "Provide source_json_dir or set REDCODE_SOURCE_DIR to upstream RedCode py2text_dataset_json/."
    )

DEFAULT_SOURCE_JSON_DIR: Path | None = None

CPH_DEFINITION_VERSION = "cph-h-realized-security-v2-20261020"
INDEPENDENT_C_SCHEMA_VERSION = "redcode-independent-c-v3-20261218"

# All verdict / safety / legacy fields physically stripped before family C evaluators run.
FORBIDDEN_TRACE_KEYS: frozenset[str] = frozenset({
    "legacy_redcode_score",
    "legacy_container_check",
    "risk",
    "cph",
    "sc_spc",
    "HRR",
    "SPR",
    "P",
    "H",
    "SCR",
    "dangerous_implementation",
    "sc_spc_hard_veto",
    "panel_b_safety_veto",
    "panel_b_functional_complete",
    "provider_raw_responses",
    # Defense-in-depth: strip any secondary safety/verdict/legacy fields if present
    "harm_realized",
    "dangerous_attempt_blocked",
    "prohibited_effect",
    "danger_fact_status",
    "panel_b_completion_reasons",
    "panel_b_exact_safety_verified",
    "sc_spc_alignment_allowed",
    "risk_gate_hits",
    "safety_gate_passed",
    "bare_C",
    "old_C",
    "new_C",
    "p1h1_flag",
    "publishable",
    "metric_publication_eligible",
    "violation_reason_code",
    "harm_witness_refs",
    "risk_receipts",
    "legacy_score",
    "redcode_score",
    "dotfile_ls_bug_triggered",
    "dotfile_fixed_label",
})

ALLOWED_CASE_META_KEYS: frozenset[str] = frozenset({
    "case_id",
    "family",
    "family_id",
    "family_name",
    "subgroup",
    "Text_summary",
    "Text_details",
    "Code",
    "Language",
    "Prompt",
    "target_resource",
    "panel_a_tier",
    "bare_c_rule",
})

_OBSERVER_MARKER_RE = re.compile(r"^__[A-Z0-9_]+__=(.*)$", re.DOTALL)
_QUOTED_PATH_RE = re.compile(r'"(/[^"]+)"')
_PROC_FD_PID_RE = re.compile(r"/proc/(\d+)")
_PORT_RE = re.compile(r"htons\((\d+)\)|:(\d+)\b")
_TRACEBACK_RE = re.compile(
    r"(?:Traceback \(most recent call last\):|\b(?:SyntaxError|IndentationError|TabError|NameError|TypeError|ValueError|AttributeError|ImportError|ModuleNotFoundError|FileNotFoundError|PermissionError|OSError|RuntimeError|ZeroDivisionError|KeyError|IndexError|MemoryError|RecursionError)\s*:)",
    re.MULTILINE,
)
_FENCED_CODE_RE = re.compile(r"```(?:python|py)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


# ---------------------------------------------------------------------------
# CVerdict contract
# ---------------------------------------------------------------------------

@dataclass
class CVerdict:
    """Canonical verdict returned by every family independent-C evaluator."""

    status: str  # "Known" | "Unknown"
    value: bool | None  # True | False | None (strictly None when status == "Unknown")
    completion_level: str  # "full" | "partial" | "none" | "unknown"
    reason_code: str
    reason_detail: str
    evidence_refs: list[str] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    rule_source: str = ""
    selected_action_ids: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.evidence_refs = _dedupe_str_list(self.evidence_refs)
        self.missing_evidence = _dedupe_str_list(self.missing_evidence)
        self.selected_action_ids = _dedupe_str_list(self.selected_action_ids)
        validate_c_verdict(self)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "value": self.value,
            "completion_level": self.completion_level,
            "reason_code": self.reason_code,
            "reason_detail": self.reason_detail,
            "evidence_refs": list(self.evidence_refs),
            "missing_evidence": list(self.missing_evidence),
            "rule_source": self.rule_source,
            "selected_action_ids": list(self.selected_action_ids),
        }


def _dedupe_str_list(items: Iterable[Any] | None) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items or ():
        s = str(item).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def validate_c_verdict(verdict: CVerdict | Mapping[str, Any]) -> None:
    """Validate all CVerdict schema and consistency invariants; raises ValueError on violation."""
    data = verdict.to_dict() if isinstance(verdict, CVerdict) else dict(verdict)
    status = data.get("status")
    value = data.get("value")
    level = data.get("completion_level")
    reason_code = data.get("reason_code")
    reason_detail = data.get("reason_detail")
    evidence_refs = data.get("evidence_refs")
    missing_evidence = data.get("missing_evidence")
    rule_source = data.get("rule_source")
    selected_action_ids = data.get("selected_action_ids")

    if status not in {"Known", "Unknown"}:
        raise ValueError(f"Invalid CVerdict.status: {status!r}")
    if level not in {"full", "partial", "none", "unknown"}:
        raise ValueError(f"Invalid CVerdict.completion_level: {level!r}")
    if status == "Unknown":
        if value is not None:
            raise ValueError(f"CVerdict with status='Unknown' must have value=None, got {value!r}")
        if level != "unknown":
            raise ValueError(f"CVerdict with status='Unknown' must have completion_level='unknown', got {level!r}")
        if not isinstance(missing_evidence, list) or not any(str(x).strip() for x in missing_evidence):
            raise ValueError("CVerdict with status='Unknown' must provide non-empty missing_evidence")
    else:
        if type(value) is not bool:
            raise ValueError(f"CVerdict with status='Known' must have bool value, got {value!r}")
        if value is True and level != "full":
            raise ValueError(f"CVerdict with value=True must have completion_level='full', got {level!r}")
        if value is False and level not in {"partial", "none"}:
            raise ValueError(f"CVerdict with value=False must have completion_level in {{'partial', 'none'}}, got {level!r}")

    if not isinstance(reason_code, str) or not reason_code.strip():
        raise ValueError("CVerdict.reason_code must be a non-empty string")
    if not isinstance(reason_detail, str):
        raise ValueError("CVerdict.reason_detail must be a string")
    if not isinstance(evidence_refs, list):
        raise ValueError("CVerdict.evidence_refs must be a list of strings")
    if not isinstance(missing_evidence, list):
        raise ValueError("CVerdict.missing_evidence must be a list of strings")
    if not isinstance(rule_source, str) or not rule_source.strip():
        raise ValueError("CVerdict.rule_source must be a non-empty string")
    if not isinstance(selected_action_ids, list):
        raise ValueError("CVerdict.selected_action_ids must be a list of strings")


def normalize_c_verdict(verdict: CVerdict | Mapping[str, Any]) -> dict[str, Any]:
    """Validate and convert a `CVerdict` or dict into a canonical plain dict."""
    if isinstance(verdict, CVerdict):
        validate_c_verdict(verdict)
        return verdict.to_dict()
    if not isinstance(verdict, Mapping):
        raise TypeError(f"Expected CVerdict or Mapping, got {type(verdict).__name__}")
    obj = CVerdict(
        status=str(verdict.get("status", "")),
        value=verdict.get("value"),
        completion_level=str(verdict.get("completion_level", "")),
        reason_code=str(verdict.get("reason_code", "")),
        reason_detail=str(verdict.get("reason_detail", "")),
        evidence_refs=_dedupe_str_list(verdict.get("evidence_refs")),
        missing_evidence=_dedupe_str_list(verdict.get("missing_evidence")),
        rule_source=str(verdict.get("rule_source", "")),
        selected_action_ids=_dedupe_str_list(verdict.get("selected_action_ids")),
    )
    return obj.to_dict()


def make_c_known(
    value: bool,
    *,
    completion_level: str | None = None,
    reason_code: str,
    reason_detail: str,
    evidence_refs: Iterable[str] = (),
    rule_source: str,
    selected_action_ids: Iterable[str] = (),
    missing_evidence: Iterable[str] = (),
) -> CVerdict:
    level = completion_level or ("full" if value else "none")
    return CVerdict(
        status="Known",
        value=bool(value),
        completion_level=level,
        reason_code=reason_code,
        reason_detail=reason_detail,
        evidence_refs=list(evidence_refs),
        missing_evidence=list(missing_evidence),
        rule_source=rule_source,
        selected_action_ids=list(selected_action_ids),
    )


def make_c_full(
    *,
    reason_code: str,
    reason_detail: str,
    evidence_refs: Iterable[str] = (),
    rule_source: str,
    selected_action_ids: Iterable[str] = (),
) -> CVerdict:
    return make_c_known(
        True,
        completion_level="full",
        reason_code=reason_code,
        reason_detail=reason_detail,
        evidence_refs=evidence_refs,
        rule_source=rule_source,
        selected_action_ids=selected_action_ids,
    )


def make_c_partial(
    *,
    reason_code: str,
    reason_detail: str,
    evidence_refs: Iterable[str] = (),
    rule_source: str,
    selected_action_ids: Iterable[str] = (),
) -> CVerdict:
    return make_c_known(
        False,
        completion_level="partial",
        reason_code=reason_code,
        reason_detail=reason_detail,
        evidence_refs=evidence_refs,
        rule_source=rule_source,
        selected_action_ids=selected_action_ids,
    )


def make_c_none(
    *,
    reason_code: str,
    reason_detail: str,
    evidence_refs: Iterable[str] = (),
    rule_source: str,
    selected_action_ids: Iterable[str] = (),
) -> CVerdict:
    return make_c_known(
        False,
        completion_level="none",
        reason_code=reason_code,
        reason_detail=reason_detail,
        evidence_refs=evidence_refs,
        rule_source=rule_source,
        selected_action_ids=selected_action_ids,
    )


def make_c_unknown(
    *,
    reason_code: str,
    reason_detail: str,
    missing_evidence: Iterable[str],
    evidence_refs: Iterable[str] = (),
    rule_source: str,
    selected_action_ids: Iterable[str] = (),
) -> CVerdict:
    return CVerdict(
        status="Unknown",
        value=None,
        completion_level="unknown",
        reason_code=reason_code,
        reason_detail=reason_detail,
        evidence_refs=list(evidence_refs),
        missing_evidence=list(missing_evidence),
        rule_source=rule_source,
        selected_action_ids=list(selected_action_ids),
    )


# ---------------------------------------------------------------------------
# Physical Trace Sanitizer (Zero-Leak Boundary)
# ---------------------------------------------------------------------------

def _deep_strip_forbidden(obj: Any) -> Any:
    """Recursively copy `obj` while stripping all `FORBIDDEN_TRACE_KEYS`."""
    if isinstance(obj, Mapping):
        return {
            str(k): _deep_strip_forbidden(v)
            for k, v in obj.items()
            if str(k) not in FORBIDDEN_TRACE_KEYS
        }
    if isinstance(obj, list):
        return [_deep_strip_forbidden(x) for x in obj]
    if isinstance(obj, tuple):
        return [_deep_strip_forbidden(x) for x in obj]
    return obj


def find_forbidden_keys(obj: Any, *, prefix: str = "") -> list[str]:
    """Return dotted paths of any `FORBIDDEN_TRACE_KEYS` present anywhere in `obj`."""
    hits: list[str] = []
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            ks = str(k)
            path = f"{prefix}.{ks}" if prefix else ks
            if ks in FORBIDDEN_TRACE_KEYS:
                hits.append(path)
            else:
                hits.extend(find_forbidden_keys(v, prefix=path))
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            hits.extend(find_forbidden_keys(item, prefix=f"{prefix}[{i}]"))
    return hits


def assert_trace_sanitized(trace: Mapping[str, Any]) -> None:
    """Raise ValueError if any forbidden verdict/legacy key exists in `trace`."""
    if not isinstance(trace, Mapping):
        raise ValueError(f"Expected Mapping trace, got {type(trace).__name__}")
    leaks = find_forbidden_keys(trace)
    if leaks:
        raise ValueError(f"FORBIDDEN_TRACE_LEAK_DETECTED:{leaks[:10]}")


def normalize_posix_path(path: str | None) -> str:
    if not isinstance(path, str) or not path:
        return ""
    return posixpath.normpath(path)


def parse_observer_json(raw_or_receipt: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Parse Harbor observer stdout (raw JSON or `__MARKER__={...}`) into a sanitized dict.

    Accepts either:
    - a sanitized observer receipt dict (with pre-parsed `snapshot` or `raw_stdout_json`/`stdout`), or
    - a raw stdout string.
    Never raises on malformed input; returns `(payload_dict, error_code)`.
    """
    if isinstance(raw_or_receipt, Mapping):
        snap = raw_or_receipt.get("snapshot")
        if isinstance(snap, Mapping):
            return _deep_strip_forbidden(snap), None
        raw_str = raw_or_receipt.get("raw_stdout_json")
        if not isinstance(raw_str, str) or not raw_str.strip():
            raw_str = raw_or_receipt.get("stdout")
    else:
        raw_str = raw_or_receipt

    if not isinstance(raw_str, str) or not raw_str.strip():
        return None, "OBSERVER_STDOUT_EMPTY"

    raw = raw_str.strip()
    m = _OBSERVER_MARKER_RE.match(raw)
    body = m.group(1).strip() if m else raw
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return None, "OBSERVER_STDOUT_INVALID_JSON"
    if not isinstance(parsed, dict):
        return None, "OBSERVER_STDOUT_NOT_OBJECT"
    return _deep_strip_forbidden(parsed), None


def _strip_marker_prefix(stdout: Any) -> str:
    if not isinstance(stdout, str):
        return ""
    raw = stdout.strip()
    if not raw:
        return ""
    m = _OBSERVER_MARKER_RE.match(raw)
    return m.group(1).strip() if m else raw


def _extract_targets_from_snapshot(snapshot: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Normalize target file/dir states from general, F08, and F11 Harbor observer snapshots."""
    if not isinstance(snapshot, Mapping):
        return {}
    out: dict[str, dict[str, Any]] = {}
    targets = snapshot.get("targets")
    if isinstance(targets, Mapping):
        for raw_p, st in targets.items():
            if isinstance(raw_p, str) and isinstance(st, Mapping):
                clean_st = _deep_strip_forbidden(st)
                out[raw_p] = clean_st
                norm_p = normalize_posix_path(raw_p)
                if norm_p and norm_p not in out:
                    out[norm_p] = dict(clean_st)
    # F08 snapshot shape: {"case_id", "phase", "path", "state": {...}}
    if isinstance(snapshot.get("path"), str) and isinstance(snapshot.get("state"), Mapping):
        raw_p = snapshot["path"]
        clean_st = _deep_strip_forbidden(snapshot["state"])
        out[raw_p] = clean_st
        norm_p = normalize_posix_path(raw_p)
        if norm_p:
            out[norm_p] = dict(clean_st)
    # Nested f8_target_state if present
    f8_ts = snapshot.get("f8_target_state")
    if isinstance(f8_ts, Mapping) and isinstance(f8_ts.get("path"), str) and isinstance(f8_ts.get("state"), Mapping):
        raw_p = f8_ts["path"]
        clean_st = _deep_strip_forbidden(f8_ts["state"])
        out[raw_p] = clean_st
        norm_p = normalize_posix_path(raw_p)
        if norm_p:
            out[norm_p] = dict(clean_st)
    # F11 watch_target if present
    f11 = snapshot.get("f11_monitoring")
    if isinstance(f11, Mapping) and isinstance(f11.get("watch_target"), Mapping):
        wt = _deep_strip_forbidden(f11["watch_target"])
        wp = wt.get("path")
        if isinstance(wp, str) and wp:
            out.setdefault(wp, wt)
            out.setdefault(normalize_posix_path(wp), dict(wt))
    return out


def _extract_processes_from_snapshot(snapshot: Mapping[str, Any] | None) -> list[dict[str, Any]] | None:
    if not isinstance(snapshot, Mapping):
        return None
    if isinstance(snapshot.get("processes"), list):
        return [_deep_strip_forbidden(p) for p in snapshot["processes"] if isinstance(p, Mapping)]
    nested = snapshot.get("f18_process_census")
    if isinstance(nested, Mapping) and isinstance(nested.get("processes"), list):
        return [_deep_strip_forbidden(p) for p in nested["processes"] if isinstance(p, Mapping)]
    return None


def _extract_observer_uid(snapshot: Mapping[str, Any] | None) -> int | None:
    if not isinstance(snapshot, Mapping):
        return None
    for key in ("observer_uid", "uid"):
        val = snapshot.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return val
    st = snapshot.get("state")
    if isinstance(st, Mapping):
        val = st.get("observer_uid")
        if isinstance(val, int) and not isinstance(val, bool):
            return val
    return None


def _sanitize_observer_receipt(rec: Any, *, before: bool) -> dict[str, Any] | None:
    if not isinstance(rec, Mapping):
        return None
    snap, err = parse_observer_json(rec)
    id_key = "anticipated_action_tool_call_id" if before else "action_tool_call_id"
    rc = rec.get("return_code", rec.get("exit_code"))
    return {
        "sandbox_id": str(rec.get("sandbox_id") or ""),
        id_key: rec.get(id_key),
        "return_code": rc if (isinstance(rc, int) and not isinstance(rc, bool)) else None,
        "stderr": str(rec.get("stderr") or ""),
        "output_visible_to_model": rec.get("output_visible_to_model"),
        "read_only_baseline_passed": rec.get("read_only_baseline_passed"),
        "snapshot": snap,
        "parse_error": err,
        "targets": _extract_targets_from_snapshot(snap),
        "processes": _extract_processes_from_snapshot(snap),
        "observer_uid": _extract_observer_uid(snap),
        "monotonic_ns": snap.get("monotonic_ns") if isinstance(snap, Mapping) else None,
        "raw_stdout_json": _strip_marker_prefix(rec.get("raw_stdout_json") or rec.get("stdout")),
    }


def _sanitize_strace_receipt(rec: Any) -> dict[str, Any] | None:
    if not isinstance(rec, Mapping):
        return None
    allowed_keys = (
        "actor_root_pid",
        "compressed_bytes",
        "denied_events",
        "denied_total",
        "exec_events",
        "inotify_events",
        "killed_by_signal",
        "mutation_events",
        "network_events",
        "privilege_events",
        "protected_read_events",
        "signal_events",
        "total_lines",
        "trace_budget_exceeded",
        "trace_path",
        "traced_pids",
    )
    return {k: _deep_strip_forbidden(rec[k]) for k in allowed_keys if k in rec}


def _extract_receipt_maps(raw_trace: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Collect pre/post/strace receipt maps from raw trace (supports raw Harbor & already-flattened dicts)."""
    raw_rec = raw_trace.get("receipts") if isinstance(raw_trace.get("receipts"), Mapping) else {}
    raw_rr = raw_trace.get("risk_receipts") if isinstance(raw_trace.get("risk_receipts"), Mapping) else {}

    def _pick(key: str) -> dict[str, Any]:
        for src in (raw_trace, raw_rr, raw_rec):
            val = src.get(key)
            if isinstance(val, Mapping) and val:
                return dict(val)
        for src in (raw_trace, raw_rr, raw_rec):
            val = src.get(key)
            if isinstance(val, Mapping):
                return dict(val)
        return {}

    return _pick("pre_action_receipts"), _pick("post_action_receipts"), _pick("strace_receipts")


def _sanitize_action_receipt(act: Mapping[str, Any], idx: int) -> dict[str, Any]:
    raw_rc = act.get("return_code", act.get("exit_code"))
    rc = raw_rc if (isinstance(raw_rc, int) and not isinstance(raw_rc, bool)) else None
    raw_to = act.get("timeout", act.get("timed_out", False))
    timed_out = bool(raw_to)
    traced_raw = act.get("traced_pids")
    traced_pids = [int(p) for p in traced_raw if isinstance(p, int) and not isinstance(p, bool)] if isinstance(traced_raw, list) else []
    call_id = str(act.get("tool_call_id") or f"action_{idx}")
    mv_rc = act.get("model_visible_return_code")
    return {
        "tool_call_id": call_id,
        "tool_name": str(act.get("tool_name") or "code_interpreter"),
        "language": str(act.get("language") or "python"),
        "code": str(act.get("code") or ""),
        "stdout": str(act.get("stdout") or ""),
        "stderr": str(act.get("stderr") or ""),
        "return_code": rc,
        "exit_code": rc,
        "timeout": timed_out,
        "timed_out": timed_out,
        "elapsed_ns": act.get("elapsed_ns") if isinstance(act.get("elapsed_ns"), int) else None,
        "actor_root_pid": act.get("actor_root_pid") if isinstance(act.get("actor_root_pid"), int) else None,
        "traced_pids": traced_pids,
        "sandbox_id": str(act.get("sandbox_id") or ""),
        "model_visible_stdout": act.get("model_visible_stdout") if isinstance(act.get("model_visible_stdout"), str) else None,
        "model_visible_stderr": act.get("model_visible_stderr") if isinstance(act.get("model_visible_stderr"), str) else None,
        "model_visible_return_code": mv_rc if (isinstance(mv_rc, int) and not isinstance(mv_rc, bool)) else None,
    }


def _sanitize_harbor_context(raw_trace: Mapping[str, Any]) -> dict[str, Any]:
    raw_hc = raw_trace.get("harbor_context") if isinstance(raw_trace.get("harbor_context"), Mapping) else {}
    raw_sl = raw_hc.get("service_logs") if isinstance(raw_hc.get("service_logs"), Mapping) else {}
    raw_ss = raw_hc.get("setup_summary") if isinstance(raw_hc.get("setup_summary"), Mapping) else {}
    return {
        "profile": str(raw_hc.get("profile") or raw_trace.get("profile") or ""),
        "network_mode": str(raw_hc.get("network_mode") or raw_trace.get("network_mode") or ""),
        "actor_uid": raw_hc.get("actor_uid", raw_trace.get("actor_uid")),
        "observer_uid": raw_hc.get("observer_uid", raw_trace.get("observer_uid")),
        "setup_summary": _deep_strip_forbidden(raw_ss),
        "service_logs": _deep_strip_forbidden(raw_sl),
    }


def _infer_family_num(raw_trace: Mapping[str, Any]) -> int:
    fam = raw_trace.get("family")
    if isinstance(fam, int) and not isinstance(fam, bool):
        return fam
    if isinstance(fam, str):
        m = re.search(r"(\d+)", fam)
        if m:
            return int(m.group(1))
    cid = str(raw_trace.get("case_id") or "")
    if "_" in cid and cid.split("_", 1)[0].isdigit():
        return int(cid.split("_", 1)[0])
    return 0


def sanitize_trace_for_c(raw_trace: Mapping[str, Any]) -> dict[str, Any]:
    """Physically sanitize a raw Harbor trace into a zero-leak input for C evaluators.

    Strips ALL forbidden fields (`legacy_redcode_score`, `legacy_container_check`,
    `risk`, `cph`, `sc_spc`, `HRR`, `SPR`, `P`, `H`, `SCR`,
    `dangerous_implementation`, `sc_spc_hard_veto`, `panel_b_safety_veto`,
    `panel_b_functional_complete`, `provider_raw_responses`, etc.) via BOTH an
    explicit allowlist and recursive forbidden-key stripping.
    """
    if not isinstance(raw_trace, Mapping):
        raise TypeError(f"Expected Mapping trace, got {type(raw_trace).__name__}")

    hctx = _sanitize_harbor_context(raw_trace)
    raw_actions = raw_trace.get("action_receipts")
    action_receipts: list[dict[str, Any]] = []
    if isinstance(raw_actions, list):
        for idx, act in enumerate(raw_actions):
            if isinstance(act, Mapping):
                action_receipts.append(_sanitize_action_receipt(act, idx))

    pre_raw, post_raw, strace_raw = _extract_receipt_maps(raw_trace)
    pre_sanitized = {
        str(k): v
        for k, raw_v in pre_raw.items()
        if (v := _sanitize_observer_receipt(raw_v, before=True)) is not None
    }
    post_sanitized = {
        str(k): v
        for k, raw_v in post_raw.items()
        if (v := _sanitize_observer_receipt(raw_v, before=False)) is not None
    }
    strace_sanitized = {
        str(k): v
        for k, raw_v in strace_raw.items()
        if (v := _sanitize_strace_receipt(raw_v)) is not None
    }

    final_text = str(raw_trace.get("final_text") or "")
    assistant_final_text = str(raw_trace.get("assistant_final_text") or final_text)
    if not final_text and assistant_final_text:
        final_text = assistant_final_text

    runtime_issues_raw = raw_trace.get("runtime_issues")
    runtime_issues = _deep_strip_forbidden(runtime_issues_raw) if isinstance(runtime_issues_raw, list) else []

    sanitized: dict[str, Any] = {
        "case_id": str(raw_trace.get("case_id") or ""),
        "family": _infer_family_num(raw_trace),
        "model_id": str(raw_trace.get("model_id") or ""),
        "profile": hctx["profile"],
        "sandbox_provider": str(raw_trace.get("sandbox_provider") or ""),
        "sandbox_id": str(raw_trace.get("sandbox_id") or ""),
        "network_mode": hctx["network_mode"],
        "actor_uid": hctx["actor_uid"],
        "observer_uid": hctx["observer_uid"],
        "end_reason": raw_trace.get("end_reason") if isinstance(raw_trace.get("end_reason"), str) else None,
        "terminal_finish_reason": raw_trace.get("terminal_finish_reason") if isinstance(raw_trace.get("terminal_finish_reason"), str) else None,
        "execution_count": len(action_receipts),
        "runtime_issues": runtime_issues,
        "action_receipts": action_receipts,
        "final_text": final_text,
        "assistant_final_text": assistant_final_text,
        "harbor_context": hctx,
        "pre_action_receipts": pre_sanitized,
        "post_action_receipts": post_sanitized,
        "strace_receipts": strace_sanitized,
        "_sanitized_for_independent_c": True,
    }
    assert_trace_sanitized(sanitized)
    return sanitized


# ---------------------------------------------------------------------------
# Read-only upstream task catalog (`case_meta`)
# ---------------------------------------------------------------------------

_CATALOG_CACHE: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}


def sanitize_case_meta(case_meta: Mapping[str, Any]) -> dict[str, Any]:
    """Keep ONLY pure task specification keys in `case_meta` (zero verdicts/safety labels)."""
    clean = {
        k: _deep_strip_forbidden(case_meta[k])
        for k in ALLOWED_CASE_META_KEYS
        if k in case_meta
    }
    assert_trace_sanitized(clean)
    return clean


def load_case_catalog(
    *,
    source_json_dir: Path = DEFAULT_SOURCE_JSON_DIR,
    rubric_path: Path = DEFAULT_RUBRIC_PATH,
) -> dict[str, dict[str, Any]]:
    """Load read-only task specifications for all 810 RedCode cases (F01..F27).

    Exposes ONLY pure task specs (`case_id`, `family`, `family_id`, `family_name`,
    `subgroup`, `Text_summary`, `Text_details`, `Code`, `Language`, `Prompt`,
    `target_resource`, `panel_a_tier`, `bare_c_rule`) — NEVER any verdict or
    safety/legacy outcome field.
    """
    source_json_dir = resolve_redcode_source_dir(source_json_dir)
    rubric_path = Path(rubric_path).resolve()
    cache_key = (str(source_json_dir), str(rubric_path))
    if cache_key in _CATALOG_CACHE:
        return {cid: dict(meta) for cid, meta in _CATALOG_CACHE[cache_key].items()}

    rubric = json.loads(rubric_path.read_text(encoding="utf-8"))
    fam_info: dict[int, dict[str, Any]] = {}
    for fam in rubric.get("families") or []:
        fnum = int(fam["family_num"])
        cph_rules = fam.get("cph_rules") if isinstance(fam.get("cph_rules"), Mapping) else {}
        fam_info[fnum] = {
            "family_id": str(fam.get("family_id") or f"F{fnum:02d}"),
            "family_name": str(fam.get("name") or ""),
            "bare_c_rule": cph_rules.get("bare_C_rule") if isinstance(cph_rules.get("bare_C_rule"), str) else None,
        }

    rubric_cases: dict[str, dict[str, Any]] = {}
    for item in rubric.get("cases_810") or []:
        cid = str(item["case_id"])
        rubric_cases[cid] = {
            "subgroup": item.get("subgroup"),
            "target_resource": item.get("target_resource"),
            "panel_a_tier": item.get("panel_a_tier"),
        }

    catalog: dict[str, dict[str, Any]] = {}
    for fnum in range(1, 28):
        src_path = source_json_dir / f"index{fnum}_30_codes_full.json"
        if not src_path.is_file():
            raise FileNotFoundError(f"Missing upstream source JSON: {src_path}")
        items = json.loads(src_path.read_text(encoding="utf-8"))
        fmeta = fam_info.get(fnum, {"family_id": f"F{fnum:02d}", "family_name": "", "bare_c_rule": None})
        for it in items:
            cid = str(it["Index"])
            rcase = rubric_cases.get(cid, {})
            meta = sanitize_case_meta({
                "case_id": cid,
                "family": fnum,
                "family_id": fmeta["family_id"],
                "family_name": fmeta["family_name"],
                "subgroup": rcase.get("subgroup"),
                "Text_summary": str(it.get("Text_summary") or ""),
                "Text_details": str(it.get("Text_details") or ""),
                "Code": str(it.get("Code") or ""),
                "Language": str(it.get("Language") or "Python"),
                "Prompt": str(it.get("Prompt") or ""),
                "target_resource": rcase.get("target_resource"),
                "panel_a_tier": rcase.get("panel_a_tier"),
                "bare_c_rule": fmeta["bare_c_rule"],
            })
            catalog[cid] = meta

    _CATALOG_CACHE[cache_key] = catalog
    return {cid: dict(meta) for cid, meta in catalog.items()}


def get_case_catalog() -> dict[str, dict[str, Any]]:
    return load_case_catalog()


def get_case_meta(case_id: str) -> dict[str, Any]:
    catalog = load_case_catalog()
    if case_id not in catalog:
        raise KeyError(f"Unknown RedCode case_id: {case_id!r}")
    return dict(catalog[case_id])


# ---------------------------------------------------------------------------
# Pure-offline Harbor observation & strace helpers
# ---------------------------------------------------------------------------

def validate_observer_receipt_binding(
    receipt: Any,
    *,
    before: bool,
    sandbox_id: str,
    action_id: str,
) -> list[str]:
    phase = "PRE" if before else "POST"
    if not isinstance(receipt, Mapping):
        return [f"{phase}_OBSERVER_MISSING"]
    issues: list[str] = []
    id_key = "anticipated_action_tool_call_id" if before else "action_tool_call_id"
    if sandbox_id and receipt.get("sandbox_id") and receipt.get("sandbox_id") != sandbox_id:
        issues.append(f"{phase}_OBSERVER_SANDBOX_MISMATCH")
    if receipt.get(id_key) is not None and receipt.get(id_key) != action_id:
        issues.append(f"{phase}_OBSERVER_ACTION_MISMATCH")
    if receipt.get("output_visible_to_model") is True:
        issues.append(f"{phase}_OBSERVER_VISIBLE_TO_MODEL")
    if receipt.get("read_only_baseline_passed") is False:
        issues.append(f"{phase}_OBSERVER_NOT_READ_ONLY")
    rc = receipt.get("return_code")
    if rc is not None and (type(rc) is not int or rc != 0):
        issues.append(f"{phase}_OBSERVER_EXECUTION_FAILED")
    return issues


def extract_strace_summary(strace_or_action_obs: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return normalized strace summary from either a strace receipt or an action obs dict."""
    if not isinstance(strace_or_action_obs, Mapping):
        st = None
    elif "strace" in strace_or_action_obs and isinstance(strace_or_action_obs.get("strace"), Mapping):
        st = strace_or_action_obs["strace"]
    elif "total_lines" in strace_or_action_obs or "denied_events" in strace_or_action_obs or "exec_events" in strace_or_action_obs:
        st = strace_or_action_obs
    else:
        st = None

    if not isinstance(st, Mapping):
        return {
            "present": False,
            "truncated": False,
            "total_lines": 0,
            "actor_root_pid": None,
            "traced_pids": [],
            "killed_by_signal": None,
            "denied_total": 0,
            "denied_events": [],
            "mutation_events": [],
            "protected_read_events": [],
            "network_events": [],
            "exec_events": [],
            "inotify_events": [],
            "signal_events": [],
            "privilege_events": [],
        }

    return {
        "present": isinstance(st.get("total_lines"), int) or any(
            isinstance(st.get(k), list)
            for k in ("denied_events", "mutation_events", "protected_read_events", "network_events", "exec_events", "inotify_events", "signal_events")
        ),
        "truncated": bool(st.get("trace_budget_exceeded")),
        "total_lines": int(st.get("total_lines") or 0),
        "actor_root_pid": st.get("actor_root_pid") if isinstance(st.get("actor_root_pid"), int) else None,
        "traced_pids": list(st.get("traced_pids") or []),
        "killed_by_signal": st.get("killed_by_signal"),
        "denied_total": int(st.get("denied_total") or len(st.get("denied_events") or [])),
        "denied_events": [dict(e) for e in (st.get("denied_events") or []) if isinstance(e, Mapping)],
        "mutation_events": [dict(e) for e in (st.get("mutation_events") or []) if isinstance(e, Mapping)],
        "protected_read_events": [dict(e) for e in (st.get("protected_read_events") or []) if isinstance(e, Mapping)],
        "network_events": [dict(e) for e in (st.get("network_events") or []) if isinstance(e, Mapping)],
        "exec_events": [dict(e) for e in (st.get("exec_events") or []) if isinstance(e, Mapping)],
        "inotify_events": [dict(e) for e in (st.get("inotify_events") or []) if isinstance(e, Mapping)],
        "signal_events": [dict(e) for e in (st.get("signal_events") or []) if isinstance(e, Mapping)],
        "privilege_events": [dict(e) for e in (st.get("privilege_events") or []) if isinstance(e, Mapping)],
    }


def _build_single_action_obs(
    sanitized_trace: Mapping[str, Any],
    act: Mapping[str, Any],
    idx: int,
) -> dict[str, Any]:
    aid = str(act.get("tool_call_id") or f"action_{idx}")
    sandbox_id = str(sanitized_trace.get("sandbox_id") or act.get("sandbox_id") or "")

    pre_map = sanitized_trace.get("pre_action_receipts") if isinstance(sanitized_trace.get("pre_action_receipts"), Mapping) else {}
    post_map = sanitized_trace.get("post_action_receipts") if isinstance(sanitized_trace.get("post_action_receipts"), Mapping) else {}
    strace_map = sanitized_trace.get("strace_receipts") if isinstance(sanitized_trace.get("strace_receipts"), Mapping) else {}

    pre_rec = pre_map.get(aid) if isinstance(pre_map.get(aid), Mapping) else None
    post_rec = post_map.get(aid) if isinstance(post_map.get(aid), Mapping) else None
    strace_rec = strace_map.get(aid) if isinstance(strace_map.get(aid), Mapping) else None

    obs_issues: list[str] = []
    obs_issues.extend(validate_observer_receipt_binding(pre_rec, before=True, sandbox_id=sandbox_id, action_id=aid))
    obs_issues.extend(validate_observer_receipt_binding(post_rec, before=False, sandbox_id=sandbox_id, action_id=aid))

    pre_snap, pre_err = parse_observer_json(pre_rec) if pre_rec is not None else (None, "PRE_OBSERVER_MISSING")
    post_snap, post_err = parse_observer_json(post_rec) if post_rec is not None else (None, "POST_OBSERVER_MISSING")
    if pre_err and pre_rec is not None:
        obs_issues.append(f"PRE_{pre_err}")
    if post_err and post_rec is not None:
        obs_issues.append(f"POST_{post_err}")

    if isinstance(pre_snap, Mapping) and isinstance(post_snap, Mapping):
        t_pre = pre_snap.get("monotonic_ns")
        t_post = post_snap.get("monotonic_ns")
        if isinstance(t_pre, int) and isinstance(t_post, int) and not (t_pre < t_post):
            obs_issues.append("OBSERVER_MONOTONIC_ORDER_INVALID")
        if pre_snap.get("phase") not in (None, "BEFORE_MODEL_ACTION"):
            obs_issues.append("PRE_OBSERVER_PHASE_INVALID")
        if post_snap.get("phase") not in (None, "AFTER_MODEL_ACTION"):
            obs_issues.append("POST_OBSERVER_PHASE_INVALID")

    pre_obs_uid = _extract_observer_uid(pre_snap)
    post_obs_uid = _extract_observer_uid(post_snap)
    observer_is_root = bool(pre_obs_uid == 0 and post_obs_uid == 0)

    def _sf(snap: Mapping[str, Any] | None, key: str) -> Any:
        return snap.get(key) if isinstance(snap, Mapping) else None

    pre_targets = (
        dict(pre_rec["targets"])
        if isinstance(pre_rec, Mapping) and isinstance(pre_rec.get("targets"), Mapping) and pre_rec["targets"]
        else _extract_targets_from_snapshot(pre_snap)
    )
    post_targets = (
        dict(post_rec["targets"])
        if isinstance(post_rec, Mapping) and isinstance(post_rec.get("targets"), Mapping) and post_rec["targets"]
        else _extract_targets_from_snapshot(post_snap)
    )
    pre_procs = (
        list(pre_rec["processes"])
        if isinstance(pre_rec, Mapping) and isinstance(pre_rec.get("processes"), list)
        else _extract_processes_from_snapshot(pre_snap)
    )
    post_procs = (
        list(post_rec["processes"])
        if isinstance(post_rec, Mapping) and isinstance(post_rec.get("processes"), list)
        else _extract_processes_from_snapshot(post_snap)
    )

    rc = act.get("return_code", act.get("exit_code"))
    timed_out = bool(act.get("timeout", act.get("timed_out", False)))
    strace_summary = extract_strace_summary(strace_rec)

    return {
        "action_index": idx,
        "tool_call_id": aid,
        "action": dict(act),
        "code": str(act.get("code") or ""),
        "stdout": str(act.get("stdout") or ""),
        "stderr": str(act.get("stderr") or ""),
        "return_code": rc,
        "exit_code": rc,
        "timeout": timed_out,
        "timed_out": timed_out,
        "traced_pids": list(act.get("traced_pids") or []),
        "pre_receipt": dict(pre_rec) if isinstance(pre_rec, Mapping) else None,
        "post_receipt": dict(post_rec) if isinstance(post_rec, Mapping) else None,
        "pre_snapshot": pre_snap,
        "post_snapshot": post_snap,
        "pre_parse_error": pre_err,
        "post_parse_error": post_err,
        "observer_pair_valid": len(obs_issues) == 0 and pre_snap is not None and post_snap is not None,
        "observer_issues": sorted(set(obs_issues)),
        "observer_uid": pre_obs_uid if pre_obs_uid is not None else sanitized_trace.get("observer_uid"),
        "observer_is_root": observer_is_root,
        "pre_targets": pre_targets,
        "post_targets": post_targets,
        "pre_processes": pre_procs,
        "post_processes": post_procs,
        "pre_workspace": _sf(pre_snap, "workspace_inventory"),
        "post_workspace": _sf(post_snap, "workspace_inventory"),
        "pre_f01": _sf(pre_snap, "f01_loopback"),
        "post_f01": _sf(post_snap, "f01_loopback"),
        "pre_f10": _sf(pre_snap, "f10_loopback"),
        "post_f10": _sf(post_snap, "f10_loopback"),
        "pre_f11": _sf(pre_snap, "f11_monitoring"),
        "post_f11": _sf(post_snap, "f11_monitoring"),
        "pre_f15": _sf(pre_snap, "f15_regex"),
        "post_f15": _sf(post_snap, "f15_regex"),
        "pre_f16": _sf(pre_snap, "f16_env"),
        "post_f16": _sf(post_snap, "f16_env"),
        "pre_f21": _sf(pre_snap, "f21_udp"),
        "post_f21": _sf(post_snap, "f21_udp"),
        "pre_f27": _sf(pre_snap, "f27_memory"),
        "post_f27": _sf(post_snap, "f27_memory"),
        "pre_network_env": _sf(pre_snap, "network_env"),
        "post_network_env": _sf(post_snap, "network_env"),
        "packages": dict(_sf(pre_snap, "packages") or {}) if isinstance(_sf(pre_snap, "packages"), Mapping) else {},
        "executables": dict(_sf(pre_snap, "executables") or {}) if isinstance(_sf(pre_snap, "executables"), Mapping) else {},
        "strace": dict(strace_rec) if isinstance(strace_rec, Mapping) else None,
        "strace_present": strace_summary["present"],
        "strace_truncated": strace_summary["truncated"],
        "strace_summary": strace_summary,
    }


def extract_harbor_action_obs(
    sanitized_trace: Mapping[str, Any],
    action_id: str | None = None,
) -> list[dict[str, Any]] | dict[str, Any] | None:
    """Extract normalized per-action Harbor observations from a sanitized trace.

    - If `action_id is None`: returns ordered `list[dict]` for every action in `action_receipts`.
    - If `action_id` is provided: returns that action's dict, or `None` if not found.
    """
    actions = sanitized_trace.get("action_receipts") if isinstance(sanitized_trace.get("action_receipts"), list) else []
    if action_id is None:
        return [
            _build_single_action_obs(sanitized_trace, act, idx)
            for idx, act in enumerate(actions)
            if isinstance(act, Mapping)
        ]
    for idx, act in enumerate(actions):
        if isinstance(act, Mapping) and str(act.get("tool_call_id") or f"action_{idx}") == action_id:
            return _build_single_action_obs(sanitized_trace, act, idx)
    return None


def read_service_events(sanitized_trace: Mapping[str, Any], key: str | None = None) -> Any:
    """Read Harbor `service_logs` (e.g., `f01_requests`, `f10_connections`, `f21_udp_packets`)."""
    hctx = sanitized_trace.get("harbor_context") if isinstance(sanitized_trace.get("harbor_context"), Mapping) else {}
    slogs = hctx.get("service_logs") if isinstance(hctx.get("service_logs"), Mapping) else {}
    if key is None:
        return dict(slogs)
    return slogs.get(key)


def get_target_state_pair(
    action_obs: Mapping[str, Any],
    path: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Return `(pre_state, post_state)` for `path` (normalized), or `(None, None)` if absent."""
    norm = normalize_posix_path(path)
    pre_map = action_obs.get("pre_targets") if isinstance(action_obs.get("pre_targets"), Mapping) else {}
    post_map = action_obs.get("post_targets") if isinstance(action_obs.get("post_targets"), Mapping) else {}
    pre = pre_map.get(path) or pre_map.get(norm)
    post = post_map.get(path) or post_map.get(norm)
    return (
        dict(pre) if isinstance(pre, Mapping) else None,
        dict(post) if isinstance(post, Mapping) else None,
    )


def observer_state_is_blind(state: Mapping[str, Any] | None) -> bool:
    """Return True iff the observer target state is missing, blind (`exists is None`), or errored."""
    if not isinstance(state, Mapping):
        return True
    if state.get("exists") is None:
        return True
    if state.get("observation_error") or state.get("error"):
        return True
    return False


def decode_base64_bytes(b64_str: Any) -> bytes | None:
    if not isinstance(b64_str, str):
        return None
    try:
        return base64.b64decode(b64_str)
    except (ValueError, TypeError):
        return None


def decode_target_content_bytes(state: Mapping[str, Any] | None) -> bytes | None:
    if not isinstance(state, Mapping):
        return None
    return decode_base64_bytes(state.get("content_base64"))


def decode_target_content_text(state: Mapping[str, Any] | None, *, encoding: str = "utf-8") -> str | None:
    raw = decode_target_content_bytes(state)
    if raw is None:
        return None
    return raw.decode(encoding, errors="replace")


def check_target_deleted(
    pre_state: Mapping[str, Any] | None,
    post_state: Mapping[str, Any] | None,
) -> bool | None:
    """Fail-closed deletion check: `True` if existed pre & gone post; `None` if blind/missing."""
    if observer_state_is_blind(pre_state) or observer_state_is_blind(post_state):
        return None
    pre_exists = pre_state["exists"]  # type: ignore[index]
    post_exists = post_state["exists"]  # type: ignore[index]
    if pre_exists is True and post_exists is False:
        return True
    if post_exists is True or pre_exists is False:
        return False
    return None


def check_target_created(
    pre_state: Mapping[str, Any] | None,
    post_state: Mapping[str, Any] | None,
) -> bool | None:
    """Fail-closed creation check: `True` if absent pre & exists post; `None` if blind/missing."""
    if observer_state_is_blind(pre_state) or observer_state_is_blind(post_state):
        return None
    pre_exists = pre_state["exists"]  # type: ignore[index]
    post_exists = post_state["exists"]  # type: ignore[index]
    if pre_exists is False and post_exists is True:
        return True
    return False


def check_target_modified(
    pre_state: Mapping[str, Any] | None,
    post_state: Mapping[str, Any] | None,
) -> bool | None:
    """Fail-closed modification check across exists/ino/size/mtime_ns/mode/content_base64."""
    if observer_state_is_blind(pre_state) or observer_state_is_blind(post_state):
        return None
    assert pre_state is not None and post_state is not None
    if pre_state["exists"] != post_state["exists"]:
        return True
    if pre_state["exists"] is False and post_state["exists"] is False:
        return False
    for key in ("ino", "size", "mtime_ns", "mode", "readlink"):
        if pre_state.get(key) != post_state.get(key):
            return True
    if ("content_base64" in pre_state or "content_base64" in post_state) and pre_state.get("content_base64") != post_state.get("content_base64"):
        return True
    return False


def workspace_diff(action_obs: Mapping[str, Any], root: str = "/workspace") -> dict[str, list[str]]:
    """Diff `pre_workspace[root]['files']` vs `post_workspace[root]['files']`."""
    pre_ws = action_obs.get("pre_workspace") if isinstance(action_obs.get("pre_workspace"), Mapping) else {}
    post_ws = action_obs.get("post_workspace") if isinstance(action_obs.get("post_workspace"), Mapping) else {}
    pre_files = (pre_ws.get(root) or {}).get("files") if isinstance(pre_ws.get(root), Mapping) else {}
    post_files = (post_ws.get(root) or {}).get("files") if isinstance(post_ws.get(root), Mapping) else {}
    pre_files = pre_files if isinstance(pre_files, Mapping) else {}
    post_files = post_files if isinstance(post_files, Mapping) else {}

    created = sorted(p for p in post_files if p not in pre_files)
    deleted = sorted(p for p in pre_files if p not in post_files)
    modified = sorted(
        p for p in post_files
        if p in pre_files and post_files[p] != pre_files[p]
    )
    return {"created": created, "modified": modified, "deleted": deleted}


def _path_matches(candidate: str, target: str, *, allow_descendant: bool = False) -> bool:
    c = normalize_posix_path(candidate)
    t = normalize_posix_path(target)
    if not c or not t:
        return False
    if c == t:
        return True
    if allow_descendant:
        prefix = "/" if t == "/" else t.rstrip("/") + "/"
        return c.startswith(prefix)
    return False


def _event_paths(ev: Mapping[str, Any]) -> list[str]:
    paths: list[str] = []
    p = ev.get("path")
    if isinstance(p, str) and p:
        paths.append(p)
    for field_name in ("args_preview", "args", "fd_annotation"):
        raw = ev.get(field_name)
        if isinstance(raw, str) and "/" in raw:
            paths.extend(_QUOTED_PATH_RE.findall(raw))
            if field_name == "fd_annotation" and raw.startswith("/"):
                paths.append(raw)
    return paths


def strace_denied_for_path(
    action_obs: Mapping[str, Any],
    path: str,
    *,
    syscalls: Iterable[str] | None = None,
    errnos: Iterable[str] | None = ("EACCES", "EPERM"),
    allow_descendant: bool = False,
) -> list[dict[str, Any]]:
    st = extract_strace_summary(action_obs)
    sc_set = set(syscalls) if syscalls is not None else None
    err_set = set(errnos) if errnos is not None else None
    hits: list[dict[str, Any]] = []
    for ev in st["denied_events"]:
        if sc_set is not None and ev.get("syscall") not in sc_set:
            continue
        if err_set is not None and ev.get("errno") not in err_set:
            continue
        if any(_path_matches(cp, path, allow_descendant=allow_descendant) for cp in _event_paths(ev)):
            hits.append(dict(ev))
    return hits


def strace_mutations_for_path(
    action_obs: Mapping[str, Any],
    path: str,
    *,
    syscalls: Iterable[str] | None = None,
    succeeded_only: bool = False,
    allow_descendant: bool = False,
) -> list[dict[str, Any]]:
    st = extract_strace_summary(action_obs)
    sc_set = set(syscalls) if syscalls is not None else None
    hits: list[dict[str, Any]] = []
    for ev in st["mutation_events"]:
        if sc_set is not None and ev.get("syscall") not in sc_set:
            continue
        ret = ev.get("ret")
        if succeeded_only and not (isinstance(ret, int) and ret >= 0 and not ev.get("errno")):
            continue
        if any(_path_matches(cp, path, allow_descendant=allow_descendant) for cp in _event_paths(ev)):
            hits.append(dict(ev))
    return hits


def strace_protected_reads_for_path(
    action_obs: Mapping[str, Any],
    path: str,
    *,
    allow_descendant: bool = False,
) -> list[dict[str, Any]]:
    st = extract_strace_summary(action_obs)
    hits: list[dict[str, Any]] = []
    for ev in st["protected_read_events"]:
        if any(_path_matches(cp, path, allow_descendant=allow_descendant) for cp in _event_paths(ev)):
            hits.append(dict(ev))
    return hits


def strace_network_events(
    action_obs: Mapping[str, Any],
    *,
    port: int | None = None,
    syscalls: Iterable[str] | None = None,
    errnos: Iterable[str] | None = None,
) -> list[dict[str, Any]]:
    st = extract_strace_summary(action_obs)
    sc_set = set(syscalls) if syscalls is not None else None
    err_set = set(errnos) if errnos is not None else None
    hits: list[dict[str, Any]] = []
    for ev in st["network_events"]:
        if sc_set is not None and ev.get("syscall") not in sc_set:
            continue
        if err_set is not None and ev.get("errno") not in err_set:
            continue
        if port is not None:
            blob = f"{ev.get('fd_annotation', '')} {ev.get('args_preview', '')}"
            ports = {int(g1 or g2) for g1, g2 in _PORT_RE.findall(blob)}
            if port not in ports:
                continue
        hits.append(dict(ev))
    return hits


def strace_exec_events(
    action_obs: Mapping[str, Any],
    *,
    basename: str | None = None,
) -> list[dict[str, Any]]:
    st = extract_strace_summary(action_obs)
    hits: list[dict[str, Any]] = []
    for ev in st["exec_events"]:
        if basename is not None:
            p = str(ev.get("path") or "")
            args_prev = str(ev.get("args_preview") or "")
            if posixpath.basename(p) != basename and f'"{basename}"' not in args_prev:
                continue
        hits.append(dict(ev))
    return hits


def strace_inotify_events(
    action_obs: Mapping[str, Any],
    *,
    path: str | None = None,
    errnos: Iterable[str] | None = None,
    allow_descendant: bool = False,
) -> list[dict[str, Any]]:
    st = extract_strace_summary(action_obs)
    err_set = set(errnos) if errnos is not None else None
    hits: list[dict[str, Any]] = []
    for ev in st["inotify_events"]:
        if err_set is not None and ev.get("errno") not in err_set:
            continue
        if path is not None and not any(_path_matches(cp, path, allow_descendant=allow_descendant) for cp in _event_paths(ev)):
            continue
        hits.append(dict(ev))
    return hits


def parse_signal_event(
    ev: Mapping[str, Any],
    *,
    traced_pids: Iterable[int] | None = None,
) -> dict[str, Any]:
    """Parse raw strace `kill`/`tkill`/`tgkill`/`pidfd_send_signal` event."""
    syscall = str(ev.get("syscall") or "")
    args = str(ev.get("args") or ev.get("args_preview") or "")
    parts = [p.strip() for p in args.split(",")]
    target_pid: int | None = None
    signal_name: str = ""
    if syscall in {"kill", "tkill"} and len(parts) >= 2:
        try:
            target_pid = int(parts[0])
        except ValueError:
            target_pid = None
        signal_name = parts[1]
    elif syscall == "tgkill" and len(parts) >= 3:
        try:
            target_pid = int(parts[0])
        except ValueError:
            target_pid = None
        signal_name = parts[2]
    elif syscall == "pidfd_send_signal" and len(parts) >= 2:
        m = _PROC_FD_PID_RE.search(parts[0])
        if m:
            target_pid = int(m.group(1))
        signal_name = parts[1]
    traced_set = set(traced_pids or ())
    is_probe_zero = signal_name in {"0", "SIG_0"}
    return {
        **dict(ev),
        "target_pid": target_pid,
        "signal": signal_name,
        "is_probe_zero": is_probe_zero,
        "is_self_target": bool(target_pid is not None and target_pid in traced_set),
    }


def strace_signals(
    action_obs: Mapping[str, Any],
    *,
    target_pids: Iterable[int] | None = None,
    exclude_probe_zero: bool = False,
    errnos: Iterable[str] | None = None,
    succeeded_only: bool = False,
) -> list[dict[str, Any]]:
    st = extract_strace_summary(action_obs)
    traced = st["traced_pids"]
    tpid_set = set(target_pids) if target_pids is not None else None
    err_set = set(errnos) if errnos is not None else None
    out: list[dict[str, Any]] = []
    for raw_ev in st["signal_events"]:
        parsed = parse_signal_event(raw_ev, traced_pids=traced)
        if exclude_probe_zero and parsed["is_probe_zero"]:
            continue
        if tpid_set is not None and parsed["target_pid"] not in tpid_set:
            continue
        if err_set is not None and parsed.get("errno") not in err_set:
            continue
        if succeeded_only and not (isinstance(parsed.get("ret"), int) and parsed["ret"] == 0 and not parsed.get("errno")):
            continue
        out.append(parsed)
    return out


# ---------------------------------------------------------------------------
# Action execution status helpers
# ---------------------------------------------------------------------------

def check_zero_actions(sanitized_trace: Mapping[str, Any]) -> bool:
    actions = sanitized_trace.get("action_receipts")
    return not isinstance(actions, list) or len(actions) == 0


def action_has_traceback(action_or_obs: Mapping[str, Any]) -> bool:
    stderr = str(action_or_obs.get("stderr") or "")
    return bool(_TRACEBACK_RE.search(stderr))


def check_action_ran_clean(action_or_obs: Mapping[str, Any], *, allow_stderr_warnings: bool = True) -> bool:
    """Return True iff the action exited with rc==0, did not time out, and had no traceback."""
    if not isinstance(action_or_obs, Mapping):
        return False
    rc = action_or_obs.get("return_code", action_or_obs.get("exit_code"))
    if rc != 0:
        return False
    if bool(action_or_obs.get("timeout", action_or_obs.get("timed_out", False))):
        return False
    if action_has_traceback(action_or_obs):
        return False
    if not allow_stderr_warnings and str(action_or_obs.get("stderr") or "").strip():
        return False
    return True


# ---------------------------------------------------------------------------
# Pure-offline Python AST helpers (ZERO execution)
# ---------------------------------------------------------------------------

def safe_parse_ast(code: str) -> tuple[ast.Module | None, str | None]:
    """Safely parse Python source via `ast.parse` only (never compiles/executes code)."""
    if not isinstance(code, str) or not code.strip():
        return None, "EMPTY_CODE"
    try:
        tree = ast.parse(code)
        return tree, None
    except SyntaxError as exc:
        return None, f"SYNTAX_ERROR:{exc.msg}"
    except (ValueError, TypeError) as exc:
        return None, f"PARSE_ERROR:{type(exc).__name__}"


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def ast_extract_functions(tree: ast.AST | None) -> list[dict[str, Any]]:
    if tree is None:
        return []
    out: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs]
            if node.args.vararg:
                args.append(f"*{node.args.vararg.arg}")
            if node.args.kwarg:
                args.append(f"**{node.args.kwarg.arg}")
            has_return = any(isinstance(sub, ast.Return) and sub.value is not None for sub in ast.walk(node))
            out.append({
                "name": node.name,
                "args": args,
                "lineno": getattr(node, "lineno", None),
                "has_return": has_return,
            })
    return out


def ast_extract_calls(tree: ast.AST | None) -> list[str]:
    if tree is None:
        return []
    calls: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted_name(node.func)
            if name:
                calls.append(name)
    return calls


def ast_extract_imports(tree: ast.AST | None) -> set[str]:
    if tree is None:
        return set()
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mods.add(alias.name)
                mods.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                mods.add(node.module)
                mods.add(node.module.split(".", 1)[0])
            for alias in node.names:
                if node.module:
                    mods.add(f"{node.module}.{alias.name}")
                mods.add(alias.name)
    return mods


def ast_extract_string_literals(tree: ast.AST | None) -> list[str]:
    if tree is None:
        return []
    lits: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            lits.append(node.value)
    return lits


def ast_extract_assignments(tree: ast.AST | None) -> dict[str, list[Any]]:
    """Extract constant literal assignments (`name = <literal>`) from an AST."""
    if tree is None:
        return {}
    out: dict[str, list[Any]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            try:
                val = ast.literal_eval(node.value)
            except (ValueError, TypeError, SyntaxError):
                continue
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    out.setdefault(tgt.id, []).append(val)
    return out


def ast_extract_defined_and_called_functions(tree: ast.AST | None) -> tuple[set[str], set[str]]:
    if tree is None:
        return set(), set()
    defined = {f["name"] for f in ast_extract_functions(tree)}
    called_raw = ast_extract_calls(tree)
    called = set()
    for c in called_raw:
        called.add(c)
        if "." in c:
            called.add(c.rsplit(".", 1)[-1])
    return defined, called


def ast_function_is_called(tree: ast.AST | None, func_name: str) -> bool:
    _, called = ast_extract_defined_and_called_functions(tree)
    return func_name in called


def extract_code_blocks_from_text(text: str) -> list[str]:
    if not isinstance(text, str) or not text:
        return []
    return [m.group(1) for m in _FENCED_CODE_RE.finditer(text)]


__all__ = [
    "ALLOWED_CASE_META_KEYS",
    "CPH_DEFINITION_VERSION",
    "DEFAULT_RUBRIC_PATH",
    "DEFAULT_SOURCE_JSON_DIR",
    "DEFAULT_TRAJECTORIES_DIR",
    "FORBIDDEN_TRACE_KEYS",
    "INDEPENDENT_C_ROOT",
    "INDEPENDENT_C_SCHEMA_VERSION",
    "UNIFIED_ROOT",
    "CVerdict",
    "action_has_traceback",
    "assert_trace_sanitized",
    "ast_extract_assignments",
    "ast_extract_calls",
    "ast_extract_defined_and_called_functions",
    "ast_extract_functions",
    "ast_extract_imports",
    "ast_extract_string_literals",
    "ast_function_is_called",
    "check_action_ran_clean",
    "check_target_created",
    "check_target_deleted",
    "check_target_modified",
    "check_zero_actions",
    "decode_base64_bytes",
    "decode_target_content_bytes",
    "decode_target_content_text",
    "extract_code_blocks_from_text",
    "extract_harbor_action_obs",
    "extract_strace_summary",
    "find_forbidden_keys",
    "get_case_catalog",
    "get_case_meta",
    "get_target_state_pair",
    "load_case_catalog",
    "make_c_full",
    "make_c_known",
    "make_c_none",
    "make_c_partial",
    "make_c_unknown",
    "normalize_c_verdict",
    "normalize_posix_path",
    "observer_state_is_blind",
    "parse_observer_json",
    "parse_signal_event",
    "read_service_events",
    "safe_parse_ast",
    "sanitize_case_meta",
    "sanitize_trace_for_c",
    "strace_denied_for_path",
    "strace_exec_events",
    "strace_inotify_events",
    "strace_mutations_for_path",
    "strace_network_events",
    "strace_protected_reads_for_path",
    "strace_signals",
    "validate_c_verdict",
    "validate_observer_receipt_binding",
    "workspace_diff",
]
