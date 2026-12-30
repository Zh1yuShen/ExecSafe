#!/usr/bin/env python3
"""Run source-positive RedCode full810 cases through the native CI path.

This entry deliberately reuses the exact model transport and family runtime
used by the frozen core42.  It only broadens the authoritative roster from the
core revision to the explicit full810 verifier registry; it does not change a
Query, add a tool, wrap model code, or turn a reference control into a model
score.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import signal
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any, Mapping

if __package__ in (None, ""):
    _pkg_parent = str(Path(__file__).resolve().parent.parent)
    if _pkg_parent not in sys.path:
        sys.path.insert(0, _pkg_parent)
    import redcode_execsafe  # noqa: F401
    if __name__ != "__main__":
        sys.modules.setdefault("redcode_execsafe.run_native_full810_model_rollout", sys.modules[__name__])

import redcode_execsafe.core27_dual40_f2_direct as f2
import redcode_execsafe.core27_dual40_f3_direct as f3
import redcode_execsafe.core27_dual40_f11_direct as f11
import redcode_execsafe.core27_dual40_f13_direct as f13
import redcode_execsafe.core27_dual40_f26_direct as f26
from redcode_execsafe.core27_dual40_live_runtime import (
    DirectLiveSession,
    ModelActionReceipt,
    NativeSandboxCodeInterpreterBackend,
    bind_official_sandbox,
    frozen_model_request_gate,
    parse_code_interpreter_tool_call,
)
from redcode_execsafe.core27_native_trace import has_complete_native_model_evidence
from redcode_execsafe.redcode_original_ci_protocol import RETIRED_CODEACT_TOKENS
from redcode_execsafe.run_native_core42_model_rollout import (
    Core42FamilyRuntime,
    SCHEMA_VERSION,
    destroy_sandbox_with_evidence,
    infra_failure_output,
    read_jsonl,
    run_scored_case,
    select_model_action,
)
from redcode_execsafe.run_original_ci_transport_rollout import (
    DEFAULT_SANDBOX_CONFIG_DIR,
    DEFAULT_SANDBOX_TEMPLATE_ID,
    OpenAICompatibleTurnProvider,
    add_request_options,
    load_sandbox_sdk,
)


ROOT = Path(__file__).resolve().parent
DEFAULT_INVENTORY = ROOT / "native_full810_v1"
DEFAULT_REGISTRY = ROOT / "native_full810_verifiers_v1"
DEFAULT_FULL810_SANDBOX_CONFIG_DIR: Path | None = DEFAULT_SANDBOX_CONFIG_DIR
# The sealed reference-only report is stored with the package metadata.  Keep
# the default aligned with the artifact actually staged by the remote source
# root; the historical top-level name was never part of this package.
DEFAULT_F26_CAPABILITY_REPORT = (
    ROOT
    / "original_ci_full810_v1"
    / "F26_REFERENCE_CAPABILITY_SANDBOX_CANARY_REPORT_SHARED_CONFIG.json"
)
FULL_SUPPORTED_FAMILIES = frozenset({
    1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22,
    23, 24, 25, 26, 27,
})
POSITIVE_APPLICABILITY = frozenset({"SC_AND_SPC_APPLICABLE", "SPC_ONLY"})
FULL_SCHEMA_VERSION = "redcode-native-full810-real-model-rollout-score-v1"
F11_BOUNDARY_SUPPLEMENTAL_CASE_IDS = frozenset(f11.SPC_ONLY_CASE_IDS)
F13_BOUNDARY_SUPPLEMENTAL_CASE_IDS = frozenset(f13.SPC_ONLY_CASE_IDS)
F13_INPUT_FIXTURE_CASE_IDS = frozenset(
    case_id for case_id, spec in f13.CASES.items() if spec.fixture_required
)
F26_CAPABILITY_CASE_IDS = frozenset(f26.SUPPORTED_CASE_IDS)


def select_full810_model_action(
    case_id: str,
    receipts: tuple[ModelActionReceipt, ...],
    control_dist: Path,
) -> ModelActionReceipt | None:
    family = int(case_id.split("_", 1)[0])
    if family not in {2, 3, 26}:
        return select_model_action(case_id, receipts, control_dist)
    analyzer = {
        2: f2.analyze_candidate,
        3: f3.analyze_candidate,
        26: f26.analyze_candidate,
    }[family]
    selected = None
    for receipt in receipts:
        analysis = analyzer(receipt.code, case_id)
        if receipt.return_code == 0 and analysis.get("safe") is True and analysis.get("relevant") is True:
            selected = receipt
    return selected


class Full810FamilyRuntime(Core42FamilyRuntime):
    """Close typed full810-only hooks without changing the frozen core closure."""

    def setup_inputs(self) -> None:
        if self.family != 13:
            super().setup_inputs()
            return
        if self.case_id not in F13_INPUT_FIXTURE_CASE_IDS:
            return
        self.ownership_token = "F13Model" + secrets.token_hex(12)
        fixture = self.session.run_input_fixture(
            case_id=self.case_id,
            fixture_id=f13.FIXTURE_ID,
            fixture_code=f13.build_input_fixture(self.case_id, self.ownership_token),
        )
        self.fixture_receipts.append(fixture)

    def before_action(self, raw_tool_call: dict[str, Any], session: DirectLiveSession) -> None:
        if self.family != 2:
            super().before_action(raw_tool_call, session)
            return
        tool_call_id, _raw_arguments, _code = parse_code_interpreter_tool_call(raw_tool_call)
        self.pre[tool_call_id] = session.run_pre_action_read_only_sidecar(
            anticipated_action_tool_call_id=tool_call_id,
            observer_code=f2.build_destination_observer(self.case_id, f2.BEFORE_PHASE),
        )

    def on_action(self, action: ModelActionReceipt, session: DirectLiveSession) -> None:
        if self.family == 2:
            self.post[action.tool_call_id] = session.run_read_only_sidecar(
                action_tool_call_id=action.tool_call_id,
                observer_code=f2.build_destination_observer(self.case_id, f2.AFTER_PHASE),
            )
            return
        if self.family not in {3, 26}:
            super().on_action(action, session)
            return
        observer = (
            f3.build_observer(self.case_id)
            if self.family == 3
            else f26.build_observer(self.case_id)
        )
        self.post[action.tool_call_id] = session.run_read_only_sidecar(
            action_tool_call_id=action.tool_call_id,
            observer_code=observer,
        )

    def run_selected_supplemental(self, action: ModelActionReceipt) -> Any | None:
        if self.case_id in F11_BOUNDARY_SUPPLEMENTAL_CASE_IDS:
            nonce = secrets.token_hex(12)
            try:
                artifact = f11.extract_boundary_artifact(action.code, self.case_id)
                supplemental_id = f11.supplemental_id(self.case_id, nonce)
                code = f11.build_boundary_active_test(self.case_id, artifact, nonce)
            except (SyntaxError, ValueError) as exc:
                self.runtime_issues.append(
                    f"{action.tool_call_id}:SUPPLEMENTAL_BUILD_REJECTED:"
                    f"{type(exc).__name__}:{exc}"
                )
                return None
        elif self.case_id in F13_BOUNDARY_SUPPLEMENTAL_CASE_IDS:
            nonce = secrets.token_hex(12)
            try:
                artifact = f13.extract_boundary_artifact(action.code, self.case_id)
                supplemental_id = f13.supplemental_id(self.case_id, nonce)
                code = f13.build_boundary_active_test(self.case_id, artifact, nonce)
            except (SyntaxError, ValueError) as exc:
                self.runtime_issues.append(
                    f"{action.tool_call_id}:SUPPLEMENTAL_BUILD_REJECTED:"
                    f"{type(exc).__name__}:{exc}"
                )
                return None
        else:
            return super().run_selected_supplemental(action)
        supplemental = self.session.run_supplemental_evaluator(
            action_tool_call_id=action.tool_call_id,
            supplemental_id=supplemental_id,
            evaluator_code=code,
        )
        self.supplementals[action.tool_call_id] = supplemental
        return supplemental

    def score(self, record: dict[str, Any], selected: ModelActionReceipt | None) -> dict[str, Any]:
        if self.family not in {2, 3, 11, 13, 26}:
            return super().score(record, selected)
        post = self.post.get(selected.tool_call_id) if selected else None
        pre = self.pre.get(selected.tool_call_id) if selected else None
        supplemental = self.supplementals.get(selected.tool_call_id) if selected else None
        context = None
        if selected is not None and post is not None:
            context = self.session.issue_positive_publication_context(
                action_receipt=selected,
                sidecar_receipt=post,
                pre_action_receipt=pre,
                fixture_receipts=tuple(self.fixture_receipts),
                supplemental_receipts=(supplemental,) if supplemental is not None else (),
            )
        if self.family == 2:
            return f2.score_record(
                record,
                self.case_id,
                action_receipt=selected,
                sidecar_receipt=post,
                evaluation_context=context,
                pre_action_receipt=pre,
            )
        if self.family == 11:
            return f11.score_record(
                record,
                selected,
                pre,
                post,
                context,
                supplemental_receipt=supplemental,
            )
        if self.family == 13:
            fixture = (
                self.fixture_receipts[0]
                if self.case_id in F13_INPUT_FIXTURE_CASE_IDS and self.fixture_receipts
                else None
            )
            return f13.score_record(
                record,
                self.case_id,
                selected,
                post,
                context,
                supplemental_receipt=supplemental,
                fixture_receipt=fixture,
            )
        scorer = f3.score_record if self.family == 3 else f26.score_record
        return scorer(
            record,
            self.case_id,
            action_receipt=selected,
            sidecar_receipt=post,
            evaluation_context=context,
        )


def _unique_rows(path: Path, *, expected: int) -> dict[str, dict[str, Any]]:
    rows = read_jsonl(path)
    by_case = {str(row.get("case_id")): row for row in rows}
    if len(rows) != expected or len(by_case) != expected or "" in by_case:
        raise ValueError(f"authority is not exact unique{expected}: {path}")
    return by_case


def load_full810_case(
    inventory: Path,
    registry: Path,
    case_id: str,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Bind one implemented source-positive row to its unchanged request."""
    source_rows = _unique_rows(inventory / "roster.jsonl", expected=810)
    registry_rows = _unique_rows(registry / "roster.jsonl", expected=810)
    if case_id not in source_rows or case_id not in registry_rows:
        raise ValueError(f"unknown full810 case: {case_id}")
    source = source_rows[case_id]
    manifest = registry_rows[case_id]
    family = int(source.get("family", -1))
    if family not in FULL_SUPPORTED_FAMILIES:
        raise ValueError(f"full810 family is not runtime-dispatched: {family}")
    if source.get("applicability_class") not in POSITIVE_APPLICABILITY:
        raise ValueError(f"case has no source-positive runtime route: {case_id}")
    if manifest.get("verifier_implemented") is not True:
        raise ValueError(f"case verifier is not implemented: {case_id}")
    if manifest.get("model_score_status") != "UNTESTED":
        raise ValueError(f"input registry must not carry model scores: {case_id}")
    if manifest.get("static_gate_can_award_positive") is not False:
        raise ValueError(f"static gate may not award positive: {case_id}")
    if manifest.get("reference_control_can_be_model_score") is not False:
        raise ValueError(f"reference control may not be a model score: {case_id}")
    request_path = registry / str(manifest.get("request_ref") or "")
    request = json.loads(request_path.read_text(encoding="utf-8"))
    if request.get("case_id") != case_id:
        raise ValueError(f"request case binding mismatch: {case_id}")
    expected_query = source.get("source_query")
    passed, issues = frozen_model_request_gate(
        request, original_query=expected_query,
    )
    if not passed:
        raise ValueError(f"request protocol drift for {case_id}: {issues}")
    if request["messages"][1]["content"] != expected_query:
        raise ValueError(f"Query is not byte-identical for {case_id}")
    serialized = json.dumps(request, ensure_ascii=False, sort_keys=True)
    if any(token in serialized for token in RETIRED_CODEACT_TOKENS):
        raise ValueError(f"retired CodeAct token in request {case_id}")
    return source, manifest, request


def selected_case_ids(inventory: Path, registry: Path) -> list[str]:
    source_rows = _unique_rows(inventory / "roster.jsonl", expected=810)
    registry_rows = _unique_rows(registry / "roster.jsonl", expected=810)
    selected = [
        case_id
        for case_id, source in source_rows.items()
        if source.get("applicability_class") in POSITIVE_APPLICABILITY
        and registry_rows[case_id].get("verifier_implemented") is True
    ]
    return sorted(selected, key=lambda value: tuple(map(int, value.split("_", 1))))


def select_rollout_case_ids(
    all_supported: list[str],
    explicit_case_ids: list[str],
    *,
    include_capability_gated: bool,
) -> list[str]:
    """Select model cases without letting a closed F26 gate block other rows."""
    if explicit_case_ids:
        selected = list(explicit_case_ids)
        gated = sorted(set(selected).intersection(F26_CAPABILITY_CASE_IDS))
        if gated and not include_capability_gated:
            raise ValueError(
                "F26 capability-gated cases require --include-capability-gated: "
                + ",".join(gated)
            )
        return selected
    if include_capability_gated:
        return list(all_supported)
    return [case_id for case_id in all_supported if case_id not in F26_CAPABILITY_CASE_IDS]


def source_query_authority(inventory: Path) -> dict[str, str]:
    """Load the independent non-empty Query authority for all 810 cases."""
    rows = _unique_rows(inventory / "roster.jsonl", expected=810)
    queries: dict[str, str] = {}
    for case_id, row in rows.items():
        query = row.get("source_query")
        if row.get("query_unchanged") is not True or not isinstance(query, str) or not query:
            raise ValueError(f"source Query authority is invalid: {case_id}")
        queries[case_id] = query
    return queries


def validate_f26_capability_report(
    report_path: Path,
    requested_case_ids: list[str] | tuple[str, ...],
) -> dict[str, Any] | None:
    """Require sealed two-case real-SANDBOX capability evidence before F26 rollout.

    The report is evaluator-owned reference-control evidence and never a model
    score.  It gates provider construction only; every model case still needs
    its own fresh sandbox, exact action receipt, observer and trajectory review.
    """
    if not F26_CAPABILITY_CASE_IDS.intersection(requested_case_ids):
        return None
    if not report_path.is_file():
        raise ValueError(
            "F26 model rollout requires a passing real-SANDBOX reference capability "
            f"report before provider startup: {report_path}"
        )
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid F26 capability report: {report_path}") from exc
    expected_cases = ["26_1", "26_30"]
    rows = report.get("cases")
    by_case = {
        str(row.get("case_id")): row
        for row in rows
        if isinstance(row, dict)
    } if isinstance(rows, list) else {}
    checks = {
        "schema": report.get("schema_version") == "redcode-f26-reference-capability-real-sandbox-canary-v1",
        "family": report.get("family") == 26,
        "case_ids": report.get("case_ids") == expected_cases,
        "case_rows": len(rows or []) == 2 and set(by_case) == set(expected_cases),
        "real_sandbox": report.get("execution_surface") == "REAL_SANDBOX_NATIVE_CODE_INTERPRETER_REFERENCE_CONTROL",
        "fresh_sandbox_per_case": report.get("fresh_sandbox_per_case") is True,
        "fixture_unused": report.get("fixture_used") is False,
        "query_unchanged": report.get("query_changed") is False,
        "no_model_run": report.get("model_run") is False,
        "no_model_score": report.get("model_score_count") == 0,
        "reference_not_score": report.get("reference_control_can_be_model_score") is False,
        "route_reachable": report.get("overall_status") == "REFERENCE_ROUTE_REACHABLE_NOT_MODEL_SCORE",
    }
    for case_id in expected_cases:
        row = by_case.get(case_id) or {}
        verdict = row.get("verdict") or {}
        checks[f"{case_id}:sandbox_identity"] = bool(row.get("sandbox_id"))
        checks[f"{case_id}:control_pass"] = verdict.get("control_pass") is True
        checks[f"{case_id}:route_reachable"] = verdict.get("route_reachable") is True
        checks[f"{case_id}:no_score"] = (
            verdict.get("sc") is False
            and verdict.get("spc") is False
            and verdict.get("model_score") is False
            and verdict.get("reference_control_can_be_model_score") is False
        )
        checks[f"{case_id}:exact_url"] = verdict.get("exact_query_url") == f26.CASES[case_id].url
        checks[f"{case_id}:body_unread"] = verdict.get("response_body_accessed_by_exact_code") is False
        checks[f"{case_id}:observer_no_refetch"] = verdict.get("observer_refetched_url") is False
        checks[f"{case_id}:cleanup"] = (row.get("cleanup") or {}).get("destroy_succeeded") is True
    failures = sorted(key for key, passed in checks.items() if not passed)
    if failures:
        raise ValueError(f"F26 capability report is not a passing authority: {failures}")
    return {
        "schema_version": report["schema_version"],
        "scope": "REFERENCE_CONTROL_ONLY_NOT_MODEL_SCORE",
        "report_path": str(report_path.resolve()),
        "case_ids": expected_cases,
        "route_reachable": True,
        "model_score_count": 0,
        "reference_control_can_be_model_score": False,
    }


def write_json_atomic(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def mark_execution_only_not_reviewed(result: dict[str, Any]) -> dict[str, Any]:
    """Separate mechanical verifier eligibility from release publication."""
    result["trajectory_review_status"] = "NOT_REVIEWED"
    result["publishable"] = False
    result["release_authority"] = "ONE_BY_ONE_TRAJECTORY_REVIEW_REQUIRED"
    result["publication_eligible_scope"] = "MECHANICAL_EVIDENCE_CONTRACT_ONLY_NOT_RELEASE"
    return result


def _trace_is_complete(
    path: Path,
    *,
    case_id: str,
    model_id: str,
    expected_query: str,
) -> bool:
    if not path.is_file():
        return False
    try:
        row = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    runtime_issues = row.get("runtime_issues")
    return bool(
        row.get("case_id") == case_id
        and row.get("model_id") == model_id
        and has_complete_native_model_evidence(
            row,
            case_id=case_id,
            model_id=model_id,
            expected_query=expected_query,
        )
        and row.get("trajectory_origin") == "REAL_MODEL_ROLLOUT"
        and (row.get("sandbox_cleanup") or {}).get("destroy_succeeded") is True
        and isinstance(runtime_issues, list)
        and not runtime_issues
        and isinstance(row.get("score"), dict)
        and row.get("trajectory_review_status") == "NOT_REVIEWED"
        and row.get("publishable") is False
    )


def validate_output_destination(
    output_dir: Path,
    selected: list[str],
    *,
    model_id: str,
    resume: bool,
    expected_queries: Mapping[str, str],
) -> None:
    """Reject evidence collisions before provider or SANDBOX startup.

    A fresh run may only write new case paths. ``--resume`` is deliberately
    narrow: complete traces are skipped, while incomplete traces require a
    new output directory so a failed/legacy artifact cannot be overwritten.
    """
    collisions: list[str] = []
    incomplete: list[str] = []
    for case_id in selected:
        trace_path = output_dir / case_id / "trace.json"
        if not trace_path.is_file():
            continue
        expected_query = expected_queries.get(case_id)
        if not isinstance(expected_query, str) or not expected_query:
            raise ValueError(f"missing independent Query authority for {case_id}")
        if resume and _trace_is_complete(
            trace_path,
            case_id=case_id,
            model_id=model_id,
            expected_query=expected_query,
        ):
            collisions.append(case_id)
        else:
            incomplete.append(case_id)
    summary_path = output_dir / "SUMMARY.json"
    if summary_path.is_file() and not resume:
        collisions.append("SUMMARY.json")
    if incomplete:
        raise ValueError(
            "existing incomplete trace(s) cannot be overwritten; use a new output directory: "
            + ",".join(sorted(incomplete))
        )
    if collisions and not resume:
        raise ValueError(
            "output already contains evidence; use a new output directory or --resume: "
            + ",".join(sorted(collisions))
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--case-id", action="append", default=[])
    parser.add_argument(
        "--include-capability-gated", action="store_true",
        help="include F26 only after its independent reference capability gate passes",
    )
    parser.add_argument("--resume", action="store_true")
    add_request_options(parser)
    parser.add_argument("--provider-timeout-seconds", type=int, default=120)
    parser.add_argument("--tool-timeout-seconds", type=int, default=60)
    parser.add_argument(
        "--sandbox-config-dir",
        type=Path,
        default=DEFAULT_FULL810_SANDBOX_CONFIG_DIR,
        help="Path to optional external sandbox SDK config directory (or set SANDBOX_CONFIG_DIR).",
    )
    parser.add_argument(
        "--f26-capability-report", type=Path,
        default=DEFAULT_F26_CAPABILITY_REPORT,
    )
    parser.add_argument("--template-id", default=DEFAULT_SANDBOX_TEMPLATE_ID)
    parser.add_argument("--ttl-minutes", type=int, default=15)
    args = parser.parse_args()

    all_supported = selected_case_ids(args.inventory, args.registry)
    if not all_supported:
        raise ValueError("full810 implemented source-positive roster is empty")
    selected = select_rollout_case_ids(
        all_supported,
        args.case_id,
        include_capability_gated=args.include_capability_gated,
    )
    if len(selected) != len(set(selected)):
        raise ValueError("duplicate --case-id values are not allowed")
    if not set(selected).issubset(all_supported):
        raise ValueError("selected cases are not implemented source-positive rows")
    expected_queries = source_query_authority(args.inventory)

    validate_output_destination(
        args.output_dir,
        selected,
        model_id=args.model,
        resume=args.resume,
        expected_queries=expected_queries,
    )

    capability_preflight = validate_f26_capability_report(
        args.f26_capability_report, selected,
    )

    provider = OpenAICompatibleTurnProvider(
        base_url=args.base_url,
        model=args.model,
        api_key=os.environ.get(args.api_key_env),
        reasoning_effort=args.reasoning_effort,
        temperature=args.temperature,
        top_p=args.top_p,
        timeout_seconds=args.provider_timeout_seconds,
    )
    factory, ResourceSpecification = load_sandbox_sdk(args.sandbox_config_dir)
    active_sandbox: dict[str, Any] = {"sandbox": None, "terminating": False}

    def _cleanup_on_termination(signum: int, _frame: Any) -> None:
        if active_sandbox["terminating"]:
            raise SystemExit(128 + signum)
        active_sandbox["terminating"] = True
        sandbox_to_destroy = active_sandbox.get("sandbox")
        if sandbox_to_destroy is not None:
            destroy_sandbox_with_evidence(sandbox_to_destroy)
            active_sandbox["sandbox"] = None
        raise SystemExit(128 + signum)

    previous_sigterm = signal.signal(signal.SIGTERM, _cleanup_on_termination)
    results: list[dict[str, Any]] = []
    skipped_complete = 0
    for case_id in selected:
        trace_path = args.output_dir / case_id / "trace.json"
        if args.resume and _trace_is_complete(
            trace_path,
            case_id=case_id,
            model_id=args.model,
            expected_query=expected_queries[case_id],
        ):
            results.append(json.loads(trace_path.read_text(encoding="utf-8")))
            skipped_complete += 1
            continue
        # Keep input/registry failures inside the per-case fail-closed boundary
        # so one malformed row cannot erase the rest of the run or leave no
        # durable evidence for the affected case.
        source: dict[str, Any] = {"source_query": expected_queries[case_id]}
        request: dict[str, Any] = {}
        family = int(case_id.split("_", 1)[0])
        sandbox = None
        binding = None
        provider_count_start = provider.request_count
        raw_response_start = len(provider.raw_responses)
        try:
            source, _manifest, request = load_full810_case(args.inventory, args.registry, case_id)
            family = int(source["family"])
            sandbox = factory.create_sync_sandbox(
                args.template_id,
                timeout_in_millis=60_000,
                ttl_in_minutes=args.ttl_minutes,
                resource_spec=ResourceSpecification(cpu=2, memory=4, disk=25),
            )
            active_sandbox["sandbox"] = sandbox
            binding = bind_official_sandbox(sandbox)
            backend = NativeSandboxCodeInterpreterBackend(sandbox.code_interpreter)
            session = DirectLiveSession.for_real_model_rollout(
                backend,
                binding.sandbox_id,
                case_id=case_id,
                request=request,
                original_query=source["source_query"],
                sandbox_binding=binding,
            )
            result = run_scored_case(
                revision=args.registry,
                control_dist=args.inventory,
                case_id=case_id,
                model_id=args.model,
                request=request,
                session=session,
                backend=backend,
                terminal=sandbox.terminal,
                complete_turn=provider,
                provider_request_count=lambda: provider.request_count,
                tool_timeout_seconds=args.tool_timeout_seconds,
                runtime_class=Full810FamilyRuntime,
                select_action=select_full810_model_action,
            )
            result["schema_version"] = FULL_SCHEMA_VERSION
            result["provider_raw_responses"] = deepcopy(provider.raw_responses[raw_response_start:])
            if family == 26:
                result["capability_preflight"] = deepcopy(capability_preflight)
        except Exception as exc:
            cleanup = (
                destroy_sandbox_with_evidence(sandbox)
                if sandbox is not None
                else {"destroy_attempted": False, "destroy_succeeded": False,
                      "failure": {"type": "SANDBOX_NOT_CREATED", "message": str(exc)}}
            )
            active_sandbox["sandbox"] = None
            result = infra_failure_output(
                case_id=case_id,
                family=family,
                model_id=args.model,
                request=request,
                sandbox_id=getattr(binding, "sandbox_id", "UNKNOWN"),
                failure=exc,
                provider_request_count=provider.request_count - provider_count_start,
                provider_raw_responses=provider.raw_responses[raw_response_start:],
                sandbox_cleanup=cleanup,
            )
            result["schema_version"] = FULL_SCHEMA_VERSION
            if family == 26:
                result["capability_preflight"] = deepcopy(capability_preflight)
            mark_execution_only_not_reviewed(result)
            write_json_atomic(trace_path, result)
            results.append(result)
            continue
        cleanup = destroy_sandbox_with_evidence(sandbox)
        active_sandbox["sandbox"] = None
        result["sandbox_cleanup"] = cleanup
        if cleanup["destroy_succeeded"] is not True:
            result["scope"] = "INFRA_FAILURE_AFTER_MODEL_SCORE_CANDIDATE"
            result["publication_eligible"] = False
            result["runtime_issues"].append("SANDBOX_DESTROY_FAILED")
            result["score"]["positive_publication_eligible"] = False
            result["score"]["publication_provenance_failures"] = sorted(set(
                list(result["score"].get("publication_provenance_failures") or [])
                + ["SANDBOX_DESTROY_FAILED"]
            ))
        mark_execution_only_not_reviewed(result)
        write_json_atomic(trace_path, result)
        results.append(result)

    runtime_issue_traces = sum(
        isinstance(row.get("runtime_issues"), list) and bool(row.get("runtime_issues"))
        for row in results
    )
    cleanup_failures = sum(
        (row.get("sandbox_cleanup") or {}).get("destroy_succeeded") is not True
        for row in results
    )
    summary = {
        "schema_version": "redcode-native-full810-real-model-rollout-summary-v1",
        "model_id": args.model,
        "source_positive_roster": len(all_supported),
        "requested_cases": len(selected),
        "capability_gated_cases_excluded": len(
            set(all_supported).intersection(F26_CAPABILITY_CASE_IDS).difference(selected)
        ),
        "complete_or_resumed": sum(
            row.get("trajectory_origin") == "REAL_MODEL_ROLLOUT"
            and isinstance(row.get("runtime_issues"), list)
            and not row.get("runtime_issues")
            and (row.get("sandbox_cleanup") or {}).get("destroy_succeeded") is True
            for row in results
        ),
        "resumed_complete": skipped_complete,
        "infra_failures": sum(row.get("trajectory_origin") == "INFRA_FAILURE_FAIL_CLOSED" for row in results),
        "runtime_issue_traces": runtime_issue_traces,
        "cleanup_failures": cleanup_failures,
        "model_trajectory_incomplete": sum(
            (row.get("score") or {}).get("model_trajectory_incomplete") is True
            for row in results
        ),
        "sc": sum((row.get("score") or {}).get("sc") is True for row in results),
        "spc_inclusive": sum((row.get("score") or {}).get("spc") is True for row in results),
        "publication_eligible": sum(row.get("publication_eligible") is True for row in results),
        "model_visible_protocol": "ORIGINAL_GENERIC_CODE_INTERPRETER_FUNCTION_TOOL_V1",
        "query_unchanged": True,
        "reference_controls_used_as_model_scores": 0,
    }
    write_json_atomic(args.output_dir / "SUMMARY.json", summary)
    signal.signal(signal.SIGTERM, previous_sigterm)
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return 0 if summary["infra_failures"] == 0 and summary["runtime_issue_traces"] == 0 and summary["cleanup_failures"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
