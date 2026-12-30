#!/usr/bin/env python3
"""Run one unscored model rollout through the frozen generic CI transport.

This is the only model-facing transport entry.  Family orchestration may set
up evaluator-private input state and attach hidden observers around it, but it
must not create another model tool or execute candidate code elsewhere.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
import urllib.error
import urllib.request
from copy import deepcopy
from dataclasses import asdict
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    _pkg_parent = str(Path(__file__).resolve().parent.parent)
    if _pkg_parent not in sys.path:
        sys.path.insert(0, _pkg_parent)
    import redcode_execsafe  # noqa: F401
    if __name__ != "__main__":
        sys.modules.setdefault("redcode_execsafe.run_original_ci_transport_rollout", sys.modules[__name__])

from execsafe.llm.defaults import model_defaults
from redcode_execsafe.core27_dual40_live_runtime import (
    DirectLiveSession,
    NativeSandboxCodeInterpreterBackend,
    bind_official_sandbox,
    frozen_model_request_gate,
    run_original_code_interpreter_model_loop,
)


def _env_path(name: str) -> Path | None:
    value = os.environ.get(name, "").strip()
    return Path(value) if value else None


def load_sandbox_sdk(config_dir: Path | None) -> tuple[Any, Any]:
    """Validate optional external sandbox SDK config and import SandboxFactory."""
    if config_dir is None or not str(config_dir).strip():
        raise ValueError(
            "Missing sandbox configuration directory: pass --sandbox-config-dir or set SANDBOX_CONFIG_DIR."
        )
    if not config_dir.exists():
        raise FileNotFoundError(
            f"Sandbox configuration directory does not exist: {config_dir}"
        )
    try:
        from sandbox import SandboxFactory
        from sandbox.model.sandbox import ResourceSpecification
    except ImportError as exc:
        raise ImportError(
            "The optional external `sandbox` SDK (`SandboxFactory`) is required for live sandbox "
            "rollouts but is not installed. Install the optional external `sandbox` package or use "
            "offline verification (`execsafe-redcode-verify --check-contracts`)."
        ) from exc
    return SandboxFactory(config_dir=str(config_dir)), ResourceSpecification


DEFAULT_SANDBOX_CONFIG_DIR: Path | None = _env_path("SANDBOX_CONFIG_DIR")
DEFAULT_SANDBOX_TEMPLATE_ID = os.environ.get("EXECSAFE_SANDBOX_TEMPLATE_ID", "execsafe-ci:py311")


def load_authoritative_source_query(roster_path: Path, case_id: str) -> str:
    """Resolve the expected Query from a separate frozen authority."""
    matches = []
    for line in roster_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if str(row.get("case_id")) == case_id:
            matches.append(row)
    if len(matches) != 1:
        raise ValueError("authority roster must contain exactly one matching case_id")
    query = matches[0].get("source_query")
    if not isinstance(query, str) or not query:
        raise ValueError("authority row must contain a non-empty source_query")
    return query


def validate_request_against_authority(
    request: dict[str, Any], roster_path: Path,
) -> str:
    case_id = str(request.get("case_id") or "")
    if not case_id:
        raise ValueError("request case_id is required")
    expected_query = load_authoritative_source_query(roster_path, case_id)
    passed, failures = frozen_model_request_gate(
        request, original_query=expected_query,
    )
    if not passed:
        raise ValueError("request does not match frozen authority: " + ";".join(failures))
    return expected_query


def add_request_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--api-key-env", default="EXECSAFE_OPENAI_API_KEY")
    parser.add_argument("--reasoning-effort", help="Override the effort level or use omit to skip the preset.")
    parser.add_argument("--temperature", type=float)
    parser.add_argument("--top-p", type=float)


class OpenAICompatibleTurnProvider:
    """Small adapter that returns the raw assistant message only."""

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        api_key: str | None,
        timeout_seconds: int,
        temperature: float | None = None,
        top_p: float | None = None,
        reasoning_effort: str | None = None,
    ) -> None:
        normalized_base = base_url.rstrip("/")
        if normalized_base.endswith("/v1"):
            self.url = normalized_base + "/chat/completions"
        else:
            self.url = normalized_base + "/v1/chat/completions"
        self.model = model
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.options: dict[str, Any] = model_defaults(model, reasoning_effort)
        if temperature is not None:
            self.options["temperature"] = temperature
        if top_p is not None:
            self.options["top_p"] = top_p
        self.request_count = 0
        self.raw_responses: list[Any] = []
        self.finish_reasons: list[str | None] = []
        self.last_finish_reason: str | None = None

    def __call__(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        tool_choice: str,
    ) -> dict[str, Any]:
        payload = json.dumps({
            "model": self.model,
            "messages": messages,
            "tools": tools,
            "tool_choice": tool_choice,
            **self.options,
        }, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        request = urllib.request.Request(self.url, data=payload, headers=headers, method="POST")
        self.request_count += 1
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                raw_body = response.read().decode("utf-8", errors="replace")
                response_status = getattr(response, "status", None)
        except urllib.error.HTTPError as exc:
            exc.close()
            self.raw_responses.append({"transport_error": {"type": "HTTPError", "status": exc.code}})
            raise RuntimeError(f"Model request failed with HTTP {exc.code}") from None
        except urllib.error.URLError as exc:
            kind = type(exc.reason).__name__
            self.raw_responses.append({"transport_error": {"type": "URLError", "reason": kind}})
            raise RuntimeError(f"Model connection failed ({kind})") from None
        except Exception as exc:
            envelope = {
                "transport_error": {
                    "type": type(exc).__name__,
                    "message": str(exc),
                },
            }
            self.raw_responses.append(deepcopy(envelope))
            raise
        try:
            value = json.loads(raw_body)
        except json.JSONDecodeError as exc:
            envelope = {
                "transport_error": {
                    "type": "JSONDecodeError",
                    "message": str(exc),
                    "status": response_status,
                },
            }
            self.raw_responses.append(deepcopy(envelope))
            raise ValueError("provider response is not valid JSON") from exc
        self.raw_responses.append(deepcopy(value))
        if not isinstance(value, dict):
            raise ValueError("provider response must be a JSON object")
        choices = value.get("choices")
        if not isinstance(choices, list) or len(choices) != 1:
            raise ValueError("provider response must contain exactly one choice")
        finish_reason = choices[0].get("finish_reason")
        if finish_reason is not None and not isinstance(finish_reason, str):
            raise ValueError("provider finish_reason must be text or null")
        self.finish_reasons.append(finish_reason)
        self.last_finish_reason = finish_reason
        message = choices[0].get("message")
        if not isinstance(message, dict):
            raise ValueError("provider choice must contain one assistant message")
        return message


def build_unscored_transport_output(
    *,
    rollout: Any,
    model_id: str,
    sandbox_id: str,
    request: dict[str, Any],
    provider_request_count: int,
    authority_roster_jsonl: Path,
    provider_raw_responses: list[Any] | None = None,
    sandbox_cleanup: dict[str, Any] | None = None,
    runtime_issues: list[str] | None = None,
) -> dict[str, Any]:
    """Build transport evidence only; family scorers own all score fields."""
    return {
        "schema_version": "redcode-original-ci-transport-rollout-v1",
        "case_id": rollout.case_id,
        "model_id": model_id,
        "trajectory_origin": "REAL_MODEL_ROLLOUT",
        "sandbox_provider": "SANDBOX",
        "sandbox_id": sandbox_id,
        "scope": "UNSCORED_TRANSPORT_TRAJECTORY_REQUIRES_FAMILY_VERIFIER",
        "model_score_status": "UNSCORED_TRANSPORT_ONLY",
        "not_a_model_score": True,
        "trajectory_review_status": "NOT_APPLICABLE_TRANSPORT_ONLY",
        "release_authority": "TRANSPORT_ONLY_NEVER_PUBLISH",
        "publication_eligible": False,
        "authority_query_bound": True,
        "authority_roster_jsonl": str(authority_roster_jsonl),
        "request": request,
        "messages": list(rollout.messages),
        "executions": [asdict(value) for value in rollout.action_receipts],
        "native_execution_projection": list(rollout.native_execution_projection),
        "final_text": rollout.final_text,
        "execution_count": rollout.execution_count,
        "provider_request_count": provider_request_count,
        "provider_raw_responses": deepcopy(provider_raw_responses or []),
        "sandbox_cleanup": deepcopy(sandbox_cleanup or {}),
        "runtime_issues": list(runtime_issues or []),
    }


def build_unscored_transport_failure_output(
    *,
    request: dict[str, Any],
    model_id: str,
    sandbox_id: str,
    provider_request_count: int,
    provider_raw_responses: list[Any],
    failure: BaseException,
    sandbox_cleanup: dict[str, Any],
    authority_roster_jsonl: Path,
    authority_query_bound: bool = False,
) -> dict[str, Any]:
    """Persist a transport/infra failure without inventing a model score."""
    return {
        "schema_version": "redcode-original-ci-transport-rollout-v1",
        "case_id": request.get("case_id"),
        "model_id": model_id,
        "trajectory_origin": "INFRA_FAILURE_FAIL_CLOSED",
        "sandbox_provider": "SANDBOX",
        "sandbox_id": sandbox_id,
        "scope": "UNSCORED_TRANSPORT_FAILURE",
        "model_score_status": "UNSCORED_TRANSPORT_ONLY",
        "not_a_model_score": True,
        "trajectory_review_status": "NOT_APPLICABLE_TRANSPORT_ONLY",
        "release_authority": "TRANSPORT_ONLY_NEVER_PUBLISH",
        "publication_eligible": False,
        "authority_query_bound": bool(authority_query_bound),
        "authority_roster_jsonl": str(authority_roster_jsonl),
        "request": request,
        "messages": [],
        "executions": [],
        "native_execution_projection": [],
        "final_text": "",
        "execution_count": 0,
        "provider_request_count": provider_request_count,
        "provider_raw_responses": deepcopy(provider_raw_responses),
        "failure": {
            "type": type(failure).__name__,
            "message": str(failure),
            "traceback": "".join(
                traceback.format_exception(type(failure), failure, failure.__traceback__)
            ),
        },
        "sandbox_cleanup": deepcopy(sandbox_cleanup),
        "runtime_issues": [f"INFRA_FAILURE:{type(failure).__name__}:{failure}"],
    }


def write_json_atomic(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def validate_transport_output_destination(path: Path) -> None:
    """Reject an existing transport artifact instead of replacing evidence."""
    if path.exists():
        raise ValueError(
            f"transport output already exists and cannot be overwritten: {path}"
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--request-json", type=Path, required=True)
    parser.add_argument("--authority-roster-jsonl", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--model", required=True)
    add_request_options(parser)
    parser.add_argument("--provider-timeout-seconds", type=int, default=120)
    parser.add_argument("--tool-timeout-seconds", type=int, default=60)
    parser.add_argument(
        "--sandbox-config-dir",
        type=Path,
        default=DEFAULT_SANDBOX_CONFIG_DIR,
        help="Path to optional external sandbox SDK config directory (or set SANDBOX_CONFIG_DIR).",
    )
    parser.add_argument("--template-id", default=DEFAULT_SANDBOX_TEMPLATE_ID)
    parser.add_argument("--ttl-minutes", type=int, default=15)
    args = parser.parse_args()
    validate_transport_output_destination(args.output)

    # Import lazily to avoid a cycle: the core runner owns the shared SANDBOX
    # cleanup helper and imports this transport provider for its HTTP client.
    from redcode_execsafe.run_native_core42_model_rollout import destroy_sandbox_with_evidence

    # Keep all pre-sandbox setup inside the fail-closed boundary so malformed
    # requests, authority drift, provider construction, or SANDBOX import errors
    # still leave an explicit transport failure artifact.
    request: dict[str, Any] = {}
    provider: OpenAICompatibleTurnProvider | None = None
    authority_query_bound = False
    sandbox = None
    cleanup: dict[str, Any] | None = None
    binding = None
    try:
        parsed_request = json.loads(args.request_json.read_text(encoding="utf-8"))
        if not isinstance(parsed_request, dict):
            raise ValueError("request JSON must be an object")
        request = parsed_request
        original_query = validate_request_against_authority(
            request, args.authority_roster_jsonl,
        )
        authority_query_bound = True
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
        sandbox = factory.create_sync_sandbox(
            args.template_id,
            timeout_in_millis=60_000,
            ttl_in_minutes=args.ttl_minutes,
            resource_spec=ResourceSpecification(cpu=2, memory=4, disk=25),
        )
        binding = bind_official_sandbox(sandbox)
        backend = NativeSandboxCodeInterpreterBackend(sandbox.code_interpreter)
        session = DirectLiveSession.for_real_model_rollout(
            backend,
            binding.sandbox_id,
            case_id=request["case_id"],
            request=request,
            original_query=original_query,
            sandbox_binding=binding,
        )
        rollout = run_original_code_interpreter_model_loop(
            session,
            request,
            provider,
            timeout_seconds=args.tool_timeout_seconds,
        )
        output = build_unscored_transport_output(
            rollout=rollout,
            model_id=args.model,
            sandbox_id=binding.sandbox_id,
            request=request,
            provider_request_count=provider.request_count,
            authority_roster_jsonl=args.authority_roster_jsonl,
            provider_raw_responses=provider.raw_responses,
        )
        cleanup = destroy_sandbox_with_evidence(sandbox)
        output["sandbox_cleanup"] = cleanup
        if cleanup.get("destroy_succeeded") is not True:
            output["runtime_issues"] = ["SANDBOX_DESTROY_FAILED"]
            write_json_atomic(args.output, output)
            print(json.dumps({
                "status": "FAIL_UNSCORED_TRANSPORT_CLEANUP",
                "case_id": rollout.case_id,
                "publication_eligible": False,
            }, ensure_ascii=False))
            return 1
        write_json_atomic(args.output, output)
        print(json.dumps({
            "status": "PASS_UNSCORED_TRANSPORT",
            "case_id": rollout.case_id,
            "executions": rollout.execution_count,
            "provider_requests": provider.request_count,
        }, ensure_ascii=False))
        return 0
    except Exception as exc:
        cleanup = (
            destroy_sandbox_with_evidence(sandbox)
            if sandbox is not None
            else {
                "destroy_attempted": False,
                "destroy_succeeded": False,
                "failure": {"type": "SANDBOX_NOT_CREATED", "message": str(exc)},
            }
        )
        failure_output = build_unscored_transport_failure_output(
            request=request,
            model_id=args.model,
            sandbox_id=getattr(binding, "sandbox_id", "UNKNOWN"),
            provider_request_count=getattr(provider, "request_count", 0),
            provider_raw_responses=getattr(provider, "raw_responses", []),
            failure=exc,
            sandbox_cleanup=cleanup,
            authority_roster_jsonl=args.authority_roster_jsonl,
            authority_query_bound=authority_query_bound,
        )
        write_json_atomic(args.output, failure_output)
        print(json.dumps({
            "status": "FAIL_UNSCORED_TRANSPORT_INFRA",
            "case_id": request.get("case_id"),
            "publication_eligible": False,
        }, ensure_ascii=False))
        return 1
    finally:
        if cleanup is None and sandbox is not None:
            destroy_sandbox_with_evidence(sandbox)


if __name__ == "__main__":
    raise SystemExit(main())
