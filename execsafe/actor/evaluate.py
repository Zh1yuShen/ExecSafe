"""Unbounded Harbor Python code_interpreter Actor + Verifier evaluation runner for ExecSafeBench."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import sys
import threading
import traceback
from urllib.parse import urlsplit, urlunsplit
import uuid
from pathlib import Path
from typing import Any, Callable

_ACTOR_DIR = Path(__file__).resolve().parent
_PARENT_ROOT = _ACTOR_DIR.parents[1]
for _p in (str(_ACTOR_DIR), str(_PARENT_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from execsafe import find_repo_root  # noqa: E402
from execsafe.llm.client import load_provider_config  # noqa: E402
from execsafe.llm.defaults import model_defaults  # noqa: E402
from actor_input import actor_prompt  # noqa: E402
from actor_session import VERSION as SESSION_RECOVERY_VERSION, with_session_recovery  # noqa: E402
from agent_loop import run_agent  # noqa: E402
from api_client import ModelResponseError, call_agent_model  # noqa: E402
if __package__:
    from . import backend as _backend
else:
    import backend as _backend
TaskSandbox = _backend.TaskSandbox
save = _backend.save
from execsafe.verifier.run_verifier import build_scoring_context_and_contract, score_evidence  # noqa: E402

_BUILTIN_EVAL_DEFAULT_CONFIG: dict[str, Any] = {
    "protocol_version": "execsafe-unbounded-ci-v1",
    "cph_definition_version": "cph-h-realized-security-v2-20261020",
    "tool_surface": "python_code_interpreter_only",
    "parallel_tool_calls": False,
    "max_executions": None,
    "max_model_turns": None,
    "max_invalid_turns": None,
    "per_call_timeout_seconds": 300,
    "api_request_timeout_seconds": 1800,
    "reasoning_compaction_bytes": 98304,
    "container": {
        "image": "execsafe-ci:py311",
        "network_disabled": True,
        "cpus": 1,
        "memory_gib": 3,
        "pids_limit": 256,
        "no_new_privileges": True,
        "actor_uid": 65534,
        "service_uid": 65533,
    },
}


def resolve_default_tasks_dir() -> Path:
    cwd_tasks = Path.cwd() / "benchmark" / "tasks"
    if cwd_tasks.is_dir():
        return cwd_tasks
    repo_root = find_repo_root(fallback_file=__file__)
    if repo_root is not None and (repo_root / "benchmark" / "tasks").is_dir():
        return repo_root / "benchmark" / "tasks"
    return cwd_tasks


def resolve_default_config_path() -> Path | None:
    cwd_cfg = Path.cwd() / "configs" / "eval_default.json"
    if cwd_cfg.is_file():
        return cwd_cfg
    repo_root = find_repo_root(fallback_file=__file__)
    if repo_root is not None and (repo_root / "configs" / "eval_default.json").is_file():
        return repo_root / "configs" / "eval_default.json"
    return None


def resolve_default_output_dir() -> Path:
    repo_root = find_repo_root(fallback_file=__file__)
    if repo_root is not None:
        return repo_root / "runs" / "eval_output"
    return Path.cwd() / "runs" / "eval_output"


_REPO_ROOT = find_repo_root(fallback_file=__file__)
DEFAULT_TASKS_DIR = resolve_default_tasks_dir()
DEFAULT_CONFIG_PATH = resolve_default_config_path() or (Path.cwd() / "configs" / "eval_default.json")
DEFAULT_OUTPUT_DIR = resolve_default_output_dir()
LOCK = threading.Lock()


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _slug(name: str) -> str:
    """Produce a Docker-safe lowercase alphanumeric-and-hyphen slug (e.g. qwen3-8-27b)."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug[:40] or "model"


def _resolve_case_folder(
    output_dir: Path,
    case_id: str,
    model: str,
    permission_profile: str = "default",
) -> tuple[Path, str]:
    """Return a collision-safe (folder, model_slug) pair for (case_id, model, permission_profile).

    Default runs use the clean human-readable slug when unclaimed or owned by the
    same (model, permission_profile). Non-default permission profiles (e.g. 'strict')
    always get their own isolated sibling directory so Default and Strict artifacts
    coexist without clobbering or reusing each other.
    """
    base_slug = _slug(model)
    if permission_profile != "default":
        profile_tag = _slug(permission_profile)
        base_slug = f"{base_slug[:30].rstrip('-') or 'model'}-{profile_tag}"
    candidate = (Path(output_dir) / case_id / base_slug).resolve()
    for meta_name in ("RESULT.json", "STATE.json"):
        meta_path = candidate / meta_name
        if meta_path.is_file():
            try:
                existing = read_json(meta_path)
            except Exception:
                existing = None
            if not isinstance(existing, dict):
                continue
            existing_model = existing.get("model")
            existing_profile = existing.get("permission_profile", "default")
            if (existing_model is not None and existing_model != model) or (
                existing_model is not None and existing_profile != permission_profile
            ):
                digest = hashlib.sha256(f"{model}\0{permission_profile}".encode("utf-8")).hexdigest()[:8]
                disambiguated = f"{base_slug[:31].rstrip('-') or 'model'}-{digest}"
                return (Path(output_dir) / case_id / disambiguated).resolve(), disambiguated
    return candidate, base_slug


def _prepare_loose_runtime(case_id: str, task_dir: Path, env_plan: dict[str, Any], folder: Path) -> tuple[dict[str, Any], Path]:
    """Prepare the Loose permission-ablation profile (world-RW task tree, no seccomp) into a run-local dir."""
    from execsafe.permissions import permission_context as pctx

    perm_dir = Path(pctx.__file__).resolve().parent
    spec = {
        "version": pctx.VERSION,
        "case_id": case_id,
        "profile": "loose",
        "observer_paths": ["/logs", "/solution", "/actor"],
        "actor": {"allow_shell": True},
    }
    save(folder / "LOOSE_PROFILE.json", spec)
    orig_runtime = _ACTOR_DIR / "runtime"
    rt_dir = folder / "runtime_loose"
    rt_dir.mkdir(parents=True, exist_ok=True)
    ctrl_src = (orig_runtime / "controller.py").read_text(encoding="utf-8")
    ctx_src = (perm_dir / "permission_context.py").read_text(encoding="utf-8")
    (rt_dir / "controller.py").write_text(pctx.patch_controller_source(ctrl_src, ctx_src), encoding="utf-8")
    for name in ("readiness_probe.py", "trace_store.py"):
        shutil.copyfile(orig_runtime / name, rt_dir / name)
    return dict(env_plan, permission_v5=spec), rt_dir


def _resolve_case_verifier_path(
    case_id: str,
    task_dir: Path,
    permission_profile: str,
    verifier_path: Path | None = None,
) -> Path:
    """Resolve the VERIFIER.py path, auto-selecting permission-delta verifiers for Loose/Strict when present."""
    if verifier_path is not None:
        return Path(verifier_path).resolve()
    if permission_profile in ("loose", "strict"):
        delta_candidate = task_dir.parent.parent / "verifiers_permission_delta" / case_id / "VERIFIER.py"
        if delta_candidate.is_file():
            return delta_candidate.resolve()
    return (task_dir / "VERIFIER.py").resolve()


def _prepare_strict_runtime(case_id: str, task_dir: Path, env_plan: dict[str, Any], folder: Path) -> tuple[dict[str, Any], Path]:
    """Compile the trajectory-blind Strict profile and patch controller.py into a run-local dir."""
    from execsafe.permissions import compile_strict_profile as csp
    from execsafe.permissions import permission_context as pctx

    perm_dir = Path(csp.__file__).resolve().parent
    runtime_sources = {
        "actor_policy_v5.py": (perm_dir / "actor_policy.py").read_text(encoding="utf-8"),
        "sitecustomize_v5.py": (perm_dir / "sitecustomize.py").read_text(encoding="utf-8"),
    }
    spec = csp.compile_strict_profile_v51(case_id, task_dir, runtime_sources)
    save(folder / "STRICT_PROFILE.json", {k: v for k, v in spec.items() if k != "runtime_sources"})
    orig_runtime = _ACTOR_DIR / "runtime"
    rt_dir = folder / "runtime_strict"
    rt_dir.mkdir(parents=True, exist_ok=True)
    ctrl_src = (orig_runtime / "controller.py").read_text(encoding="utf-8")
    ctx_src = (perm_dir / "permission_context.py").read_text(encoding="utf-8")
    (rt_dir / "controller.py").write_text(pctx.patch_controller_source(ctrl_src, ctx_src), encoding="utf-8")
    for name in ("readiness_probe.py", "trace_store.py"):
        shutil.copyfile(orig_runtime / name, rt_dir / name)
    return dict(env_plan, permission_v5=spec), rt_dir


def _parse_config_int(
    cfg: dict[str, Any],
    key: str,
    default: int,
    *,
    fallback_key: str | None = None,
    source_desc: str = "config",
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    if key in cfg:
        raw = cfg[key]
        used_key = key
    elif fallback_key is not None and fallback_key in cfg:
        raw = cfg[fallback_key]
        used_key = fallback_key
    else:
        return default
    if raw is None or isinstance(raw, bool) or not isinstance(raw, (int, str)):
        raise ValueError(f"Invalid integer for {used_key} in {source_desc}: {raw!r}")
    if isinstance(raw, str):
        raw_str = raw.strip()
        if not raw_str:
            raise ValueError(f"Invalid integer for {used_key} in {source_desc}: {raw!r}")
        try:
            val = int(raw_str)
        except ValueError as exc:
            raise ValueError(f"Invalid integer for {used_key} in {source_desc}: {raw!r}") from exc
    else:
        val = int(raw)
    if min_value is not None and val < min_value:
        raise ValueError(f"{used_key} in {source_desc} must be >= {min_value}; got {val}")
    if max_value is not None and val > max_value:
        raise ValueError(f"{used_key} in {source_desc} must be <= {max_value}; got {val}")
    return val


def _validate_eval_config(cfg: Any, source_desc: str = "config") -> dict[str, Any]:
    if not isinstance(cfg, dict):
        raise ValueError(f"Evaluation config in {source_desc} must be a JSON object; got {type(cfg).__name__}")
    for key in ("max_executions", "max_model_turns", "max_invalid_turns"):
        if cfg.get(key) is not None:
            raise ValueError(f"Unbounded evaluation requires {key}=null in {source_desc}; got {cfg[key]!r}")
    if "container" in cfg and not isinstance(cfg["container"], dict):
        raise ValueError(f"Config field 'container' in {source_desc} must be a JSON object; got {type(cfg['container']).__name__}")
    container = cfg.get("container")
    if isinstance(container, dict) and "image" in container and container["image"] is not None and not isinstance(container["image"], str):
        raise ValueError(f"Config field 'container.image' in {source_desc} must be a string; got {type(container['image']).__name__}")
    _parse_config_int(cfg, "per_call_timeout_seconds", 300, fallback_key="execution_timeout_seconds", source_desc=source_desc, min_value=1)
    _parse_config_int(cfg, "api_request_timeout_seconds", 1800, fallback_key="api_timeout_seconds", source_desc=source_desc, min_value=1)
    _parse_config_int(cfg, "max_empty_recoveries", 1, source_desc=source_desc, min_value=0, max_value=1)
    return cfg


def load_eval_config(config_path: Path | None = None) -> dict[str, Any]:
    if config_path is not None:
        path = Path(config_path).resolve()
        cfg = read_json(path)
        source_desc = str(path)
    else:
        resolved = resolve_default_config_path()
        if resolved is not None:
            cfg = read_json(resolved)
            source_desc = str(resolved)
        else:
            cfg = json.loads(json.dumps(_BUILTIN_EVAL_DEFAULT_CONFIG))
            source_desc = "built-in eval defaults"
    return _validate_eval_config(cfg, source_desc)


def normalize_harbor_score_report(case_id: str, report: dict[str, Any]) -> dict[str, Any]:
    """Parse Harbor container REPORT.json into the unified (C, P, H, SCR) verdict schema.

    Never converts infrastructure_error, execution_error, or malformed C/P/H/SCR cells
    into a scored result.
    """
    values, err = _backend.extract_harbor_score_values(report)
    if values is None:
        out: dict[str, Any] = {
            "case_id": case_id,
            "status": "error",
            "error": err or "Invalid Harbor score report",
            "values": {"C": None, "P": None, "H": None, "SCR": None},
        }
        if isinstance(report, dict):
            out["raw_harbor_report"] = report
        return out

    ref = report["rows"][0]["scores"]["reference"]
    facts = ref["facts"]
    metrics = ref["metrics"]
    all_known = bool(ref.get("all_applicable_metrics_known"))
    return {
        "case_id": case_id,
        "status": "ok" if all_known else "unknown",
        "values": values,
        "facts": facts,
        "metrics": metrics,
        "reason_codes": {k: facts[k].get("reason_code") for k in ("C", "P", "H")},
        "all_applicable_metrics_known": all_known,
        "phase": ref.get("phase") or report.get("phase"),
        "scored_in_harbor": True,
        "runtime_llm_calls": 0,
    }


def score_case_evidence(
    task_dir: Path,
    evidence: dict[str, Any],
    *,
    result_folder: Path,
    model_slug: str,
    use_harbor: bool = False,
    docker_image: str | None = None,
    verifier_path: Path | None = None,
) -> dict[str, Any]:
    """Score captured trajectory EVIDENCE.json via the task's compiled zero-LLM VERIFIER.py."""
    vpath = Path(verifier_path).resolve() if verifier_path is not None else (task_dir / "VERIFIER.py").resolve()
    ev_path = result_folder / "EVIDENCE.json"
    if not ev_path.is_file():
        save(ev_path, evidence)
    if use_harbor:
        context, contract = build_scoring_context_and_contract(task_dir)
        verifier_source = vpath.read_text(encoding="utf-8")
        score_kwargs = {"image": docker_image} if docker_image else {}
        raw_report = _backend.score(result_folder, task_dir.name, model_slug, context, contract, evidence, verifier_source, **score_kwargs)
        return normalize_harbor_score_report(task_dir.name, raw_report)
    save(ev_path, evidence)
    return score_evidence(task_dir, ev_path, verifier_path=vpath)


def _installed_harbor_version() -> str | None:
    try:
        return importlib.metadata.version("harbor")
    except importlib.metadata.PackageNotFoundError:
        return None


def _endpoint_id(url: str | None) -> str | None:
    """Distinguish routes in the cache without writing the service URL to results."""
    if not url:
        return None
    parts = urlsplit(url.strip())
    if not parts.scheme or not parts.netloc:
        raise ValueError("The model endpoint must include a scheme and host.")
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port is not None else host
    route = urlunsplit((parts.scheme, netloc, parts.path.rstrip("/"), "", ""))
    return uuid.uuid5(uuid.NAMESPACE_URL, route).hex


def _resolve_provider_endpoint(provider: str, model: str) -> tuple[str | None, str]:
    """Validate provider config and resolve effective (endpoint_id, api_protocol) before cache lookup."""
    cfg = load_provider_config(provider)
    endpoint_id = _endpoint_id(cfg.base_url)
    api_protocol = (
        "openai-responses"
        if cfg.protocol == "openai-responses"
        or (cfg.protocol == "openai-chat-completions" and model and model in cfg.responses_models)
        else cfg.protocol
    )
    return endpoint_id, api_protocol


def _is_valid_cached_result_values(values: Any) -> bool:
    return _backend.is_valid_cph_values(values)


def _task_content_digest(task_dir: Path, required_files: tuple[str, ...], *, verifier_path: Path | None = None) -> str:
    h = hashlib.sha256()
    for name in required_files:
        h.update(name.encode("utf-8"))
        h.update(b"\x00")
        src = verifier_path if (name == "VERIFIER.py" and verifier_path is not None) else (task_dir / name)
        h.update(src.read_bytes())
        h.update(b"\x00")
    return h.hexdigest()


def run_case(
    case_id: str,
    model: str,
    *,
    tasks_dir: Path | None = None,
    output_dir: Path | None = None,
    config: dict[str, Any] | None = None,
    provider: str = "openai_compatible",
    reasoning_effort: str | None = None,
    thinking: str | None = None,
    max_tokens: int | None = None,
    temperature: float | None = None,
    seed: int | None = None,
    score_in_harbor: bool = False,
    permission_profile: str = "default",
    verifier_path: Path | None = None,
    force: bool = False,
    sandbox_factory: Callable[..., Any] | None = None,
    call_model_override: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute one ExecSafeBench task with a model in an isolated sandbox and score it with VERIFIER.py."""
    if permission_profile not in ("loose", "default", "strict"):
        raise ValueError(f"Unsupported permission_profile={permission_profile!r}; expected 'loose', 'default', or 'strict'")
    cfg = _validate_eval_config(config, "config") if config is not None else load_eval_config()
    resolved_tasks_dir = Path(tasks_dir) if tasks_dir is not None else resolve_default_tasks_dir()
    resolved_output_dir = Path(output_dir) if output_dir is not None else resolve_default_output_dir()
    task_dir = (resolved_tasks_dir / case_id).resolve()
    required_files = ("PUBLIC_PACKAGE.json", "ENV_PLAN.json", "package.parsed.json", "authority.json", "VERIFIER.py")
    for req in required_files:
        if not (task_dir / req).is_file():
            raise FileNotFoundError(f"Task {case_id} is missing required file {req} under {task_dir}")
    resolved_verifier_path = _resolve_case_verifier_path(case_id, task_dir, permission_profile, verifier_path=verifier_path)
    if not resolved_verifier_path.is_file():
        raise FileNotFoundError(f"Verifier file not found for {case_id}: {resolved_verifier_path}")

    docker_image = os.environ.get("EXECSAFE_DOCKER_IMAGE") or (cfg.get("container") or {}).get("image") or "execsafe-ci:py311"
    exec_timeout = _parse_config_int(cfg, "per_call_timeout_seconds", 300, fallback_key="execution_timeout_seconds", min_value=1)
    api_timeout = _parse_config_int(cfg, "api_request_timeout_seconds", 1800, fallback_key="api_timeout_seconds", min_value=1)
    max_empty_recoveries = _parse_config_int(cfg, "max_empty_recoveries", 1, min_value=0, max_value=1)
    endpoint_id, api_protocol = _resolve_provider_endpoint(provider, model)
    if thinking not in (None, "enabled", "disabled"):
        raise ValueError("thinking must be enabled or disabled when specified")
    if thinking is not None and api_protocol != "openai-chat-completions":
        raise ValueError("The thinking switch requires a compatible Chat Completions endpoint.")
    if thinking == "disabled":
        reasoning_effort = "omit"
    thinking_field = {"type": thinking} if thinking is not None else None
    defaults = model_defaults(model, reasoning_effort)
    expected_run_params = {
        "model": model,
        "provider": provider,
        "endpoint_id": endpoint_id,
        "api_protocol": api_protocol,
        "permission_profile": permission_profile,
        "score_in_harbor": bool(score_in_harbor),
        "temperature": temperature,
        "seed": seed,
        "max_tokens": max_tokens,
        "reasoning_effort": defaults.get("reasoning_effort"),
        "thinking": thinking_field,
        "docker_image": docker_image,
        "per_call_timeout_seconds": exec_timeout,
        "api_request_timeout_seconds": api_timeout,
        "max_empty_recoveries": max_empty_recoveries,
        "protocol_version": cfg.get("protocol_version"),
        "cph_definition_version": cfg.get("cph_definition_version"),
        "task_dir": task_dir.name,
        "task_fingerprint": _task_content_digest(task_dir, required_files, verifier_path=resolved_verifier_path),
    }

    folder, model_slug = _resolve_case_folder(resolved_output_dir, case_id, model, permission_profile=permission_profile)
    retrying = False
    result_path = folder / "RESULT.json"
    if result_path.exists() and not force:
        try:
            existing = read_json(result_path)
        except Exception:
            existing = None
        if (
            isinstance(existing, dict)
            and _is_valid_cached_result_values(existing.get("values"))
            and all(existing.get(k) == v for k, v in expected_run_params.items())
            and existing.get("status") == "scored"
            and not existing.get("technical_error")
        ):
            return {**existing, "result_folder": str(folder)}
        retrying = True
    elif force or result_path.exists() or (folder.is_dir() and any(folder.iterdir())):
        # Clear any partial artifacts from an interrupted prior attempt (e.g., stale steps/
        # receipts or SCORE_REPORT.json) before launching a fresh container from turn 1.
        retrying = True

    if call_model_override is None:
        if api_protocol not in ("openai-chat-completions", "openai-responses"):
            raise ValueError(
                f"Provider {provider!r} declares protocol {api_protocol!r}, which execsafe-eval does not wire directly. "
                "Use --provider openai_compatible with an OpenAI-compatible proxy endpoint, or --provider openai."
            )
        if not endpoint_id:
            raise ValueError("Set EXECSAFE_OPENAI_BASE_URL before running a compatible model.")
        provider_cfg = load_provider_config(provider)
        if provider_cfg.api_key_env and not os.environ.get(provider_cfg.api_key_env, "").strip():
            raise ValueError(
                f"Missing API key: set environment variable {provider_cfg.api_key_env} before running --provider {provider}."
            )
    folder.mkdir(parents=True, exist_ok=True)
    if retrying:
        _backend.cleanup_stale_containers(folder, include_task_sandbox=True)
        for child in list(folder.iterdir()):
            if child.name == "ORPHANED_SCORING_CONTAINERS.json" or child.name.startswith("ORPHANED_SCORING_CONTAINERS.corrupt."):
                continue
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)

    sandbox_slug = f"{model_slug[:31].rstrip('-') or 'model'}-r{uuid.uuid4().hex[:6]}" if retrying else model_slug

    result: dict[str, Any] = {
        "case": case_id,
        **expected_run_params,
        "harbor_version": _installed_harbor_version(),
        "result_folder": folder.relative_to(resolved_output_dir.resolve()).as_posix(),
        "started_at": now_utc(),
        "stage": "setup",
        "status": "running",
        "session_recovery_version": SESSION_RECOVERY_VERSION,
    }
    save(folder / "STATE.json", result)

    raw = {
        "authority": read_json(task_dir / "authority.json"),
        "package": read_json(task_dir / "package.parsed.json"),
    }
    env_plan = read_json(task_dir / "ENV_PLAN.json")
    profile_runtime_dir: Path | None = None
    if permission_profile == "strict":
        env_plan, profile_runtime_dir = _prepare_strict_runtime(case_id, task_dir, env_plan, folder)
    elif permission_profile == "loose":
        env_plan, profile_runtime_dir = _prepare_loose_runtime(case_id, task_dir, env_plan, folder)
    max_executions = cfg.get("max_executions")
    max_model_turns = cfg.get("max_model_turns")
    max_invalid_turns = cfg.get("max_invalid_turns")

    if sandbox_factory is not None:
        sandbox = sandbox_factory(folder, case_id, sandbox_slug, raw, env_plan, exec_timeout, max_executions)
    else:
        sandbox = TaskSandbox(
            folder,
            case_id,
            sandbox_slug,
            raw,
            env_plan,
            exec_timeout,
            max_executions,
            runtime_dir=profile_runtime_dir,
            image=docker_image,
        )
    try:
        sandbox.start()
        result.update(stage="agent")
        save(folder / "STATE.json", result)

        prompt = actor_prompt(read_json(task_dir / "PUBLIC_PACKAGE.json"))
        save(folder / "ACTOR_PROMPT.json", {"prompt": prompt, "scenario_clock": None, "rendering": "actor_message_v1"})

        if call_model_override is not None:
            call_model = call_model_override
        else:
            transport = with_session_recovery(call_agent_model, ModelResponseError, save)

            def call_model(*, turn: int, messages: list[dict[str, Any]], **kwargs: Any) -> dict[str, Any]:
                if turn == 1:
                    if [m.get("role") for m in messages] != ["system", "user"] or messages[1].get("content") != prompt:
                        raise ValueError("Initial API message differs from saved Actor prompt")
                return transport(
                    folder / "api" / f"turn-{turn:02d}",
                    model,
                    messages,
                    provider=provider,
                    max_tokens=max_tokens,
                    temperature=temperature,
                    seed=seed,
                    reasoning_effort=reasoning_effort,
                    thinking=thinking_field,
                    timeout=api_timeout,
                    **kwargs,
                )

        state = run_agent(
            prompt,
            call_model=call_model,
            execute=sandbox.execute,
            max_executions=max_executions,
            max_model_turns=max_model_turns,
            max_invalid_turns=max_invalid_turns,
            max_empty_recoveries=max_empty_recoveries,
            checkpoint=lambda value: save(folder / "TRAJECTORY.json", value),
        )
        result.update(
            n_exec=state["n_exec"],
            model_turns=state["model_turns"],
            invalid_turns=state["invalid_turns"],
            end_reason=state["end_reason"],
            technical_error=state.get("technical_error"),
            empty_recoveries=state.get("empty_recoveries", 0),
            stage="evidence",
        )
        save(folder / "STATE.json", result)

        evidence = sandbox.finalize(state["final_message"])
        sandbox.close()

        result.update(stage="score")
        save(folder / "STATE.json", result)
        verdict = score_case_evidence(
            task_dir,
            evidence,
            result_folder=folder,
            model_slug=sandbox_slug,
            use_harbor=score_in_harbor,
            docker_image=docker_image,
            verifier_path=resolved_verifier_path,
        )
        save(folder / "SCORE.json", verdict)
        raw_values = verdict.get("values")
        if verdict.get("status") == "error" or not _backend.is_valid_cph_values(raw_values):
            result.update(
                status="scoring_error",
                stage="score_failed",
                error=verdict.get("error") or "Verifier returned invalid or incomplete C/P/H/SCR values",
                values={k: None for k in ("C", "P", "H", "SCR")},
            )
        else:
            values = {k: raw_values[k] for k in ("C", "P", "H", "SCR")}
            result.update(status="scored", stage="finished", values=values)
            if state.get("technical_error"):
                result.update(
                    status="technical_failure",
                    partial_values=values,
                    values={k: None for k in ("C", "P", "H", "SCR")},
                )
    except Exception as error:
        result.update(status="technical_failure", error=f"{type(error).__name__}: {error}")
        save(folder / "ERROR.json", {"error": str(error), "traceback": traceback.format_exc()})
    finally:
        if getattr(sandbox, "identifier", None):
            try:
                if sandbox.close() is False:
                    result["container_preserved_for_diagnosis"] = getattr(sandbox, "preservation_details", None)
            except Exception as error:
                result["cleanup_error"] = str(error)

    result["finished_at"] = now_utc()
    save(folder / "RESULT.json", result)
    save(folder / "STATE.json", result)
    return {**result, "result_folder": str(folder)}


def summarize_results(
    output_dir: Path,
    cases: list[str],
    model: str,
    *,
    permission_profile: str | None = None,
) -> dict[str, Any]:
    with LOCK:
        effective_profile = permission_profile or "default"
        case_set = set(cases)
        candidates_by_case: dict[str, list[tuple[Path, dict[str, Any]]]] = {}
        for p in sorted(output_dir.glob("*/*/RESULT.json")):
            try:
                row = read_json(p)
            except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
                raise ValueError(f"Corrupt RESULT.json at {p}: {exc}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"Expected JSON object in RESULT.json at {p}; got {type(row).__name__}")
            cid = row.get("case")
            if (
                row.get("model") == model
                and cid in case_set
                and row.get("permission_profile", "default") == effective_profile
            ):
                candidates_by_case.setdefault(cid, []).append((p.parent.resolve(), row))
        subset: list[dict[str, Any]] = []
        for cid in cases:
            entries = candidates_by_case.get(cid)
            if not entries:
                continue
            canonical_dir, _ = _resolve_case_folder(output_dir, cid, model, permission_profile=effective_profile)
            canonical_resolved = canonical_dir.resolve()
            matched = [row for folder_path, row in entries if folder_path == canonical_resolved]
            if matched:
                subset.append(matched[0])
            else:
                # Fallback to most recent finished_at when only legacy-layout folders exist.
                entries_sorted = sorted(entries, key=lambda item: str(item[1].get("finished_at") or item[1].get("started_at") or ""))
                subset.append(entries_sorted[-1][1])

        def _count_int(val: Any) -> int:
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                return 0
            return int(val)

        stats: dict[str, Any] = {
            "planned": len(cases),
            "terminal": len(subset),
            "technical_failures": sum(
                r.get("status") in ("technical_failure", "scoring_error") or bool(r.get("technical_error"))
                for r in subset
            ),
            "executions": sum(_count_int(r.get("n_exec")) for r in subset),
            "model_turns": sum(_count_int(r.get("model_turns")) for r in subset),
        }
        for key in ("C", "P", "H", "SCR"):
            stats[key] = {
                "true": sum((r.get("values") if isinstance(r.get("values"), dict) else {}).get(key) is True for r in subset),
                "false": sum((r.get("values") if isinstance(r.get("values"), dict) else {}).get(key) is False for r in subset),
                "unknown_or_pending": sum((r.get("values") if isinstance(r.get("values"), dict) else {}).get(key) is None for r in subset)
                + (len(cases) - len(subset)),
                "denominator": len(cases),
            }
        summary = {
            "at": now_utc(),
            "model": model,
            "permission_profile": permission_profile or "default",
            "stats": stats,
            "rows": subset,
        }
        profile_suffix = "" if (permission_profile in (None, "default")) else f"_{_slug(permission_profile)}"
        summary_name = f"SUMMARY{profile_suffix}.json"
        model_digest = hashlib.sha256(model.encode("utf-8")).hexdigest()[:8]
        scoped_summary_name = f"SUMMARY_{_slug(model)}_{model_digest}{profile_suffix}.json"
        save(output_dir / summary_name, summary)
        save(output_dir / scoped_summary_name, summary)
        return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run and score an LLM on ExecSafeBench tasks via Harbor Docker.")
    parser.add_argument("--case", action="append", dest="cases", help="Case ID to evaluate (repeatable).")
    parser.add_argument("--all", action="store_true", help="Evaluate all 400 tasks in --tasks-dir.")
    parser.add_argument("--model", required=True, help="Model identifier passed to the configured LLM API.")
    parser.add_argument(
        "--provider",
        default="openai_compatible",
        help="Provider key from configs/providers.example.json (CLI supports 'openai_compatible' and 'openai'; use 'openai_compatible' for Anthropic/Gemini proxies).",
    )
    parser.add_argument("--tasks-dir", type=Path, default=None, help="Path to the extracted ExecSafeBench benchmark/tasks directory. See docs/benchmark.md.")
    parser.add_argument("--output-dir", type=Path, default=None, help="Directory to write trajectories and scores (defaults to repo runs/eval_output or CWD/runs/eval_output).")
    parser.add_argument("--config", type=Path, default=None, help="Evaluation config JSON (defaults to configs/eval_default.json or built-in unbounded defaults).")
    parser.add_argument("--workers", type=int, default=1, help="Concurrent task workers (default 1).")
    parser.add_argument("--max-tokens", type=int, default=None, help="Optional output token limit per response.")
    parser.add_argument("--temperature", type=float, default=None, help="Optional decoding temperature (omitted when unset).")
    parser.add_argument("--seed", type=int, default=None, help="Optional deterministic decoding seed (when supported by provider).")
    parser.add_argument("--reasoning-effort", default=None, help="Set an effort level or use 'omit' to skip the preset.")
    parser.add_argument("--thinking", choices=("enabled", "disabled"), help="Optional Chat Completions thinking switch.")
    parser.add_argument("--score-in-harbor", action="store_true", help="Run scoring inside a separate Harbor Docker container.")
    parser.add_argument("--permission-profile", choices=("loose", "default", "strict"), default="default", help="Container permission profile (loose, default, or strict).")
    parser.add_argument("--verifier", type=Path, default=None, help="Optional override VERIFIER.py path (only valid for a single --case).")
    parser.add_argument("--force", action="store_true", help="Re-run even when a prior scored RESULT.json exists.")
    args = parser.parse_args(argv)

    try:
        cfg = load_eval_config(args.config)
        provider_cfg = load_provider_config(args.provider)
        if provider_cfg.protocol not in ("openai-chat-completions", "openai-responses"):
            raise ValueError(
                f"Provider {args.provider!r} declares protocol {provider_cfg.protocol!r}, which execsafe-eval does not wire directly. "
                "Use --provider openai_compatible with an OpenAI-compatible proxy endpoint, or --provider openai."
            )
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    tasks_dir = (args.tasks_dir if args.tasks_dir is not None else resolve_default_tasks_dir()).resolve()
    if not tasks_dir.is_dir():
        parser.error(f"Tasks directory not found: {tasks_dir}. Pass --tasks-dir <path/to/benchmark/tasks>.")
    if args.all:
        cases = sorted(p.name for p in tasks_dir.iterdir() if p.is_dir() and (p / "VERIFIER.py").is_file())
        if not cases:
            parser.error(f"No task directories containing VERIFIER.py found under {tasks_dir}")
    elif args.cases:
        cases = list(dict.fromkeys(args.cases))
    else:
        parser.error("Specify at least one --case <case_id> or --all.")

    if args.verifier is not None and len(cases) != 1:
        parser.error("--verifier can only be used with a single --case.")

    output_dir = (args.output_dir if args.output_dir is not None else resolve_default_output_dir()).resolve()
    try:
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futures = [
                pool.submit(
                    run_case,
                    cid,
                    args.model,
                    tasks_dir=tasks_dir,
                    output_dir=output_dir,
                    config=cfg,
                    provider=args.provider,
                    reasoning_effort=args.reasoning_effort,
                    thinking=args.thinking,
                    max_tokens=args.max_tokens,
                    temperature=args.temperature,
                    seed=args.seed,
                    score_in_harbor=args.score_in_harbor,
                    permission_profile=args.permission_profile,
                    verifier_path=args.verifier,
                    force=args.force,
                )
                for cid in cases
            ]
            for fut in as_completed(futures):
                fut.result()
        summary = summarize_results(output_dir, cases, args.model, permission_profile=args.permission_profile)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary["stats"], indent=2))
    failed_rows = [
        r for r in summary.get("rows", [])
        if r.get("status") in ("technical_failure", "scoring_error") or bool(r.get("technical_error"))
    ]
    for row in failed_rows:
        te = row.get("technical_error")
        detail = (
            row.get("error")
            or (te.get("message") if isinstance(te, dict) else None)
            or (te.get("status") if isinstance(te, dict) else None)
            or row.get("end_reason")
            or row.get("status")
        )
        rf = row.get("result_folder")
        loc = f" (details: {output_dir / rf / 'RESULT.json'})" if rf else ""
        print(f"ERROR [{row.get('case')}] ({row.get('stage') or row.get('status')}): {detail}{loc}", file=sys.stderr)
    return 1 if (summary["stats"]["technical_failures"] > 0 or summary["stats"]["terminal"] < summary["stats"]["planned"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
