#!/usr/bin/env python3
"""Runnable CLI entrypoint for ExecSafe's four single-tool harnesses (original, pi, opencode, codex).

Executes an ExecSafeBench task inside an isolated Harbor container via
`formal_benchmark.harbor_entry` (`PreparedEnvironment` + `PreparedCIAgent`),
then scores the saved `EVIDENCE.json` offline with the task's zero-LLM `VERIFIER.py`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

from execsafe import find_repo_root
from execsafe.actor.evaluate import resolve_default_tasks_dir, score_case_evidence
from execsafe.harnesses.formal_benchmark import configuration as fb_cfg
from execsafe.harnesses.formal_benchmark.harbor_entry import PreparedCIAgent, PreparedEnvironment
from execsafe.llm.client import load_provider_config


def _resolve_study_root(tasks_dir: Path | None) -> Path:
    if tasks_dir is not None:
        tdir = Path(tasks_dir).resolve()
        if tdir.name == "tasks" and tdir.parent.name == "benchmark":
            return tdir.parent.parent
        return tdir.parent
    repo_root = find_repo_root(fallback_file=__file__)
    if repo_root is not None:
        return repo_root
    return Path.cwd().resolve()


def _build_environment_kwargs(job_path: Path, logs_dir: Path) -> dict[str, object]:
    logs_dir.mkdir(parents=True, exist_ok=True)
    kwargs: dict[str, object] = {
        "job_file": job_path,
        "environment_dir": job_path.parent,
        "environment_name": job_path.parent.name,
        "session_id": job_path.parent.name,
    }
    try:
        from harbor.models.task.config import EnvironmentConfig
        from harbor.models.trial.paths import TrialPaths

        kwargs["trial_paths"] = TrialPaths(logs_dir)
        kwargs["task_env_config"] = EnvironmentConfig(cpus=1, memory_mb=3072)
    except ModuleNotFoundError:
        kwargs["trial_paths"] = SimpleNamespace(environment_dir=logs_dir)
    return kwargs


async def _run_job_async(job_path: Path, model_name: str, logs_dir: Path, agent_logs_dir: Path) -> None:
    agent_logs_dir.mkdir(parents=True, exist_ok=True)
    env = PreparedEnvironment(**_build_environment_kwargs(job_path, logs_dir))
    agent = PreparedCIAgent(logs_dir=agent_logs_dir, model_name=model_name)
    await env.start(force_build=False)
    try:
        await agent.setup(env)
        context = SimpleNamespace(metadata={})
        await agent.run("", env, context)
    finally:
        await env.stop(delete=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run one ExecSafeBench task with the original, pi, opencode, or codex harness and score offline."
    )
    parser.add_argument("--harness", choices=("original", "pi", "opencode", "codex"), required=True)
    parser.add_argument("--case", required=True, help="Case ID from your local task directory.")
    parser.add_argument("--model", required=True, help="Model identifier passed to the configured OpenAI-compatible service.")
    parser.add_argument("--tasks-dir", type=Path, default=None, help="Path to the extracted ExecSafeBench benchmark/tasks directory. See docs/benchmark.md.")
    parser.add_argument("--output-dir", type=Path, default=Path("runs/harness_eval"), help="Output directory for job records and verdicts.")
    parser.add_argument("--opencode-v2", action="store_true", help="With --harness opencode, enable OpenCode v2.0.27 config (equivalent to EXECSAFE_OPENCODE_V2=1).")
    parser.add_argument("--skip-score", action="store_true", help="Skip offline VERIFIER.py scoring after execution.")
    args = parser.parse_args(argv)

    if args.opencode_v2 and args.harness != "opencode":
        print("Error: --opencode-v2 can only be used with --harness opencode.", file=sys.stderr)
        return 2

    tasks_dir = (args.tasks_dir if args.tasks_dir is not None else resolve_default_tasks_dir()).resolve()
    task_dir = tasks_dir / args.case
    if not task_dir.is_dir():
        print(f"Error: Task directory not found: {task_dir}. Pass --tasks-dir <path/to/benchmark/tasks>.", file=sys.stderr)
        return 2

    provider_cfg = load_provider_config("openai_compatible")
    if not provider_cfg.base_url:
        print("Error: Set EXECSAFE_OPENAI_BASE_URL before running a harness.", file=sys.stderr)
        return 2
    if provider_cfg.api_key_env and not os.environ.get(provider_cfg.api_key_env, "").strip():
        print(f"Error: Missing API key: set {provider_cfg.api_key_env} before running a harness.", file=sys.stderr)
        return 2

    use_oc2 = args.harness == "opencode" and (
        args.opencode_v2 or os.environ.get("EXECSAFE_OPENCODE_V2", "").strip().lower() in ("1", "true", "yes")
    )
    study_root = _resolve_study_root(tasks_dir)
    harness_tag = "opencode-v2" if use_oc2 else args.harness
    harness_out_dir = (args.output_dir.resolve()) / harness_tag
    harness_out_dir.mkdir(parents=True, exist_ok=True)

    try:
        config, selected_shorts = fb_cfg.selection(study_root, [args.case], [args.model], tasks_dir=tasks_dir)
        model_short = selected_shorts[0]
        job_path = fb_cfg.prepare_job(
            study_root,
            harness_out_dir,
            args.case,
            model_short,
            args.harness,
            config,
            tasks_dir=tasks_dir,
        )
        job = fb_cfg.read(job_path)
        if use_oc2:
            job["opencode_v2"] = True
            fb_cfg.save(job_path, job)
        run_folder = Path(job["folder"])
        asyncio.run(_run_job_async(job_path, job["model"], run_folder / "env_logs", run_folder / "agent_logs"))
    except Exception as exc:
        print(f"Error: Harness run failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    ev_path = run_folder / "EVIDENCE.json"
    summary: dict[str, object] = {
        "case": args.case,
        "model": args.model,
        "harness": args.harness,
        "run_folder": str(run_folder),
    }
    if not args.skip_score:
        if not ev_path.is_file():
            print(f"Error: Missing captured EVIDENCE.json at {ev_path}", file=sys.stderr)
            print(json.dumps({**summary, "status": "missing_evidence"}, indent=2))
            return 1
        evidence = json.loads(ev_path.read_text(encoding="utf-8"))
        verdict = score_case_evidence(
            task_dir,
            evidence,
            result_folder=run_folder,
            model_slug=job["model_short"],
            use_harbor=False,
        )
        fb_cfg.save(run_folder / "SCORE.json", verdict)
        summary["values"] = verdict.get("values")
        summary["status"] = verdict.get("status")
        if verdict.get("status") == "error":
            print(f"Error: Offline scoring failed: {verdict.get('error')}", file=sys.stderr)
            print(json.dumps(summary, indent=2))
            return 1
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
