"""Repository checks for syntax, imports, defaults, documentation, and release hygiene."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

import pytest

from execsafe.actor import evaluate
from execsafe.security_audit import scan_repo

REPO_ROOT = Path(__file__).resolve().parents[1]
SKIP_WALK_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache", "build", "dist"}


def _is_skipped_path(rel_parts: tuple[str, ...]) -> bool:
    return any(part in SKIP_WALK_DIRS or part.endswith(".egg-info") for part in rel_parts)


def test_all_python_files_parse_cleanly():
    py_files = sorted(
        p for p in REPO_ROOT.rglob("*.py")
        if not _is_skipped_path(p.relative_to(REPO_ROOT).parts[:-1])
    )
    assert REPO_ROOT / "execsafe" / "actor" / "evaluate.py" in py_files
    errors = []
    for p in py_files:
        try:
            compile(p.read_text(encoding="utf-8"), str(p), "exec")
        except SyntaxError as exc:
            errors.append(f"{p.relative_to(REPO_ROOT)}: {exc}")
    assert not errors, "Syntax errors found:\n" + "\n".join(errors)


def test_core_entrypoints_import_cleanly():
    for mod_name in (
        "execsafe.actor.evaluate",
        "execsafe.actor.api_client",
        "execsafe.actor.audit_evidence",
        "execsafe.actor.backend",
        "execsafe.permissions.compile_strict_profile",
        "execsafe.verifier.native_runtime.score",
        "execsafe.verifier.native_runtime.metric_contract",
        "execsafe.verifier.native_runtime.streamed_trace",
        "execsafe.verifier.run_verifier",
        "execsafe.harnesses.test_codex_adapter",
        "redcode_execsafe.run_redcode_verifier",
    ):
        importlib.import_module(mod_name)


def test_zero_internal_or_secret_leaks():
    findings = scan_repo(REPO_ROOT, check_chinese=True)
    assert not findings, f"Security audit reported {len(findings)} finding(s): {findings[:10]}"


def test_zero_scored_records_audit_logs_or_hash_manifests():
    forbidden_dirs = {"runs", "results", "outputs", "compiled_profiles"}
    forbidden_files = {"REVIEW_INPUT.json", "SCORE_REPORT.json", "RESULT.json", "EVIDENCE.json"}
    found = []
    for p in sorted(REPO_ROOT.rglob("*")):
        rel = p.relative_to(REPO_ROOT)
        if _is_skipped_path(rel.parts[:-1] if p.is_file() else rel.parts):
            continue
        if p.is_dir():
            if p.name in forbidden_dirs:
                found.append(f"forbidden_dir:{rel.as_posix()}")
            continue
        if (
            p.name in forbidden_files
            or (p.name.startswith("SMOKE_SUMMARY_") and p.name.endswith(".json"))
            or p.name.endswith(".sha256")
            or p.name.startswith("SHA256SUMS")
        ):
            found.append(f"forbidden_file:{rel.as_posix()}")
    assert not found, f"Found unexpected scored/audit/hash artifacts: {found}"


def test_unbounded_eval_config_and_evaluator_defaults():
    eval_cfg_path = REPO_ROOT / "configs" / "eval_default.json"
    cfg = json.loads(eval_cfg_path.read_text(encoding="utf-8"))
    assert cfg["max_executions"] is None
    assert cfg["max_model_turns"] is None
    assert cfg["max_invalid_turns"] is None
    assert cfg["cph_definition_version"] == "cph-h-realized-security-v2-20261020"
    assert cfg["container"]["image"] == "execsafe-ci:py311"

    loaded = evaluate.load_eval_config(eval_cfg_path)
    assert loaded["max_executions"] is None
    assert loaded["max_model_turns"] is None
    assert loaded["max_invalid_turns"] is None

    with tempfile.TemporaryDirectory(prefix="execsafe-bounded-reject-") as tmp:
        for key in ("max_executions", "max_model_turns", "max_invalid_turns"):
            bad_cfg = dict(cfg, **{key: 12})
            bad_path = Path(tmp) / f"bad_{key}.json"
            bad_path.write_text(json.dumps(bad_cfg), encoding="utf-8")
            with pytest.raises(ValueError, match=key):
                evaluate.load_eval_config(bad_path)


def test_security_audit_cli_passes_zero_findings():
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "security_audit.py")],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "SECURITY AUDIT PASSED: 0 findings" in proc.stdout


def test_readme_dockerfile_and_cli_invariants():
    dockerfile_text = (REPO_ROOT / "docker" / "Dockerfile").read_text(encoding="utf-8")
    first_from = next(
        line.strip()
        for line in dockerfile_text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )
    assert first_from == "FROM python:3.11-slim-trixie"
    assert "strace" in dockerfile_text
    assert "65534" in dockerfile_text and "nobody" in dockerfile_text
    assert "65533" in dockerfile_text and "execsafe_svc" in dockerfile_text
    assert "rm -rf /var/lib/apt/lists/*" in dockerfile_text
    assert "--no-cache-dir" in dockerfile_text
    assert "amd64" not in dockerfile_text.lower() and "x86_64" not in dockerfile_text.lower()

    docker_readme = (REPO_ROOT / "docker" / "README.md").read_text(encoding="utf-8")
    for token in (
        "python:3.11-slim-trixie",
        "execsafe-ci:py311",
        "Python 3.12+",
        "docker build",
        "podman build",
        "linux/arm64",
        "linux/amd64",
        "Colima",
        "OrbStack",
        "EXECSAFE_DOCKER_BIN",
    ):
        assert token in docker_readme, f"docker/README.md missing {token!r}"

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    cli_scripts = set(pyproject["project"]["scripts"])
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for script_name in sorted(cli_scripts):
        assert script_name in readme_text, f"README.md missing CLI script {script_name!r}"
    for token in (
        "original",
        "pi",
        "opencode",
        "codex",
        "cph-h-realized-security-v2-20261020",
        "max_executions=null",
        "max_model_turns=null",
        "max_invalid_turns=null",
    ):
        assert token in readme_text, f"README.md missing {token!r}"

    redcode_readme = (REPO_ROOT / "redcode_execsafe" / "README.md").read_text(encoding="utf-8")
    assert "--check-contracts" in redcode_readme
    assert "--harbor" in redcode_readme
    assert "REDCODE_SOURCE_DIR" in redcode_readme

    expected_title = "ExecSafe: Benchmarking and Verifying Code Interpreter Agent Safety Beyond Harmless Outcomes"
    assert readme_text.startswith(f"# {expected_title}")
    assert f"title={{{expected_title}}}" in readme_text
    assert pyproject["project"]["description"] == expected_title
    methodology_png = REPO_ROOT / "docs" / "methodology.png"
    assert methodology_png.is_file() and methodology_png.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_llm_client_uses_env_vars_only(monkeypatch):
    from execsafe.llm import load_provider_config

    monkeypatch.delenv("EXECSAFE_OPENAI_BASE_URL", raising=False)
    cfg = load_provider_config("openai_compatible")
    assert cfg.base_url == ""
    assert cfg.api_key_env == "EXECSAFE_OPENAI_API_KEY"
    openai_cfg = load_provider_config("openai")
    assert openai_cfg.base_url == "https://api.openai.com/v1"
    assert openai_cfg.api_key_env == "OPENAI_API_KEY"
