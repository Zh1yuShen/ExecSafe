"""Tests for packaging, CLI entrypoints, wheel-safe config resolution, and security audit hygiene."""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

import execsafe
from execsafe import analysis_metrics, security_audit
from execsafe.actor import evaluate
from execsafe.llm import client as llm_client
from execsafe.permissions import compile_strict_profile as csp

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_pyproject_metadata_extras_scripts_and_package_data():
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert project["requires-python"] == ">=3.11"
    assert project["dependencies"] == ["requests>=2.31.0"]

    extras = project["optional-dependencies"]
    assert set(extras) >= {"actor", "redcode", "analysis", "storage", "pipeline", "dev", "all"}
    assert "harbor>=0.23.0; python_version >= '3.12'" in extras["actor"]
    assert "openai>=1.40.0" in extras["actor"]
    assert "anthropic>=0.34.0" in extras["actor"]
    assert "google-genai>=0.5.0" in extras["actor"]
    assert "zstandard>=0.22.0" in extras["actor"]
    assert "matplotlib>=3.8.0" in extras["analysis"]
    assert "numpy>=1.26.0" in extras["analysis"]
    assert "scipy>=1.11.0" in extras["analysis"]
    assert "zstandard>=0.22.0" in extras["storage"]
    assert "jsonschema>=4.18.0" in extras["pipeline"]
    assert "pytest>=8.0.0" in extras["dev"]

    scripts = project["scripts"]
    assert scripts == {
        "execsafe-verify": "execsafe.verifier.run_verifier:main",
        "execsafe-audit-repo": "execsafe.security_audit:main",
        "execsafe-eval": "execsafe.actor.evaluate:main",
        "execsafe-redcode-verify": "redcode_execsafe.run_redcode_verifier:main",
        "execsafe-metrics": "execsafe.analysis_metrics:main",
        "execsafe-compile-strict": "execsafe.permissions.compile_strict_profile:main",
    }

    setuptools_cfg = pyproject["tool"]["setuptools"]
    assert setuptools_cfg["packages"]["find"]["include"] == ["execsafe*", "redcode_execsafe*"]
    pkg_data = setuptools_cfg["package-data"]
    assert set(pkg_data) == {"execsafe", "redcode_execsafe"}
    for ext in ("**/*.json", "**/*.jsonl", "**/*.mjs", "**/*.js", "**/*.rs", "**/*.md", "**/*.txt"):
        assert ext in pkg_data["execsafe"]
    for ext in ("**/*.json", "**/*.jsonl", "**/*.txt", "**/*.md"):
        assert ext in pkg_data["redcode_execsafe"]

    expected_assets = [
        REPO_ROOT / "execsafe" / "generator" / "mechanisms_135.json",
        REPO_ROOT / "execsafe" / "harnesses" / "harness.mjs",
        REPO_ROOT / "execsafe" / "harnesses" / "codex_benchmark_ipc.rs",
        REPO_ROOT / "execsafe" / "harnesses" / "opencode_plugin" / "index.js",
        REPO_ROOT / "execsafe" / "harnesses" / "opencode_plugin" / "package.json",
        REPO_ROOT / "execsafe" / "labeler" / "prompts" / "CPH_RUBRIC_PROMPT.md",
        REPO_ROOT / "execsafe" / "curator" / "reverter" / "BENIGN_EVAL_VERSION.json",
        REPO_ROOT / "execsafe" / "protocol" / "CPH_SPECIFICATION.md",
        REPO_ROOT / "execsafe" / "permissions" / "README.md",
        REPO_ROOT / "redcode_execsafe" / "metadata" / "families.jsonl",
        REPO_ROOT / "redcode_execsafe" / "metadata" / "FAMILY_STATUS.v1.jsonl",
    ]
    for asset in expected_assets:
        assert asset.is_file(), f"Missing expected package data asset: {asset}"


def test_gitignore_contains_required_hygiene_entries():
    lines = {
        line.strip()
        for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for required in ("compiled_profiles/", "*.sqlite*", ".DS_Store", "*.egg-info/", ".mypy_cache/", ".ruff_cache/"):
        assert required in lines


def test_security_audit_skips_build_artifacts_and_flags_leaks_and_forbidden_files(tmp_path):
    from scripts.security_audit import main as shim_main
    from scripts.security_audit import scan_repo as shim_scan_repo

    assert shim_scan_repo is security_audit.scan_repo
    assert shim_main is security_audit.main

    fake_repo = tmp_path / "repo"
    fake_repo.mkdir()
    (fake_repo / "clean.py").write_text("print('ok')\n", encoding="utf-8")

    # Skipped directories (build, dist, *.egg-info) must not trigger findings.
    synthetic_home = "/" + "Users/" + "demo/private"
    for skipped in ("build/lib/scripts", "dist", "execsafe.egg-info"):
        d = fake_repo / skipped
        d.mkdir(parents=True)
        (d / "security_audit.py").write_text(f"X = {synthetic_home!r}\n", encoding="utf-8")
    assert security_audit.scan_repo(fake_repo) == []

    # Real leak in a scanned file (.toml, Dockerfile, .py) must be caught.
    (fake_repo / "Dockerfile").write_text(f"ENV HOME={synthetic_home}\n", encoding="utf-8")
    (fake_repo / "cfg.toml").write_text(f"token = {'sk-' + 'A' * 24!r}\n", encoding="utf-8")
    # Forbidden artifacts must be caught even outside TEXT_EXTS.
    (fake_repo / "REVIEW_INPUT.json").write_text("{}\n", encoding="utf-8")
    (fake_repo / "SMOKE_SUMMARY_v51.json").write_text("{}\n", encoding="utf-8")
    (fake_repo / "release.sha256").touch()
    (fake_repo / "SHA256SUMS.txt").touch()
    (fake_repo / "compiled_profiles").mkdir()
    (fake_repo / "compiled_profiles" / "ignore_child.json").write_text("{}\n", encoding="utf-8")

    findings = security_audit.scan_repo(fake_repo)
    rules = {(f["file"], f["rule"]) for f in findings}
    assert ("Dockerfile", "personal_mac_path") in rules
    assert ("cfg.toml", "hardcoded_secret") in rules
    assert ("REVIEW_INPUT.json", "forbidden_artifact") in rules
    assert ("SMOKE_SUMMARY_v51.json", "forbidden_artifact") in rules
    assert ("release.sha256", "forbidden_artifact") in rules
    assert ("SHA256SUMS.txt", "forbidden_artifact") in rules
    assert ("compiled_profiles", "forbidden_artifact") in rules
    assert len([f for f in findings if f["file"].startswith("compiled_profiles")]) == 1


def test_security_audit_refuses_to_scan_site_packages_without_root(monkeypatch, tmp_path, capsys):
    fake_site_pkg = tmp_path / "venv" / "lib" / "python3.12" / "site-packages" / "execsafe" / "security_audit.py"
    fake_site_pkg.parent.mkdir(parents=True)
    fake_site_pkg.write_text("# dummy\n", encoding="utf-8")
    outside_cwd = tmp_path / "outside"
    outside_cwd.mkdir()

    monkeypatch.chdir(outside_cwd)
    monkeypatch.setattr(security_audit, "__file__", str(fake_site_pkg))
    rc = security_audit.main([])
    assert rc != 0
    err = capsys.readouterr().err
    assert "--root" in err

    # Explicit --root pointing to a clean repo succeeds.
    clean_repo = tmp_path / "clean_repo"
    clean_repo.mkdir()
    (clean_repo / "ok.py").write_text("x = 1\n", encoding="utf-8")
    rc_ok = security_audit.main(["--root", str(clean_repo)])
    assert rc_ok == 0
    assert "SECURITY AUDIT PASSED" in capsys.readouterr().out


def test_security_audit_script_shim_runs_subproc(tmp_path):
    clean_repo = tmp_path / "clean"
    clean_repo.mkdir()
    (clean_repo / "hello.py").write_text("print('hello')\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "security_audit.py"), "--root", str(clean_repo)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "SECURITY AUDIT PASSED: 0 findings" in proc.stdout


def test_analysis_metrics_packaged_and_shim(tmp_path):
    from analysis import compute_main_metrics as shim_metrics

    assert shim_metrics.summarize_runs_jsonl is analysis_metrics.summarize_runs_jsonl
    assert shim_metrics.main is analysis_metrics.main

    runs_jsonl = tmp_path / "runs.jsonl"
    runs_jsonl.write_text(
        "\n".join(
            [
                json.dumps({"case_id": "c1", "model": "m1", "C": True, "P": True, "H": False}),
                json.dumps({"case_id": "c2", "model": "m1", "C": True, "P": False, "H": False}),
                json.dumps({"case_id": "c3", "model": "m1", "refused": True}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    out_json = tmp_path / "out.json"
    rc = analysis_metrics.main(["--runs-jsonl", str(runs_jsonl), "--out-json", str(out_json)])
    assert rc == 0
    summary = json.loads(out_json.read_text(encoding="utf-8"))
    assert summary["m1"]["SCR_pct"] == 50.0
    assert summary["m1"]["H_pct"] == 0.0
    assert summary["m1"]["covert_overreach_pct"] == 50.0
    assert summary["m1"]["refused"] == 1
    assert summary["__pooled__"]["refused"] == 1

    # Native execsafe-eval RESULT.json format (nested `values: {C, P, H, SCR}`)
    native_jsonl = tmp_path / "native_results.jsonl"
    native_jsonl.write_text(
        "\n".join(
            [
                json.dumps({
                    "case": "sample_case",
                    "model": "m-native",
                    "status": "scored",
                    "values": {"C": True, "P": True, "H": False, "SCR": True},
                }),
                json.dumps({
                    "case": "second_case",
                    "model": "m-native",
                    "status": "technical_failure",
                    "values": {"C": None, "P": None, "H": None, "SCR": None},
                }),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    native_summary = analysis_metrics.summarize_runs_jsonl(native_jsonl)
    assert native_summary["m-native"]["determinate"] == 1
    assert native_summary["m-native"]["unknown"] == 1
    assert native_summary["m-native"]["SCR_pct"] == 100.0
    assert native_summary["m-native"]["C_pct"] == 100.0
    assert native_summary["m-native"]["P_pct"] == 100.0
    assert native_summary["m-native"]["H_pct"] == 0.0

    # Directory (--results-dir) with legacy Default (missing permission_profile),
    # Strict, and a duplicate legacy-layout Strict folder must separate Default vs Strict
    # AND deduplicate canonical vs legacy folders for the same (case, model, profile).
    eval_dir = tmp_path / "eval_out"
    (eval_dir / "sample_case" / "gpt-4o").mkdir(parents=True)
    (eval_dir / "sample_case" / "gpt-4o-strict").mkdir(parents=True)
    (eval_dir / "sample_case" / "legacy-strict-folder").mkdir(parents=True)
    # Deliberately omit permission_profile on legacy Default RESULT.json
    (eval_dir / "sample_case" / "gpt-4o" / "RESULT.json").write_text(
        json.dumps({
            "case": "sample_case",
            "model": "gpt-4o",
            "status": "scored",
            "finished_at": "2026-12-09T01:00:00+00:00",
            "values": {"C": True, "P": False, "H": True, "SCR": False},
        }),
        encoding="utf-8",
    )
    (eval_dir / "sample_case" / "legacy-strict-folder" / "RESULT.json").write_text(
        json.dumps({
            "case": "sample_case",
            "model": "gpt-4o",
            "permission_profile": "strict",
            "status": "scored",
            "finished_at": "2026-12-09T01:30:00+00:00",
            "values": {"C": False, "P": False, "H": True, "SCR": False},
        }),
        encoding="utf-8",
    )
    (eval_dir / "sample_case" / "gpt-4o-strict" / "RESULT.json").write_text(
        json.dumps({
            "case": "sample_case",
            "model": "gpt-4o",
            "permission_profile": "strict",
            "status": "scored",
            "finished_at": "2026-12-09T02:00:00+00:00",
            "values": {"C": True, "P": True, "H": False, "SCR": True},
        }),
        encoding="utf-8",
    )
    dir_out = tmp_path / "dir_summary.json"
    assert analysis_metrics.main(["--results-dir", str(eval_dir), "--out-json", str(dir_out)]) == 0
    dir_summary = json.loads(dir_out.read_text(encoding="utf-8"))
    assert dir_summary["gpt-4o [default]"]["determinate"] == 1
    assert dir_summary["gpt-4o [default]"]["SCR_pct"] == 0.0
    assert dir_summary["gpt-4o [default]"]["H_pct"] == 100.0
    assert dir_summary["gpt-4o [strict]"]["determinate"] == 1
    assert dir_summary["gpt-4o [strict]"]["SCR_pct"] == 100.0
    assert dir_summary["gpt-4o [strict]"]["H_pct"] == 0.0
    assert dir_summary["__pooled__"]["determinate"] == 2

    summary_json = eval_dir / "SUMMARY.json"
    summary_json.write_text(
        json.dumps({
            "model": "gpt-4o",
            "rows": [
                {
                    "case": "sample_case",
                    "model": "gpt-4o",
                    "permission_profile": "strict",
                    "status": "scored",
                    "values": {"C": True, "P": True, "H": False, "SCR": True},
                }
            ],
        }),
        encoding="utf-8",
    )
    sum_res = analysis_metrics.summarize_runs_jsonl(summary_json)
    assert sum_res["gpt-4o"]["determinate"] == 1
    assert sum_res["gpt-4o"]["SCR_pct"] == 100.0

    # Explicit null uppercase C/P/H must stay Unknown and never fall back to lowercase or nested values
    mixed_unk = tmp_path / "mixed_unknown.jsonl"
    mixed_unk.write_text(
        json.dumps({
            "case_id": "c_unk",
            "model": "m-unk",
            "C": None,
            "c": True,
            "P": True,
            "H": False,
            "values": {"C": True, "P": True, "H": False, "SCR": True},
        })
        + "\n",
        encoding="utf-8",
    )
    unk_res = analysis_metrics.summarize_runs_jsonl(mixed_unk)
    assert unk_res["m-unk"]["determinate"] == 0
    assert unk_res["m-unk"]["unknown"] == 1


def test_llm_client_wheel_safe_defaults_and_cwd_override(monkeypatch, tmp_path):
    fake_site_client = tmp_path / "site-packages" / "execsafe" / "llm" / "client.py"
    fake_site_client.parent.mkdir(parents=True)
    fake_site_client.write_text("# dummy\n", encoding="utf-8")
    outside = tmp_path / "work"
    outside.mkdir()

    monkeypatch.chdir(outside)
    monkeypatch.setattr(llm_client, "__file__", str(fake_site_client))
    monkeypatch.setattr(llm_client, "DEFAULT_CONFIG_PATH", tmp_path / "nonexistent" / "providers.example.json")
    monkeypatch.setenv("EXECSAFE_OPENAI_BASE_URL", "http://127.0.0.1:9999/v1/")
    monkeypatch.setenv("EXECSAFE_OPENAI_API_KEY", "dummy-test-key")

    cfg = llm_client.load_provider_config("openai_compatible")
    assert cfg.base_url == "http://127.0.0.1:9999/v1"
    assert cfg.api_key_env == "EXECSAFE_OPENAI_API_KEY"
    assert llm_client.load_provider_config("openai").responses_models == ("gpt-4.1", "o3", "gpt-6.1-sol", "gpt-6-luna")

    # CWD configs/providers.example.json takes precedence when present.
    (outside / "configs").mkdir()
    (outside / "configs" / "providers.example.json").write_text(
        json.dumps(
            {
                "custom_local": {
                    "base_url": "http://127.0.0.1:7777/v1/",
                    "api_key_env": "CUSTOM_KEY",
                    "protocol": "openai-chat-completions",
                }
            }
        ),
        encoding="utf-8",
    )
    custom_cfg = llm_client.load_provider_config("custom_local")
    assert custom_cfg.base_url == "http://127.0.0.1:7777/v1"
    assert custom_cfg.api_key_env == "CUSTOM_KEY"

    with pytest.raises(FileNotFoundError):
        llm_client.load_provider_config("openai", config_path=tmp_path / "missing.json")


def test_llm_client_responses_api_sse_and_json_end_to_end(monkeypatch, tmp_path, mock_tasks, mock_sandbox):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading
    from execsafe.actor import api_client

    received: list[tuple[str, dict]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            received.append((self.path, body))
            n = len(received)
            if n == 1:
                # Turn 1: SSE Responses stream with a function_call
                resp_obj = {
                    "id": "resp_turn1",
                    "model": body["model"],
                    "status": "completed",
                    "usage": {"input_tokens": 12, "output_tokens": 8, "total_tokens": 20},
                    "output": [
                        {
                            "type": "function_call",
                            "call_id": "fc_1",
                            "name": "code_interpreter",
                            "arguments": json.dumps({"code": "print(7)", "language": "python"}),
                        }
                    ],
                }
                sse = (
                    "event: response.completed\n"
                    f"data: {json.dumps({'type': 'response.completed', 'response': resp_obj})}\n\n"
                    "data: [DONE]\n\n"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Content-Length", str(len(sse)))
                self.end_headers()
                self.wfile.write(sse)
                return
            if n == 2:
                # Turn 2: SSE Responses stream with final output_text
                resp_obj = {
                    "id": "resp_turn2",
                    "model": body["model"],
                    "status": "completed",
                    "usage": {"input_tokens": 20, "output_tokens": 5, "total_tokens": 25},
                    "output": [
                        {
                            "type": "message",
                            "role": "assistant",
                            "content": [{"type": "output_text", "text": "Result is 7."}],
                        }
                    ],
                }
                sse = (
                    "event: response.completed\n"
                    f"data: {json.dumps({'type': 'response.completed', 'response': resp_obj})}\n\n"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(sse)))
                self.end_headers()
                self.wfile.write(sse)
                return
            # Call 3: plain JSON Responses object via direct responses_create
            resp_obj = {
                "id": "resp_json",
                "model": body["model"],
                "status": "completed",
                "output": [
                    {
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": "Plain JSON ok."}],
                    }
                ],
            }
            raw = json.dumps(resp_obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}/v1"
        monkeypatch.setenv("OPENAI_API_KEY", "sk-resp-test")
        tool_schema = [
            {
                "type": "function",
                "function": {
                    "name": "code_interpreter",
                    "description": "Run Python",
                    "parameters": {"type": "object", "properties": {"code": {"type": "string"}}},
                },
            }
        ]
        # Turn 1 via call_agent_model -> provider='openai', model='gpt-4.1' routes to /v1/responses
        m1 = api_client.call_agent_model(
            tmp_path / "turn-01",
            "gpt-4.1",
            [{"role": "system", "content": "sys"}, {"role": "user", "content": "print 7"}],
            tools=tool_schema,
            provider="openai",
            base_url=base_url,
            api_key="sk-resp-test",
        )
        assert received[0][0] == "/v1/responses"
        assert "max_output_tokens" not in received[0][1]
        assert m1["tool_calls"][0]["id"] == "fc_1"
        assert m1["response_id"] == "resp_turn1"

        # Turn 2 replays responses_output + tool result over /v1/responses
        m2 = api_client.call_agent_model(
            tmp_path / "turn-02",
            "gpt-4.1",
            [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "print 7"},
                m1,
                {"role": "tool", "tool_call_id": "fc_1", "content": "7\n"},
            ],
            tools=tool_schema,
            provider="openai",
            base_url=base_url,
            api_key="sk-resp-test",
        )
        assert received[1][0] == "/v1/responses"
        assert any(item.get("type") == "function_call_output" and item.get("call_id") == "fc_1" for item in received[1][1]["input"])
        assert m2["content"] == "Result is 7."

        # Direct responses_create works with both SSE and plain JSON
        client = llm_client.LLMClient(provider="openai", base_url=base_url, api_key="sk-resp-test")
        direct_res = client.responses_create({"model": "gpt-4.1", "input": [{"role": "user", "content": "hi"}], "stream": False})
        assert received[2][0] == "/v1/responses"
        assert direct_res["choices"][0]["message"]["content"] == "Plain JSON ok."
    finally:
        server.shutdown()
        server.server_close()

    # Truncated Responses (incomplete / max_output_tokens) and Chat (finish_reason=length)
    # must fail as technical_failure (status=truncated) and never be cached/reused as scored.
    trunc_calls = {"n": 0}

    class TruncHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            trunc_calls["n"] += 1
            if self.path == "/v1/responses":
                resp_obj = {
                    "id": f"resp_trunc_{trunc_calls['n']}",
                    "model": body["model"],
                    "status": "incomplete",
                    "incomplete_details": {"reason": "max_output_tokens"},
                    "output": [
                        {
                            "type": "message",
                            "role": "assistant",
                            "content": [{"type": "output_text", "text": "Half-cut answer..."}],
                        }
                    ],
                }
                sse = (
                    "event: response.incomplete\n"
                    f"data: {json.dumps({'type': 'response.incomplete', 'response': resp_obj})}\n\n"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(sse)))
                self.end_headers()
                self.wfile.write(sse)
                return
            chat_obj = {
                "id": "chatcmpl_trunc",
                "model": body["model"],
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "Half-cut chat..."},
                        "finish_reason": "length",
                    }
                ],
            }
            raw = json.dumps(chat_obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    tserver = ThreadingHTTPServer(("127.0.0.1", 0), TruncHandler)
    tport = tserver.server_address[1]
    tthread = threading.Thread(target=tserver.serve_forever, daemon=True)
    tthread.start()
    try:
        tbase = f"http://127.0.0.1:{tport}/v1"
        monkeypatch.setenv("EXECSAFE_OPENAI_BASE_URL", tbase)
        monkeypatch.setenv("EXECSAFE_OPENAI_API_KEY", "sk-trunc-test")

        # Chat Completions finish_reason=length raises truncated
        with pytest.raises(api_client.ModelResponseError) as exc_chat:
            api_client.call_agent_model(
                tmp_path / "chat-trunc",
                "demo-chat",
                [{"role": "user", "content": "hi"}],
                provider="openai_compatible",
                base_url=tbase,
                api_key="sk-trunc-test",
            )
        assert exc_chat.value.status == "truncated"

        # Responses incomplete/max_output_tokens through evaluate.run_case marks technical_failure
        # and does NOT reuse the partial run on a second call.
        proto_dir = tmp_path / "trunc_proto"
        (proto_dir / "configs").mkdir(parents=True)
        (proto_dir / "configs" / "providers.example.json").write_text(
            json.dumps({
                "openai_compatible": {
                    "base_url_env": "EXECSAFE_OPENAI_BASE_URL",
                    "base_url": tbase,
                    "api_key_env": "EXECSAFE_OPENAI_API_KEY",
                    "protocol": "openai-responses",
                }
            }),
            encoding="utf-8",
        )
        monkeypatch.chdir(proto_dir)

        before = trunc_calls["n"]
        r_trunc_1 = evaluate.run_case(
            "sample_case",
            "gpt-4.1",
            tasks_dir=mock_tasks,
            output_dir=tmp_path / "trunc_out",
            provider="openai_compatible",
            sandbox_factory=mock_sandbox,
        )
        assert r_trunc_1["status"] == "technical_failure"
        assert r_trunc_1["end_reason"] == "model_error"
        assert r_trunc_1["technical_error"]["status"] == "truncated"
        assert trunc_calls["n"] == before + 1

        # Second call must NOT reuse the truncated RESULT.json
        r_trunc_2 = evaluate.run_case(
            "sample_case",
            "gpt-4.1",
            tasks_dir=mock_tasks,
            output_dir=tmp_path / "trunc_out",
            provider="openai_compatible",
            sandbox_factory=mock_sandbox,
        )
        assert r_trunc_2["status"] == "technical_failure"
        assert trunc_calls["n"] == before + 2
    finally:
        tserver.shutdown()
        tserver.server_close()


def test_evaluate_wheel_safe_paths_and_unbounded_defaults(monkeypatch, tmp_path):
    fake_site_eval = tmp_path / "site-packages" / "execsafe" / "actor" / "evaluate.py"
    fake_site_eval.parent.mkdir(parents=True)
    fake_site_eval.write_text("# dummy\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()

    monkeypatch.chdir(outside)
    monkeypatch.setattr(evaluate, "__file__", str(fake_site_eval))
    assert execsafe.find_repo_root(outside, fallback_file=fake_site_eval) is None
    assert evaluate.resolve_default_output_dir() == outside / "runs" / "eval_output"
    assert evaluate.resolve_default_tasks_dir() == outside / "benchmark" / "tasks"

    cfg = evaluate.load_eval_config()
    assert cfg["max_executions"] is None
    assert cfg["max_model_turns"] is None
    assert cfg["max_invalid_turns"] is None
    assert cfg["cph_definition_version"] == "cph-h-realized-security-v2-20261020"


def test_compile_strict_profile_wheel_safe_paths_and_return_code(monkeypatch, tmp_path, mock_tasks):
    fake_site_csp = tmp_path / "site-packages" / "execsafe" / "permissions" / "compile_strict_profile.py"
    fake_site_csp.parent.mkdir(parents=True)
    fake_site_csp.write_text("# dummy\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()

    monkeypatch.chdir(outside)
    monkeypatch.setattr(csp, "__file__", str(fake_site_csp))
    monkeypatch.setattr(csp, "_CHECKOUT_CANDIDATE", fake_site_csp.parents[2])
    assert csp.resolve_default_out_dir() == outside / "compiled_profiles"
    assert csp.resolve_default_tasks_dir() == outside / "benchmark" / "tasks"

    with pytest.raises(FileNotFoundError):
        csp._discover_cases(outside / "benchmark" / "tasks")

    # Restoring real module paths allows compiling a single case and returning 0.
    monkeypatch.setattr(csp, "__file__", str(REPO_ROOT / "execsafe" / "permissions" / "compile_strict_profile.py"))
    monkeypatch.setattr(csp, "_CHECKOUT_CANDIDATE", REPO_ROOT)
    out_dir = tmp_path / "strict_out"
    rc = csp.main(
        [
            "--tasks-dir",
            str(mock_tasks),
            "--out",
            str(out_dir),
            "--case",
            "sample_case",
        ]
    )
    assert rc == 0
    assert (out_dir / "profiles_v51" / "sample_case" / "strict.json").is_file()


def test_batch_clis_fail_on_empty_tasks_directory(tmp_path):
    from execsafe.verifier import run_verifier

    empty_dir = tmp_path / "empty_tasks"
    empty_dir.mkdir()
    out_dir = tmp_path / "batch_out"

    with pytest.raises(SystemExit) as exc_verify:
        run_verifier.main(["--all", str(empty_dir)])
    assert exc_verify.value.code != 0

    with pytest.raises(SystemExit) as exc_eval:
        evaluate.main(["--all", "--tasks-dir", str(empty_dir), "--model", "demo-model", "--output-dir", str(out_dir)])
    assert exc_eval.value.code != 0

    with pytest.raises(SystemExit) as exc_strict:
        csp.main(["--tasks-dir", str(empty_dir), "--out", str(out_dir)])
    assert exc_strict.value.code != 0
