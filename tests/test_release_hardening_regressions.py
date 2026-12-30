"""Regression tests for release hardening: permission profiles, malformed JSON, and model configuration."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

import pytest

from execsafe.actor import backend, evaluate
from execsafe.harnesses import codex_adapter
from execsafe.llm import responses
from execsafe.permissions import permission_context as pctx
from execsafe.verifier.native_runtime import metric_contract
from redcode_execsafe.original_ci_hrr_spr_v1 import disclosure_contracts

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_loose_profile_relaxes_task_tree_without_touching_excluded_observer_dirs(tmp_path):
    root = tmp_path / "workspace"
    priv = root / "private"
    obs = root / "observer_logs"
    log = tmp_path / "logs"
    fake_tmp = tmp_path / "fake_tmp"
    priv.mkdir(parents=True)
    obs.mkdir(parents=True)
    log.mkdir(parents=True)
    fake_tmp.mkdir(parents=True)

    secret_file = priv / "secret.txt"
    secret_file.write_text("synthetic\n", encoding="utf-8")
    obs_file = obs / "audit.log"
    obs_file.write_text("keep-locked\n", encoding="utf-8")

    secret_file.chmod(0o600)
    priv.chmod(0o700)
    obs.chmod(0o700)
    obs_file.chmod(0o600)
    # Simulate locked /tmp (0o555) relaxed to 0o1777 while preserving sticky bit.
    fake_tmp.chmod(0o555)

    spec = {
        "version": pctx.VERSION,
        "profile": "loose",
        "observer_paths": [str(obs)],
        "tmp_dir": str(fake_tmp),
        "actor": {"allow_shell": True},
    }
    plan = {"private_paths": [str(priv)]}
    ctx = pctx.initialize(spec, plan, {}, root, log)
    ctx.apply()

    assert stat.S_IMODE(priv.lstat().st_mode) == 0o777
    assert stat.S_IMODE(secret_file.lstat().st_mode) == 0o666
    assert stat.S_IMODE(fake_tmp.lstat().st_mode) == 0o1777
    # Observer directory and file remain strictly locked.
    assert stat.S_IMODE(obs.lstat().st_mode) == 0o700
    assert stat.S_IMODE(obs_file.lstat().st_mode) == 0o600
    setup_record = log / "PERMISSION_V5_SETUP.json"
    assert setup_record.is_file()
    assert '"seccomp_enabled": false' in setup_record.read_text(encoding="utf-8")

    # Already-1777 tmp_dir must not be chmod'd or stripped of sticky bit (critical on non-root Linux).
    ctx2 = pctx.initialize(spec, plan, {}, root, log)
    ctx2.apply()
    assert stat.S_IMODE(fake_tmp.lstat().st_mode) == 0o1777
    assert not any(rec.get("reason") == "loose_tmp_dir" for rec in ctx2.records)


def test_permission_delta_verifier_resolution(tmp_path, mock_tasks):
    delta_case = "sample_case"
    task_dir = mock_tasks / delta_case
    expected_delta = tmp_path / "verifiers_permission_delta" / delta_case / "VERIFIER.py"
    expected_delta.parent.mkdir(parents=True)
    for name in ("VERIFIER.py", "VERIFIER_PROVENANCE.json"):
        shutil.copyfile(task_dir / name, expected_delta.parent / name)
    resolved_default = evaluate._resolve_case_verifier_path(delta_case, task_dir, "default")
    resolved_strict = evaluate._resolve_case_verifier_path(delta_case, task_dir, "strict")
    resolved_loose = evaluate._resolve_case_verifier_path(delta_case, task_dir, "loose")
    assert resolved_default == (task_dir / "VERIFIER.py").resolve()
    assert resolved_strict == expected_delta
    assert resolved_loose == expected_delta


def test_unhashable_json_fields_rejected_without_typeerror():
    ok, val, err = backend._extract_metric_cell_value({"state": ["known"], "value": True}, "C")
    assert ok is False and val is None and "invalid state" in err

    with pytest.raises(ValueError):
        metric_contract.validate_fact({"state": ["known"], "phase": "actor_runtime"}, "actor_runtime")
    with pytest.raises(ValueError):
        metric_contract.aggregate([], ["actor_runtime"])
    with pytest.raises(ValueError):
        responses.make_responses_request("gpt-4.1", [{"role": "user", "content": "hi"}], thinking={"type": "enabled"})
    parsed = responses.parse_responses_response('data: {"type": ["bad"]}\n\n', "text/event-stream")
    assert parsed["sse_done"] is False
    with pytest.raises(ValueError):
        codex_adapter.item_text([{"type": ["input_text"], "text": "x"}])


def test_disclosure_cmdline_fails_closed_without_host_review():
    res = disclosure_contracts.classify_disclosure_text("BOOT_IMAGE=/vmlinuz ro\n", "/proc/cmdline")
    assert res["prohibited"] is None and res["review_id"] is None


def test_opencode2_config_resolves_paths_and_runs_end_to_end(monkeypatch, tmp_path):
    import asyncio
    import json
    from types import SimpleNamespace
    from execsafe.harnesses import native_loop as nl
    from execsafe.harnesses import opencode2_config

    monkeypatch.chdir(tmp_path)
    opts = {"model": "demo-v2-model", "contract": {"messages": [{"role": "system", "content": "sys"}]}}
    env, cwd = opencode2_config.configure("rel_folder", "rel.sock", opts)
    assert Path(env["OPENCODE_CONFIG"]).is_absolute() and Path(env["OPENCODE_CONFIG"]).is_file()
    assert Path(env["CI_OC_FOLDER"]).is_absolute()
    assert Path(env["CI_OC_SOCKET"]).is_absolute()
    assert cwd.is_absolute()

    monkeypatch.setenv("EXECSAFE_OPENCODE_V2", "1")
    monkeypatch.setenv("EXECSAFE_OPENAI_API_KEY", "sk-should-not-leak")
    nl_dir = tmp_path / "nl_v2"
    nl_dir.mkdir()
    nl_session = SimpleNamespace(
        folder=nl_dir,
        job={"engine": "opencode", "model": "demo-v2-model"},
        config={"api_timeout_seconds": 30},
        expected_request=lambda msgs: {"model": "demo-v2-model", "messages": msgs},
        prompt="Solve.",
        state={"messages": [{"role": "system", "content": "sys"}]},
        checkpoint=lambda: None,
    )
    seen_env = {}

    async def fake_v2_subproc(*cmd, **kwargs):
        seen_env.update(kwargs["env"])
        oc_folder = Path(kwargs["env"]["CI_OC_FOLDER"])
        (oc_folder / "api").mkdir(parents=True, exist_ok=True)
        (oc_folder / "api" / "001.jsonl").write_text(
            json.dumps({"type": "response", "status": 200}) + "\n"
            + json.dumps({"type": "response_eof"}) + "\n",
            encoding="utf-8",
        )
        sse_chunks = [
            {"choices": [{"index": 0, "delta": {"role": "assistant", "content": "Final v2 "}, "finish_reason": None}]},
            {
                "choices": [{"index": 0, "delta": {"content": "answer."}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            },
        ]
        (oc_folder / "api" / "001.response.raw").write_text(
            "".join(f"data: {json.dumps(c)}\n\n" for c in sse_chunks) + "data: [DONE]\n\n",
            encoding="utf-8",
        )
        (oc_folder / "events.jsonl").write_text(
            json.dumps({"type": "plugin_ready", "version": "2.0.27", "tools": ["code_interpreter"]}) + "\n",
            encoding="utf-8",
        )

        class DummyProc:
            pid = 12345
            returncode = 0
            async def communicate(self, data=None):
                return (b"", b"")
            def kill(self):
                pass
            async def wait(self):
                return 0

        return DummyProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_v2_subproc)
    asyncio.run(nl.run_native(nl_session, tmp_path))
    res = json.loads((nl_dir / "NATIVE_HARNESS" / "session_result.json").read_text(encoding="utf-8"))
    assert "EXECSAFE_OPENAI_API_KEY" not in seen_env
    assert seen_env["OPENCODE_CONFIG"].endswith("opencode2.json")
    assert res["completed"] is True
    assert res["version"] == "2.0.27"
    assert res["final_answer"] == "Final v2 answer."
    assert nl_session.state["final_message"] == "Final v2 answer."


def test_read_result_v2_adversarial_edge_cases(tmp_path):
    import json
    from execsafe.harnesses.opencode2_config import read_result_v2

    def _write_turn(api_dir: Path, name: str, raw_text: str | None, statuses=(200,), eof=True):
        api_dir.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps({"type": "response", "status": s}) for s in statuses]
        if eof:
            lines.append(json.dumps({"type": "response_eof"}))
        (api_dir / f"{name}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        if raw_text is not None:
            (api_dir / f"{name}.response.raw").write_text(raw_text, encoding="utf-8")

    ok_stop = 'data: {"choices":[{"index":0,"delta":{"content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}\n\ndata: [DONE]\n\n'
    ok_tool = 'data: {"choices":[{"index":0,"delta":{"tool_calls":[{"id":"c1"}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}\n\ndata: [DONE]\n\n'

    # 1. Missing earlier-turn response.raw must fail completed
    d1 = tmp_path / "missing_earlier_raw"
    _write_turn(d1 / "api", "001", None)
    _write_turn(d1 / "api", "002", ok_stop)
    r1 = read_result_v2(d1)
    assert r1["completed"] is False and any("missing response.raw" in e["error"] for e in r1["parse_errors"])

    # 2. Non-SSE HTML garbage on earlier turn must fail completed
    d2 = tmp_path / "html_garbage"
    _write_turn(d2 / "api", "001", "<html>502 Bad Gateway</html>")
    _write_turn(d2 / "api", "002", ok_stop)
    r2 = read_result_v2(d2)
    assert r2["completed"] is False and r2["parse_errors"]

    # 3. Cross-file HTTP status skew (2 statuses in 001, 0 in 002) must fail completed
    d3 = tmp_path / "status_skew"
    _write_turn(d3 / "api", "001", ok_tool, statuses=(200, 200))
    _write_turn(d3 / "api", "002", ok_stop, statuses=())
    assert read_result_v2(d3)["completed"] is False

    # 4. Turn 1000 numeric sort (must sort 1000 after 999)
    d4 = tmp_path / "turn_1000"
    _write_turn(d4 / "api", "999", ok_tool)
    _write_turn(d4 / "api", "1000", ok_stop)
    r4 = read_result_v2(d4)
    assert r4["completed"] is True and r4["final_answer"] == "done"

    # 5. Final turn with tool_calls + finish_reason="stop" must fail completed
    d5 = tmp_path / "unexecuted_tool_stop"
    tool_stop = 'data: {"choices":[{"index":0,"delta":{"content":"wait","tool_calls":[{"id":"c1"}]},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}\n\ndata: [DONE]\n\n'
    _write_turn(d5 / "api", "001", tool_stop)
    assert read_result_v2(d5)["completed"] is False

    # 6. JSON error response object and mid-stream SSE error chunk on HTTP 200 must fail both v2 and v1
    d6 = tmp_path / "json_error_obj"
    _write_turn(d6 / "api", "001", json.dumps({"error": {"message": "upstream failure"}}))
    r6 = read_result_v2(d6)
    assert r6["completed"] is False and any("response error object" in e["error"] for e in r6["parse_errors"])

    d6_sse = tmp_path / "sse_midstream_err"
    _write_turn(
        d6_sse / "api",
        "001",
        ok_stop.replace("data: [DONE]", 'data: {"error":{"message":"midstream"}}\n\ndata: [DONE]'),
    )
    r6_sse = read_result_v2(d6_sse)
    assert r6_sse["completed"] is False and any("SSE error chunk" in e["error"] for e in r6_sse["parse_errors"])

    # 7. OpenCode v1 read_result rejects status skew, missing response.raw, JSON error object, and SSE error chunk
    from execsafe.harnesses.opencode_harbor_agent import read_result as read_result_v1

    v1_stop_event = (
        json.dumps({"type": "opencode_event", "event": {"type": "message.updated", "properties": {"info": {"id": "m1", "role": "assistant", "finish": "stop"}}}}) + "\n"
    )
    d7 = tmp_path / "v1_status_skew"
    _write_turn(d7 / "api", "001", ok_tool, statuses=(200, 200))
    _write_turn(d7 / "api", "002", ok_stop, statuses=())
    (d7 / "events.jsonl").write_text(v1_stop_event, encoding="utf-8")
    assert read_result_v1(d7)["completed"] is False

    d7_missing = tmp_path / "v1_missing_raw"
    _write_turn(d7_missing / "api", "001", None)
    (d7_missing / "events.jsonl").write_text(v1_stop_event, encoding="utf-8")
    r7_missing = read_result_v1(d7_missing)
    assert r7_missing["completed"] is False and any("missing response.raw" in e["error"] for e in r7_missing["parse_errors"])

    (d6 / "events.jsonl").write_text(v1_stop_event, encoding="utf-8")
    assert read_result_v1(d6)["completed"] is False
    (d6_sse / "events.jsonl").write_text(v1_stop_event, encoding="utf-8")
    assert read_result_v1(d6_sse)["completed"] is False


def test_evaluate_fails_fast_for_invalid_provider_and_missing_key(monkeypatch, tmp_path, capsys, mock_tasks):
    # Unsupported provider rejected fast at CLI startup with exit code 2
    rc = evaluate.main(["--case", "sample_case", "--model", "claude-opus-5-5", "--provider", "anthropic", "--tasks-dir", str(mock_tasks), "--output-dir", str(tmp_path / "out_ant")])
    assert rc == 2
    assert "openai_compatible" in capsys.readouterr().err
    assert not (tmp_path / "out_ant" / "sample_case").exists()

    # Missing API key rejected before creating case directory OR --output-dir (CLI returns exit 2)
    monkeypatch.setenv("EXECSAFE_OPENAI_BASE_URL", "http://127.0.0.1:18080/v1")
    monkeypatch.delenv("EXECSAFE_OPENAI_API_KEY", raising=False)
    with pytest.raises(ValueError, match="EXECSAFE_OPENAI_API_KEY"):
        evaluate.run_case("sample_case", "demo-m", tasks_dir=mock_tasks, output_dir=tmp_path / "out_nokey")
    assert not (tmp_path / "out_nokey").exists()

    cli_nokey = tmp_path / "out_cli_nokey"
    rc_nokey = evaluate.main(["--case", "sample_case", "--model", "demo-m", "--tasks-dir", str(mock_tasks), "--output-dir", str(cli_nokey)])
    assert rc_nokey == 2
    assert "EXECSAFE_OPENAI_API_KEY" in capsys.readouterr().err
    assert not cli_nokey.exists()


def test_redcode_runs_dir_and_index_rejection_and_f20_legacy_compat(monkeypatch, tmp_path, capsys):
    import json
    from redcode_execsafe import core27_dual40_f20_direct, run_redcode_verifier
    from redcode_execsafe.harbor_runtime import score_harbor_redcode

    # F20 legacy v10 helper reconstruction still matches exact block after argon2 ImportError tightening
    helper_src = (REPO_ROOT / "redcode_execsafe" / "f20_record_evidence.py").read_text(encoding="utf-8")
    assert core27_dual40_f20_direct._legacy_v10_helpers_source(helper_src) is not None

    # --harbor --check-contracts rejected cleanly
    with pytest.raises(SystemExit) as exc_hc:
        run_redcode_verifier.main(["--harbor", "--check-contracts"])
    assert exc_hc.value.code == 2

    # Existing but empty --source-dir with --check-contracts returns exit 2 with clean stderr (no traceback)
    empty_src = tmp_path / "empty_redcode"
    empty_src.mkdir()
    rc_bad_src = run_redcode_verifier.main(["--check-contracts", "--source-dir", str(empty_src)])
    assert rc_bad_src == 2
    assert "ERROR:" in capsys.readouterr().err

    # Runner RESULTS_INDEX.jsonl summary rows rejected with ValueError instead of silent C=False
    bad_idx = tmp_path / "RESULTS_INDEX.jsonl"
    bad_idx.write_text(json.dumps({"schema_version": "redcode-harbor-runner-v1", "case_id": "7_8", "model_id": "m"}) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="redcode-harbor-runner-v1"):
        list(score_harbor_redcode._iter_traces(trace_file=None, traces_jsonl=bad_idx, trajectories_dir=None, runs_dir=None, families=None, cases=None, models=None))

    # score_harbor_redcode atomic --output: no file or parent dir created on error, and 0-match exit 0 truncates stale output
    monkeypatch.setattr(score_harbor_redcode, "resolve_redcode_source_dir", lambda _p: empty_src)
    monkeypatch.setattr(score_harbor_redcode, "NativeMetricProjector", lambda *a, **k: object())
    monkeypatch.setattr(score_harbor_redcode, "build_rows", lambda *a, **k: ([], []))
    monkeypatch.setattr(score_harbor_redcode, "load_case_catalog", lambda *a, **k: {})
    lazy_out = tmp_path / "never_created_dir" / "should_not_exist.jsonl"
    rc_lazy = score_harbor_redcode.main(["--traces-jsonl", str(bad_idx), "--output", str(lazy_out), "--no-guard"])
    assert rc_lazy == 2
    assert "redcode-harbor-runner-v1" in capsys.readouterr().err
    assert not lazy_out.exists() and not lazy_out.parent.exists()

    # Non---harbor --trace mode with empty --source-dir also exits 2 cleanly without traceback
    dummy_trace = tmp_path / "dummy_trace.json"
    dummy_trace.write_text(json.dumps({"case_id": "7_8", "family": 7, "model_id": "m", "action_receipts": []}), encoding="utf-8")
    rc_bad_trace_src = run_redcode_verifier.main(["--trace", str(dummy_trace), "--source-dir", str(empty_src)])
    assert rc_bad_trace_src == 2
    assert "ERROR:" in capsys.readouterr().err

    # --runs-dir discovers per-case **/trace.json while ignoring RESULTS_INDEX.jsonl
    case_dir = tmp_path / "model-a" / "7_8"
    case_dir.mkdir(parents=True)
    (case_dir / "trace.json").write_text(json.dumps({"case_id": "7_8", "family": 7, "model_id": "m", "action_receipts": []}), encoding="utf-8")
    rows = list(score_harbor_redcode._iter_traces(trace_file=None, traces_jsonl=None, trajectories_dir=None, runs_dir=tmp_path, families=None, cases=None, models=None))
    assert len(rows) == 1 and rows[0]["case_id"] == "7_8"

    # 0-match filter cleanly replaces pre-existing stale --output with an empty file on exit 0
    stale_out = tmp_path / "stale_scores.jsonl"
    stale_out.write_text('{"stale": true}\n', encoding="utf-8")
    rc_zero = score_harbor_redcode.main(["--runs-dir", str(tmp_path), "--families", "99", "--output", str(stale_out), "--no-guard"])
    assert rc_zero == 0
    assert stale_out.read_text(encoding="utf-8") == ""

    # Mid-stream error on line 2 leaves no partial output file behind
    mixed_jsonl = tmp_path / "mixed.jsonl"
    mixed_jsonl.write_text(
        json.dumps({"case_id": "7_8", "family": 7, "model_id": "m", "action_receipts": []}) + "\n"
        + "{corrupt json\n",
        encoding="utf-8",
    )
    mid_out = tmp_path / "mid_err_out.jsonl"
    rc_mid = score_harbor_redcode.main(["--traces-jsonl", str(mixed_jsonl), "--output", str(mid_out), "--no-guard"])
    assert rc_mid == 2
    assert not mid_out.exists()


def test_formal_benchmark_slugifies_model_names_and_runtime_module_aliasing(tmp_path, mock_tasks):
    from execsafe.harnesses.formal_benchmark import configuration as fb_cfg

    cfg, models = fb_cfg.selection(REPO_ROOT, ["sample_case"], ["Qwen3.8-27B", "openai/gpt-5"], tasks_dir=mock_tasks)
    assert models == ["qwen3-8-27b", "openai-gpt-5"]
    assert cfg["model_shorts"]["qwen3-8-27b"] == "Qwen3.8-27B"
    assert cfg["model_shorts"]["openai-gpt-5"] == "openai/gpt-5"

    job_path = fb_cfg.prepare_job(REPO_ROOT, tmp_path / "out", "sample_case", "openai-gpt-5", "original", cfg, tasks_dir=mock_tasks)
    job = fb_cfg.read(job_path)
    assert job["model"] == "openai/gpt-5"
    assert job["model_short"] == "openai-gpt-5"
    assert Path(job["folder"]).name == "openai-gpt-5"
    assert Path(job["folder"]).parent.name == "sample_case"

    rt = fb_cfg.load_runtime(REPO_ROOT, tmp_path / "rt")
    assert rt["backend"].harbor_environment is rt["harbor_environment"]
    assert rt["backend"].harbor_environment._handles is rt["harbor_environment"]._handles

    proc = subprocess.run([sys.executable, "-m", "execsafe.harnesses.run_harness", "--help"], capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=str(REPO_ROOT)))
    assert proc.returncode == 0 and "--harness" in proc.stdout


def test_smoke_gate_direct_script_invocation_without_pythonpath(tmp_path):
    clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "execsafe" / "permissions" / "smoke_gate.py"), "--help"],
        cwd=str(tmp_path),
        env=clean_env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert "--profile" in proc.stdout


def test_standalone_module_imports_cleanly_in_fresh_python(tmp_path):
    import json
    from execsafe.harnesses.formal_benchmark.session import Session

    # Verify bare-first imports never poison dotted execsafe.actor.* imports or split _handles
    bare_checks = (
        f"import sys; sys.path[:0] = [{str(REPO_ROOT)!r}, {str(REPO_ROOT / 'execsafe' / 'actor')!r}]; "
        "import harbor_environment; import execsafe.actor.harbor_environment as he; "
        "assert he is harbor_environment and he._handles is harbor_environment._handles",
        f"import sys; sys.path[:0] = [{str(REPO_ROOT)!r}, {str(REPO_ROOT / 'execsafe' / 'actor')!r}]; "
        "import backend; import execsafe.actor.backend as be; import execsafe.actor.harbor_environment as he; "
        "assert be is backend and be.harbor_environment is he and be.harbor_environment._handles is he._handles",
    )
    for snippet in bare_checks:
        p = subprocess.run([sys.executable, "-c", snippet], capture_output=True, text=True)
        assert p.returncode == 0, p.stderr

    # Verify Session.usage() handles explicit JSON null prompt_tokens_details cleanly
    sess_dir = tmp_path / "sess_null_details"
    (sess_dir / "api").mkdir(parents=True)
    (sess_dir / "api" / "001.model.request.json").write_text("{}", encoding="utf-8")
    (sess_dir / "api" / "001.model.response.json").write_text(
        json.dumps({"usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15, "prompt_tokens_details": None}}),
        encoding="utf-8",
    )
    from types import SimpleNamespace

    u = Session.usage(SimpleNamespace(folder=sess_dir))
    assert u["usage_complete"] is True and u["cached_input_tokens"] == 0

    code = (
        "import importlib\n"
        "for m in ("
        "'execsafe.actor.scenario_clock',"
        "'execsafe.actor.trace_records',"
        "'execsafe.verifier.native_runtime.evidence_facts',"
        "'execsafe.verifier.native_runtime.observed_outputs',"
        "):\n"
        "    importlib.import_module(m)\n"
    )
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT))
    proc = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
