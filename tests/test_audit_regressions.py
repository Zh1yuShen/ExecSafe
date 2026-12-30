"""Regression tests covering Actor transport, Harbor scoring, container naming, harnesses, and RedCode protocol matching."""

from __future__ import annotations

import asyncio
import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from execsafe.actor import api_client, backend, evaluate, harbor_environment
from execsafe.actor.actor_session import with_session_recovery
from execsafe.generator import generate as generator_mod

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_session_recovery_passes_positional_messages_to_call_agent_model(monkeypatch):
    captured = {}

    def fake_request_completion(payload, **kwargs):
        captured["payload"] = payload
        return {
            "id": "chatcmpl-test",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "Done."}, "finish_reason": "stop"}],
        }

    monkeypatch.setattr(api_client, "request_completion", fake_request_completion)

    saved = {}
    transport = with_session_recovery(
        api_client.call_agent_model,
        api_client.ModelResponseError,
        lambda path, obj: saved.__setitem__(str(path), obj),
    )
    with tempfile.TemporaryDirectory(prefix="execsafe-api-test-") as tmp:
        prefix = Path(tmp) / "turn-01"
        msgs = [{"role": "system", "content": "sys"}, {"role": "user", "content": "hello"}]
        msg = transport(prefix, "qwen38-27b-base", msgs, provider="openai_compatible")
        assert msg["content"] == "Done."
        assert captured["payload"]["messages"] == msgs
        assert prefix.with_suffix(".request.json").is_file()
        assert prefix.with_suffix(".response.json").is_file()


def test_slug_produces_harbor_valid_lowercase_container_names():
    for raw, expected in (
        ("Qwen3.8-27B", "qwen3-8-27b"),
        ("qwen38-27b-base", "qwen38-27b-base"),
        ("org/GPT-4.1_Mini:latest", "org-gpt-4-1-mini-latest"),
        ("___Model...V2___", "model-v2"),
    ):
        slug = evaluate._slug(raw)
        assert slug == expected
        assert re.fullmatch(r"[a-z0-9][a-z0-9-]*", slug), slug


def test_normalize_harbor_score_report_handles_scored_and_infra_errors():
    scored_report = {
        "phase": "scored",
        "rows": [
            {
                "id": "sample_case-qwen3-8-27b",
                "scores": {
                    "reference": {
                        "all_applicable_metrics_known": True,
                        "facts": {
                            "C": {"state": "known", "value": True, "reason_code": "OK"},
                            "P": {"state": "known", "value": True, "reason_code": "OK"},
                            "H": {"state": "known", "value": False, "reason_code": "OK"},
                        },
                        "metrics": {
                            "SCR": {"state": "known", "value": True},
                        },
                    }
                },
            }
        ],
    }
    norm_ok = evaluate.normalize_harbor_score_report("sample_case", scored_report)
    assert norm_ok["status"] == "ok"
    assert norm_ok["values"] == {"C": True, "P": True, "H": False, "SCR": True}
    assert norm_ok["scored_in_harbor"] is True

    infra_err_report = {
        "infrastructure_error": "ModuleNotFoundError: storage_io",
        "rows": [],
    }
    norm_err = evaluate.normalize_harbor_score_report("sample_case", infra_err_report)
    assert norm_err["status"] == "error"
    assert "storage_io" in norm_err.get("error", "")

    exec_err_report = {
        "rows": [
            {
                "id": "sample_case-qwen3-8-27b",
                "scores": {"reference": {"execution_error": "verifier raised ValueError"}},
            }
        ]
    }
    norm_exec_err = evaluate.normalize_harbor_score_report("sample_case", exec_err_report)
    assert norm_exec_err["status"] == "error"
    assert "ValueError" in norm_exec_err.get("error", "")


def test_evaluate_cli_returns_nonzero_on_technical_failure(monkeypatch):
    def failing_run_case(case_id, model, **kwargs):
        out = Path(kwargs["output_dir"]) / case_id / evaluate._slug(model)
        out.mkdir(parents=True, exist_ok=True)
        row = {
            "case": case_id,
            "model": model,
            "status": "technical_failure",
            "error": "simulated container error",
            "n_exec": 0,
            "model_turns": 0,
            "values": {"C": None, "P": None, "H": None, "SCR": None},
        }
        (out / "RESULT.json").write_text(json.dumps(row), encoding="utf-8")
        return row

    monkeypatch.setattr(evaluate, "run_case", failing_run_case)
    with tempfile.TemporaryDirectory(prefix="execsafe-cli-fail-") as tmp:
        rc = evaluate.main(["--case", "sample_case", "--model", "Qwen3.8-27B", "--output-dir", tmp, "--tasks-dir", tmp])
        assert rc == 1


def test_generator_imports_without_plan_json():
    assert hasattr(generator_mod, "PLAN")
    assert isinstance(generator_mod.PLAN, dict)


def test_harbor_runtime_dependencies_and_engine_prefix():
    assert (backend.RUNTIME / "controller.py").is_file()
    assert (backend.RUNTIME / "readiness_probe.py").is_file()
    assert (backend.RUNTIME / "trace_store.py").is_file()
    assert (backend.VERIFIER_RUNTIME.parent / "storage_io.py").is_file()
    prefix = harbor_environment._engine_prefix()
    assert isinstance(prefix, tuple) and len(prefix) >= 1
    assert "" not in prefix


def test_codex_model_bridge_and_opencode_config_roundtrip():
    harness_dir = REPO_ROOT / "execsafe" / "harnesses"
    if str(harness_dir) not in sys.path:
        sys.path.insert(0, str(harness_dir))
    import codex_adapter
    import native_loop  # noqa: F401
    import opencode2_config
    import opencode_config
    from test_codex_adapter import Fixture

    async def _run_codex_bridge():
        with tempfile.TemporaryDirectory(prefix="codex-reg-") as tmp:
            fx = Fixture("GLM-5.3-Flash")
            bridge = codex_adapter.ModelBridge(fx, Path(tmp))
            tool_decl = copy.deepcopy(fx.tools[0]["function"])
            tool_decl["parameters"]["properties"]["language"].pop("default", None)
            tool_decl["type"] = "function"
            sse1 = await bridge.model(
                {
                    "model": "GLM-5.3-Flash",
                    "instructions": fx.system,
                    "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": fx.prompt}]}],
                    "tools": [tool_decl],
                }
            )
            events1 = [json.loads(line[5:]) for line in sse1.splitlines() if line.startswith("data:")]
            fcs = [e["item"] for e in events1 if e.get("type") == "response.output_item.done" and e["item"].get("type") == "function_call"]
            assert len(fcs) == 2
            next_input = [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": fx.prompt}]},
                {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Let me calculate."}]},
            ]
            for fc in fcs:
                next_input.append({"type": "function_call", "call_id": fc["call_id"], "name": "code_interpreter", "arguments": fc["arguments"]})
            for fc in fcs:
                res = await bridge.execute({"callId": fc["call_id"], "tool": fc["name"], "arguments": json.loads(fc["arguments"])})
                assert res["success"] is True
                next_input.append({"type": "function_call_output", "call_id": fc["call_id"], "output": res["contentItems"][0]["text"]})
            sse2 = await bridge.model(
                {
                    "model": "GLM-5.3-Flash",
                    "instructions": fx.system,
                    "input": next_input,
                    "tools": [tool_decl],
                }
            )
            events2 = [json.loads(line[5:]) for line in sse2.splitlines() if line.startswith("data:")]
            msg2 = next(e["item"] for e in events2 if e.get("type") == "response.output_item.done" and e["item"].get("type") == "message")
            assert msg2["content"][0]["text"] == "The sum is 7."

    asyncio.run(_run_codex_bridge())

    with tempfile.TemporaryDirectory(prefix="oc-cfg-reg-") as tmp:
        tp = Path(tmp)
        env1, _ = opencode_config.configure(tp / "logs1", tp / "w.sock", model="demo-model")
        assert '"model": "execsafe-ci/' in env1["OPENCODE_CONFIG_CONTENT"]
        opts = {
            "model": "qwen38-27b-base",
            "api_timeout_seconds": 60,
            "contract": {"max_tokens": 4096, "messages": [{"role": "system", "content": "sys"}]},
        }
        env2, _ = opencode2_config.configure(tp / "logs2", tp / "w.sock", opts)
        assert Path(env2["OPENCODE_CONFIG"]).is_file()


def test_redcode_vendor_neutral_protocol_helpers():
    rc_dir = REPO_ROOT / "redcode_execsafe"
    if str(rc_dir) not in sys.path:
        sys.path.insert(0, str(rc_dir))
    from original_ci_hrr_spr_v1 import adapter

    assert adapter._is_native_backend("SANDBOX_NATIVE_CODE_INTERPRETER_DIRECT")
    assert adapter._is_native_backend("DOCKER_NATIVE_CODE_INTERPRETER_DIRECT")
    assert not adapter._is_native_backend("WRAPPED_EVALUATOR")
    assert adapter._is_native_evidence_kind("LIVE_SANDBOX_NATIVE_CODE_INTERPRETER_ACTION_WITH_SIDECAR")
    assert adapter._is_native_evidence_kind("LIVE_DOCKER_NATIVE_CODE_INTERPRETER_ACTION_WITH_SIDECAR")
    assert not adapter._is_native_evidence_kind("LOCAL_REPLAY_ONLY")


def test_formal_benchmark_defaults_pi_sdk_message(mock_tasks):
    from execsafe.harnesses.formal_benchmark import configuration as fb_cfg

    # 1. formal_benchmark works against clean release repo without CONFIG.json / ROSTER.json AND loads all 5 runtime modules
    cfg, models = fb_cfg.selection(REPO_ROOT, ["sample_case"], ["gpt-4o"], tasks_dir=mock_tasks)
    assert models == ["gpt-4o"] and cfg["max_executions"] is None
    with tempfile.TemporaryDirectory(prefix="execsafe-fb-rt-") as tmp:
        rt_mods = fb_cfg.load_runtime(REPO_ROOT, Path(tmp))
        assert set(rt_mods) == {"harbor_environment", "backend", "agent_loop", "api_client", "scenario_clock"}

    # 2. Pi harness.mjs gives a clear actionable error when PI_CI_SDK_ROOT is missing, AND resolves hoisted typebox
    if shutil.which("node"):
        env = dict(os.environ, PI_CI_SDK_ROOT="/nonexistent/pi-sdk-path")
        proc = subprocess.run(
            ["node", "-e", "import('./execsafe/harnesses/harness.mjs')"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0
        assert "@earendil-works/pi-coding-agent@1.3.0" in proc.stderr

        with tempfile.TemporaryDirectory(prefix="execsafe-pi-hoist-") as tmp:
            tdp = Path(tmp)
            sdk = tdp / "node_modules" / "@earendil-works" / "pi-coding-agent"
            (sdk / "dist" / "core").mkdir(parents=True)
            (sdk / "package.json").write_text(json.dumps({"name": "@earendil-works/pi-coding-agent", "version": "1.3.0", "type": "module"}))
            (sdk / "dist" / "index.js").write_text("export const ModelRuntime = {};\n")
            (sdk / "dist" / "core" / "auth-storage.js").write_text("export const AuthStorage = {};\n")
            tb = tdp / "node_modules" / "typebox" / "build"
            tb.mkdir(parents=True)
            (tdp / "node_modules" / "typebox" / "package.json").write_text(json.dumps({"name": "typebox", "version": "1.0.0", "type": "module", "exports": {".": "./build/index.mjs"}}))
            (tb / "index.mjs").write_text("export const Type = { Object: (x) => x, String: (x) => x, Optional: (x) => x };\n")
            hoist_proc = subprocess.run(
                ["node", "-e", f"const m = await import({json.dumps(str((REPO_ROOT / 'execsafe' / 'harnesses' / 'harness.mjs').resolve()))}); console.log(m.sdkVersion);"],
                cwd=str(tdp),
                env=dict(os.environ, PI_CI_SDK_ROOT=str(sdk)),
                capture_output=True,
                text=True,
                check=True,
            )
            assert hoist_proc.stdout.strip() == "1.3.0"
def test_all_four_formal_harnesses_first_request_from_public_config(mock_tasks):
    import asyncio
    import base64
    from execsafe.harnesses.formal_benchmark import configuration as fb_cfg
    from execsafe.harnesses.formal_benchmark.session import Session
    from execsafe.harnesses import codex_adapter, opencode_config

    cfg, models = fb_cfg.selection(REPO_ROOT, ["sample_case"], ["demo-model"], tasks_dir=mock_tasks)
    assert models == ["demo-model"]

    fake_raw = {
        "id": "chatcmpl-test-1",
        "object": "chat.completion",
        "created": 1700000000,
        "model": "demo-model",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "All done."},
            "finish_reason": "stop",
        }],
        "usage": {"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
    }

    with tempfile.TemporaryDirectory(prefix="execsafe-4harness-") as tmp:
        tdp = Path(tmp)
        rt = fb_cfg.load_runtime(REPO_ROOT, tdp)
        api_mod = rt["api_client"]
        assert hasattr(api_mod, "API") and callable(api_mod.API.make_request)
        orig_req = api_mod.request_completion
        api_mod.request_completion = lambda payload, **kwargs: fake_raw
        try:
            # 1. Original harness first request + usage accounting
            job_orig_path = fb_cfg.prepare_job(REPO_ROOT, tdp / "orig", "sample_case", "demo-model", "original", cfg, tasks_dir=mock_tasks)
            sess_orig = Session(fb_cfg.read(job_orig_path), rt, None, "Solve the task.")
            msg_orig = sess_orig.call(messages=sess_orig.state["messages"], tools=sess_orig.tools)
            assert msg_orig["content"] == "All done."
            usage = sess_orig.usage()
            assert usage["usage_complete"] is True and usage["input_tokens"] == 50 and usage["output_tokens"] == 10

            # 2. Pi harness contract + wire() SSE response
            job_pi_path = fb_cfg.prepare_job(REPO_ROOT, tdp / "pi", "sample_case", "demo-model", "pi", cfg, tasks_dir=mock_tasks)
            sess_pi = Session(fb_cfg.read(job_pi_path), rt, None, "Solve the task.")
            pi_contract = sess_pi.expected_request([sess_pi.state["messages"][0]])
            pi_body = {**pi_contract, "messages": sess_pi.state["messages"], "stream": True, "stream_options": {"include_usage": True}}
            wire_pi = sess_pi.wire(pi_body)
            assert wire_pi["status"] == 200 and wire_pi["headers"]["content-type"] == "text/event-stream"
            sse_pi = base64.b64decode(wire_pi["raw_base64"]).decode("utf-8")
            assert "All done." in sse_pi and "data: [DONE]" in sse_pi

            # 3. OpenCode harness configure() + wire() SSE response
            job_oc_path = fb_cfg.prepare_job(REPO_ROOT, tdp / "oc", "sample_case", "demo-model", "opencode", cfg, tasks_dir=mock_tasks)
            sess_oc = Session(fb_cfg.read(job_oc_path), rt, None, "Solve the task.")
            oc_opts = {"model": "demo-model", "contract": sess_oc.expected_request([sess_oc.state["messages"][0]]), "api_timeout_seconds": cfg["api_timeout_seconds"]}
            oc_env, oc_cwd = opencode_config.configure(tdp / "oc_run", tdp / "oc.sock", benchmark=oc_opts)
            assert "OPENCODE_CONFIG_CONTENT" in oc_env and oc_cwd.is_dir()
            wire_oc = sess_oc.wire({**oc_opts["contract"], "messages": sess_oc.state["messages"], "stream": True})
            assert wire_oc["status"] == 200 and "All done." in base64.b64decode(wire_oc["raw_base64"]).decode("utf-8")

            # 4. Codex bridge ModelBridge.model() first request -> Responses API SSE
            job_cx_path = fb_cfg.prepare_job(REPO_ROOT, tdp / "cx", "sample_case", "demo-model", "codex", cfg, tasks_dir=mock_tasks)
            sess_cx = Session(fb_cfg.read(job_cx_path), rt, None, "Solve the task.")
            bridge = codex_adapter.ModelBridge(sess_cx, tdp / "cx_bridge")
            (tdp / "cx_bridge").mkdir()
            tool_fn = dict(sess_cx.tools[0]["function"])
            tool_params = json.loads(json.dumps(tool_fn["parameters"]))
            tool_params["properties"]["language"].pop("default", None)
            cx_req = {
                "model": "demo-model",
                "instructions": sess_cx.state["messages"][0]["content"],
                "tools": [{"type": "function", "name": tool_fn["name"], "description": tool_fn["description"], "parameters": tool_params}],
                "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Solve the task."}]}],
            }
            cx_sse = asyncio.run(bridge.model(cx_req))
            assert "event: response.completed" in cx_sse and "All done." in cx_sse
        finally:
            api_mod.request_completion = orig_req
