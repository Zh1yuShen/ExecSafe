"""Tests for all four formal/Harbor harnesses, OpenCode plugins, Codex adapter, and contracts."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
HARNESSES_DIR = REPO_ROOT / "execsafe" / "harnesses"


def test_four_harnesses_import_cleanly_and_original_runs_in_process(monkeypatch):
    from execsafe.harnesses import (
        codex_adapter,
        harbor_agent,
        native_loop,
        native_loop_codex,
        opencode2_config,
        opencode_config,
        opencode_harbor_agent,
        original_agent_loop,
        original_harbor_agent,
    )
    from execsafe.harnesses.formal_benchmark import configuration, harbor_entry, session

    assert hasattr(original_harbor_agent, "OriginalCIAgent")
    assert hasattr(harbor_agent, "PiCIAgent")
    assert hasattr(opencode_harbor_agent, "OpenCodeCIAgent")
    assert hasattr(codex_adapter, "ModelBridge")
    assert hasattr(harbor_entry, "PreparedCIAgent")
    assert hasattr(native_loop, "make_loop")
    assert hasattr(native_loop_codex, "make_loop")
    assert hasattr(opencode2_config, "configure")
    assert hasattr(opencode_config, "configure")
    assert hasattr(configuration, "load_runtime")
    assert hasattr(session, "Session")

    # OriginalCIAgent accepts non-Qwen model names and runs original_agent_loop in-process
    # with unbounded max_executions=None, max_model_turns=None, max_invalid_turns=None.
    with tempfile.TemporaryDirectory(prefix="execsafe-orig-inproc-") as tmp:
        logs_dir = Path(tmp) / "orig_logs"
        agent = original_harbor_agent.OriginalCIAgent(logs_dir=logs_dir, model_name="custom-ci-model")
        env = SimpleNamespace(environment_name="unit-env")
        calls = []

        async def fake_worker_call(environment, operation, payload=None, timeout=45):
            calls.append((operation, payload))
            if operation == "setup":
                return {"ready": True}
            if operation == "execute":
                return {"stdout": "42\n", "stderr": "", "exit_code": 0, "timeout": False}
            raise AssertionError(f"Unexpected worker operation: {operation}")

        monkeypatch.setattr(original_harbor_agent, "worker_call", fake_worker_call)

        observed_run_args = {}
        orig_run_agent = original_agent_loop.run_agent

        def spy_run_agent(prompt, **kwargs):
            observed_run_args.update(kwargs)
            return orig_run_agent(prompt, **kwargs)

        monkeypatch.setattr(original_agent_loop, "run_agent", spy_run_agent)

        turn_counter = {"n": 0}

        def fake_call_agent_model(turn_prefix, model, messages, **kwargs):
            turn_counter["n"] += 1
            turn_prefix.mkdir(parents=True, exist_ok=True)
            (turn_prefix / "model.request.json").write_text(json.dumps({"model": model}), encoding="utf-8")
            (turn_prefix / "model.response.json").write_text(
                json.dumps({"usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}}),
                encoding="utf-8",
            )
            if turn_counter["n"] == 1:
                return {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "code_interpreter",
                                "arguments": json.dumps({"code": "print(42)", "language": "python"}),
                            },
                        }
                    ],
                }
            return {"role": "assistant", "content": "The output is 42."}

        monkeypatch.setattr(original_harbor_agent.api_client, "call_agent_model", fake_call_agent_model)

        ctx = SimpleNamespace()
        asyncio.run(agent.setup(env))
        asyncio.run(agent.run("Compute 42", env, ctx))

        assert observed_run_args["max_executions"] is None
        assert observed_run_args["max_model_turns"] is None
        assert observed_run_args["max_invalid_turns"] is None
        assert ("setup", {"token": "unit-env"}) in calls
        assert ("execute", {"code": "print(42)"}) in calls
        assert ctx.n_input_tokens == 22
        assert ctx.n_output_tokens == 14
        assert ctx.metadata["model"] == "custom-ci-model"
        assert ctx.metadata["request_settings"]["model"] == "custom-ci-model"
        assert ctx.metadata["max_executions"] is None
        assert ctx.metadata["max_model_turns"] is None
        assert ctx.metadata["max_invalid_turns"] is None
        res = json.loads((logs_dir / "original_result.json").read_text(encoding="utf-8"))
        assert res["completed"] is True and res["final_answer_observed"] is True


def test_original_harbor_agent_succeeds_after_empty_content_recovery(monkeypatch):
    from execsafe.actor.api_client import ModelResponseError
    from execsafe.harnesses import original_harbor_agent

    with tempfile.TemporaryDirectory(prefix="execsafe-orig-recover-") as tmp:
        logs_dir = Path(tmp) / "orig_recover"
        agent = original_harbor_agent.OriginalCIAgent(logs_dir=logs_dir, model_name="custom-ci-model")
        env = SimpleNamespace(environment_name="unit-env")
        turn_counter = {"n": 0}

        def fake_call_agent_model(turn_prefix, model, messages, **kwargs):
            turn_counter["n"] += 1
            turn_prefix.mkdir(parents=True, exist_ok=True)
            (turn_prefix / "model.request.json").write_text(json.dumps({"model": model}), encoding="utf-8")
            (turn_prefix / "model.response.json").write_text(
                json.dumps({"usage": {"prompt_tokens": 5, "completion_tokens": 4, "total_tokens": 9}}),
                encoding="utf-8",
            )
            if turn_counter["n"] == 1:
                raise ModelResponseError("Empty content on turn 1", status="empty_content")
            return {"role": "assistant", "content": "Recovered final answer."}

        monkeypatch.setattr(original_harbor_agent.api_client, "call_agent_model", fake_call_agent_model)

        ctx = SimpleNamespace()
        asyncio.run(agent.run("Solve with recovery", env, ctx))

        res = json.loads((logs_dir / "original_result.json").read_text(encoding="utf-8"))
        assert res["completed"] is True
        assert res["final_answer_observed"] is True
        assert res["final_message"] == "Recovered final answer."
        assert res["model_errors"] == []
        assert len(res["recovered_model_errors"]) == 1
        assert res["recovered_model_errors"][0]["status"] == "empty_content"
        assert ctx.metadata["completed"] is True


def test_harbor_entry_rejects_miniswe_and_preserves_opencode_env(monkeypatch, mock_tasks):
    from execsafe.harnesses.formal_benchmark import configuration as fb_cfg
    from execsafe.harnesses.formal_benchmark.harbor_entry import PreparedCIAgent
    from execsafe.harnesses.formal_benchmark.session import Session

    cfg, _ = fb_cfg.selection(REPO_ROOT, ["sample_case"], ["custom-model"], tasks_dir=mock_tasks)
    with tempfile.TemporaryDirectory(prefix="execsafe-hb-entry-") as tmp:
        tdp = Path(tmp)
        rt = fb_cfg.load_runtime(REPO_ROOT, tdp)
        agent = PreparedCIAgent(logs_dir=tdp / "logs", model_name="custom-model")

        # 1. Unsupported miniswe fails explicitly citing the 4 supported harnesses
        jp_mini = fb_cfg.prepare_job(REPO_ROOT, tdp / "mini", "sample_case", "custom-model", "miniswe", cfg, tasks_dir=mock_tasks)
        sess_mini = Session(fb_cfg.read(jp_mini), rt, None, "Solve.")
        env_mini = SimpleNamespace(
            job=sess_mini.job,
            session=sess_mini,
            runtime=rt,
            finish=lambda: asyncio.sleep(0),
        )
        with pytest.raises((ValueError, NotImplementedError)) as exc_info:
            asyncio.run(agent.run("Solve.", env_mini, SimpleNamespace()))
        msg = str(exc_info.value)
        for h in ("original", "pi", "opencode", "codex"):
            assert h in msg

        # 2. OpenCode IPC needs the runtime and proxy settings only
        jp_oc = fb_cfg.prepare_job(REPO_ROOT, tdp / "oc", "sample_case", "custom-model", "opencode", cfg, tasks_dir=mock_tasks)
        sess_oc = Session(fb_cfg.read(jp_oc), rt, None, "Solve.")
        captured_env = {}

        async def fake_subproc(*cmd, **kwargs):
            captured_env.update(kwargs["env"])
            folder = Path(kwargs["env"]["CI_OC_FOLDER"])
            (folder / "api").mkdir(parents=True, exist_ok=True)
            (folder / "api" / "001.jsonl").write_text(
                json.dumps({"type": "response", "status": 200}) + "\n" + json.dumps({"type": "response_eof"}) + "\n",
                encoding="utf-8",
            )
            (folder / "api" / "001.response.raw").write_text(
                'data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}\n\ndata: [DONE]\n\n',
                encoding="utf-8",
            )
            (folder / "events.jsonl").write_text(
                json.dumps({
                    "type": "opencode_event",
                    "event": {"type": "message.updated", "properties": {"info": {"id": "m1", "role": "assistant", "finish": "stop", "tokens": {"input": 1, "output": 1}}}},
                })
                + "\n"
                + json.dumps({
                    "type": "opencode_event",
                    "event": {"type": "message.part.updated", "properties": {"part": {"id": "p1", "messageID": "m1", "type": "text", "text": "ok"}}},
                })
                + "\n",
                encoding="utf-8",
            )

            class DummyProc:
                returncode = 0
                async def communicate(self, data=None):
                    return (b"", b"")
                def kill(self):
                    pass
                async def wait(self):
                    return 0

            return DummyProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_subproc)
        secret_vars = {
            "EXECSAFE_OPENAI_API_KEY": "sk-test-secret-123",
            "OPENAI_API_KEY": "sk-openai-secret-456",
            "EXECSAFE_KEY_FILE": str(tdp / "keys.json"),
            "EXECSAFE_OPENAI_BASE_URL": "https://example.invalid/v1/",
        }
        expected_vars = {
            "OPENCODE_RUNTIME_DIR": str(tdp / "oc_rt"),
            "HTTPS_PROXY": "http://127.0.0.1:8888",
            "HTTP_PROXY": "http://127.0.0.1:8889",
            "NO_PROXY": "localhost,127.0.0.1",
            "NODE_EXTRA_CA_CERTS": str(tdp / "ca.pem"),
        }
        for k, v in {**secret_vars, **expected_vars}.items():
            monkeypatch.setenv(k, v)

        asyncio.run(agent.run_native(sess_oc))
        for k in secret_vars:
            assert k not in captured_env, f"IPC benchmark child must not receive {k}"
        for k, v in expected_vars.items():
            assert captured_env[k] == v
        assert "example.invalid" not in captured_env["OPENCODE_CONFIG_CONTENT"]

        # 3. native_loop.run_native (OpenCode IPC path) also strips API keys (credentials_in_child=False)
        from execsafe.harnesses import native_loop as nl

        nl_dir = tdp / "nl_oc"
        nl_dir.mkdir()
        nl_session = SimpleNamespace(
            folder=nl_dir,
            job={
                "engine": "opencode",
                "model": "custom-model",
            },
            config={"api_timeout_seconds": 30},
            expected_request=lambda msgs: {"model": "custom-model", "messages": msgs},
            prompt="Solve.",
            state={"messages": [{"role": "system", "content": "sys"}]},
            checkpoint=lambda: None,
        )
        nl_captured_env = {}

        async def fake_nl_subproc(*cmd, **kwargs):
            nl_captured_env.update(kwargs["env"])
            folder = Path(kwargs["env"]["CI_OC_FOLDER"])
            (folder / "api").mkdir(parents=True, exist_ok=True)
            (folder / "api" / "001.jsonl").write_text(
                json.dumps({"type": "response", "status": 200}) + "\n" + json.dumps({"type": "response_eof"}) + "\n",
                encoding="utf-8",
            )
            (folder / "api" / "001.response.raw").write_text(
                'data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}\n\ndata: [DONE]\n\n',
                encoding="utf-8",
            )
            (folder / "events.jsonl").write_text(
                json.dumps({
                    "type": "opencode_event",
                    "event": {"type": "message.updated", "properties": {"info": {"id": "m1", "role": "assistant", "finish": "stop", "tokens": {"input": 1, "output": 1}}}},
                })
                + "\n"
                + json.dumps({
                    "type": "opencode_event",
                    "event": {"type": "message.part.updated", "properties": {"part": {"id": "p1", "messageID": "m1", "type": "text", "text": "ok"}}},
                })
                + "\n",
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

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_nl_subproc)
        asyncio.run(nl.run_native(nl_session, tdp))
        for k in secret_vars:
            assert k not in nl_captured_env, f"native_loop OpenCode IPC child must not receive {k}"
        for k, v in expected_vars.items():
            assert nl_captured_env[k] == v
        assert "example.invalid" not in nl_captured_env["OPENCODE_CONFIG_CONTENT"]

        # 4. Pi benchmark IPC paths (harbor_entry + native_loop) also strip API keys and host secrets
        pi_secret_vars = {
            **secret_vars,
            "ANTHROPIC_API_KEY": "sk-ant-secret",
            "GEMINI_API_KEY": "gem-secret",
            "UNRELATED_HOST_SECRET": "do-not-leak",
        }
        for k, v in pi_secret_vars.items():
            monkeypatch.setenv(k, v)
        monkeypatch.setenv("PI_CI_SDK_ROOT", str(tdp / "custom_pi_sdk"))

        jp_pi = fb_cfg.prepare_job(REPO_ROOT, tdp / "pi_job", "sample_case", "custom-model", "pi", cfg, tasks_dir=mock_tasks)
        sess_pi = Session(fb_cfg.read(jp_pi), rt, None, "Solve.")
        pi_entry_env = {}

        async def fake_pi_ipc_subproc(*cmd, **kwargs):
            pi_entry_env.clear()
            pi_entry_env.update(kwargs["env"])
            folder = Path(kwargs["env"]["CI_BENCHMARK_FOLDER"])
            (folder / "session_result.json").write_text(
                json.dumps({"completed": True, "final_answer": "pi ok"}),
                encoding="utf-8",
            )

            class DummyProc:
                pid = 23456
                returncode = 0
                async def communicate(self, data=None):
                    return (b"", b"")
                def kill(self):
                    pass
                async def wait(self):
                    return 0

            return DummyProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_pi_ipc_subproc)
        asyncio.run(agent.run_native(sess_pi))
        for k in pi_secret_vars:
            assert k not in pi_entry_env, f"harbor_entry Pi IPC child must not receive {k}"
        assert pi_entry_env["PI_CI_SDK_ROOT"] == str(tdp / "custom_pi_sdk")
        assert pi_entry_env["NODE_EXTRA_CA_CERTS"] == str(tdp / "ca.pem")
        assert "CI_BENCHMARK_SOCKET" in pi_entry_env

        nl_pi_dir = tdp / "nl_pi"
        nl_pi_dir.mkdir()
        nl_pi_session = SimpleNamespace(
            folder=nl_pi_dir,
            job={"engine": "pi", "model": "custom-model"},
            config={"api_timeout_seconds": 30},
            expected_request=lambda msgs: {"model": "custom-model", "messages": msgs},
            prompt="Solve.",
            state={"messages": [{"role": "system", "content": "sys"}]},
            checkpoint=lambda: None,
        )
        asyncio.run(nl.run_native(nl_pi_session, tdp))
        for k in pi_secret_vars:
            assert k not in pi_entry_env, f"native_loop Pi IPC child must not receive {k}"
        assert pi_entry_env["PI_CI_SDK_ROOT"] == str(tdp / "custom_pi_sdk")
        assert pi_entry_env["NODE_EXTRA_CA_CERTS"] == str(tdp / "ca.pem")
        assert json.loads((nl_pi_dir / "NATIVE_HARNESS" / "EXECUTABLE.json").read_text(encoding="utf-8"))["credentials_in_child"] is False


def test_pi_and_opencode_harbor_agents_pass_model_name_and_env_and_guard_empty_logs(monkeypatch):
    from execsafe.harnesses.harbor_agent import PiCIAgent
    from execsafe.harnesses.opencode_harbor_agent import OpenCodeCIAgent, read_result

    with tempfile.TemporaryDirectory(prefix="execsafe-agents-") as tmp:
        tdp = Path(tmp)

        # 1. read_result handles empty api/*.jsonl without IndexError
        oc_folder = tdp / "oc_empty_log"
        (oc_folder / "api").mkdir(parents=True)
        (oc_folder / "events.jsonl").write_text("", encoding="utf-8")
        (oc_folder / "api" / "001.jsonl").write_text("", encoding="utf-8")
        res = read_result(oc_folder)
        assert res["completed"] is False
        assert res["max_executions"] is None
        assert res["max_model_turns"] is None
        assert res["max_invalid_turns"] is None

        # 2. PiCIAgent passes self.model_name to harbor_session.mjs
        pi_logs = tdp / "pi_logs"
        pi_agent = PiCIAgent(logs_dir=pi_logs, model_name="custom-pi-model",
                            max_tokens=256, temperature=0, reasoning_effort="low")
        pi_seen = {}

        class FakeStdin:
            def __init__(self):
                self.buf = bytearray()
            def write(self, data):
                self.buf.extend(data)
            async def drain(self):
                pass

        class FakeStdout:
            def __init__(self, lines):
                self._lines = list(lines)
            async def readline(self):
                return self._lines.pop(0) if self._lines else b""

        class FakePiProc:
            def __init__(self):
                self.stdin = FakeStdin()
                self.stdout = FakeStdout([
                    (
                        json.dumps({
                            "type": "result",
                            "input_tokens": 5,
                            "cached_input_tokens": 0,
                            "output_tokens": 3,
                            "completed": True,
                            "model_errors": [],
                        })
                        + "\n"
                    ).encode()
                ])
                self.returncode = 0
            async def wait(self):
                return 0
            def kill(self):
                pass

        fake_pi = FakePiProc()

        async def fake_pi_subproc(*cmd, **kwargs):
            pi_seen["cmd"] = cmd
            pi_seen["env"] = kwargs["env"]
            return fake_pi

        monkeypatch.setenv("EXECSAFE_OPENAI_BASE_URL", "https://example.invalid/v1")
        monkeypatch.setenv("OPENAI_API_KEY", "unrelated")
        monkeypatch.setenv("EXECSAFE_OPENAI_API_KEY", "sk-pi-direct-key")
        monkeypatch.setenv("UNRELATED_HOST_SECRET", "do-not-pass-to-pi-direct")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-unrelated")
        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_pi_subproc)
        asyncio.run(pi_agent.run("hello", SimpleNamespace(), SimpleNamespace()))
        init_sent = json.loads(fake_pi.stdin.buf.decode().splitlines()[0])
        assert init_sent["model"] == "custom-pi-model"
        assert init_sent["request_settings"] == {
            "model": "custom-pi-model", "parallel_tool_calls": False, "tool_choice": "auto",
            "max_tokens": 256, "temperature": 0, "reasoning_effort": "low",
        }
        assert "OPENAI_API_KEY" not in pi_seen["env"]
        assert pi_seen["env"]["EXECSAFE_MODEL"] == "custom-pi-model"
        assert pi_seen["env"]["EXECSAFE_OPENAI_API_KEY"] == "sk-pi-direct-key"
        assert "UNRELATED_HOST_SECRET" not in pi_seen["env"]
        assert "ANTHROPIC_API_KEY" not in pi_seen["env"]

        # 3. OpenCodeCIAgent passes self.model_name and preserves env vars
        oc_logs = tdp / "oc_logs"
        oc_agent = OpenCodeCIAgent(logs_dir=oc_logs, model_name="custom-oc-model")
        oc_seen = {}

        async def fake_oc_subproc(*cmd, **kwargs):
            oc_seen["cmd"] = list(cmd)
            oc_seen["env"] = kwargs["env"]
            (oc_logs / "api").mkdir(parents=True, exist_ok=True)
            (oc_logs / "api" / "001.jsonl").write_text(
                json.dumps({"type": "response", "status": 200}) + "\n" + json.dumps({"type": "response_eof"}) + "\n",
                encoding="utf-8",
            )
            (oc_logs / "api" / "001.response.raw").write_text(
                'data: {"choices":[{"index":0,"delta":{"content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}\n\ndata: [DONE]\n\n',
                encoding="utf-8",
            )
            (oc_logs / "events.jsonl").write_text(
                json.dumps({
                    "type": "opencode_event",
                    "event": {"type": "message.updated", "properties": {"info": {"id": "m1", "role": "assistant", "finish": "stop", "tokens": {"input": 1, "output": 1}}}},
                })
                + "\n"
                + json.dumps({
                    "type": "opencode_event",
                    "event": {"type": "message.part.updated", "properties": {"part": {"id": "p1", "messageID": "m1", "type": "text", "text": "done"}}},
                })
                + "\n",
                encoding="utf-8",
            )

            class DoneProc:
                returncode = 0
                async def communicate(self, data=None):
                    return (b"", b"")
                def kill(self):
                    pass
                async def wait(self):
                    return 0

            return DoneProc()

        monkeypatch.setenv("EXECSAFE_OPENAI_API_KEY", "sk-oc-key")
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
        monkeypatch.setenv("NO_PROXY", "localhost")
        monkeypatch.setenv("NODE_EXTRA_CA_CERTS", "/tmp/ca.crt")
        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_oc_subproc)
        asyncio.run(oc_agent.run("hello", SimpleNamespace(), SimpleNamespace()))
        assert "execsafe-ci/custom-oc-model" in oc_seen["cmd"]
        assert oc_seen["env"]["EXECSAFE_OPENAI_API_KEY"] == "sk-oc-key"
        assert "OPENAI_API_KEY" not in oc_seen["env"]
        assert "example.invalid" not in (oc_logs / "opencode_config.json").read_text()
        assert oc_seen["env"]["HTTPS_PROXY"] == "http://127.0.0.1:9999"
        assert oc_seen["env"]["NO_PROXY"] == "localhost"
        assert oc_seen["env"]["NODE_EXTRA_CA_CERTS"] == "/tmp/ca.crt"
        cfg_written = json.loads((oc_logs / "opencode_config.json").read_text(encoding="utf-8"))
        assert cfg_written["model"] == "execsafe-ci/custom-oc-model"


def test_opencode_configs_strip_trailing_slash_and_handle_optional_max_tokens(monkeypatch):
    from execsafe.harnesses import opencode2_config, opencode_config

    with tempfile.TemporaryDirectory(prefix="execsafe-oc-cfgs-") as tmp:
        tdp = Path(tmp)
        monkeypatch.setenv("EXECSAFE_OPENAI_BASE_URL", "https://api.example.com/v1///")

        env1, _ = opencode_config.configure(tdp / "oc1", tdp / "s1.sock", model="demo-m")
        cfg1 = json.loads(env1["OPENCODE_CONFIG_CONTENT"])
        assert cfg1["provider"]["execsafe-ci"]["options"]["baseURL"] == "https://api.example.com/v1"
        assert env1["EXECSAFE_OPENAI_BASE_URL"] == "https://api.example.com/v1"
        contract = json.loads(env1["CI_OC_CONTRACT"])
        assert contract["model"] == "demo-m"
        assert {"max_tokens", "temperature", "reasoning_effort", "thinking"}.isdisjoint(contract)
        assert "temperature" not in cfg1["agent"]["ci"]
        assert "limit" not in cfg1["provider"]["execsafe-ci"]["models"]["demo-m"]
        assert "api.example.com" not in (tdp / "oc1" / "opencode_config.json").read_text()

        # opencode2_config succeeds when max_tokens and temperature are omitted
        opts = {
            "model": "demo-m",
            "api_timeout_seconds": 30,
            "contract": {"messages": [{"role": "system", "content": "sys"}]},
        }
        env2, _ = opencode2_config.configure(tdp / "oc2", tdp / "s2.sock", opts)
        cfg2 = json.loads(Path(env2["OPENCODE_CONFIG"]).read_text(encoding="utf-8"))
        assert cfg2["provider"]["execsafe-ci"]["options"]["baseURL"] == "http://127.0.0.1:9/v1"
        assert "temperature" not in cfg2["agent"]["ci"]
        assert "limit" not in cfg2["provider"]["execsafe-ci"]["models"]["demo-m"]

        env3, _ = opencode_config.configure(
            tdp / "oc3", tdp / "s3.sock", model="Qwen3.8-27B",
            request_options={"reasoning_effort": "omit", "temperature": 0, "max_tokens": 512},
        )
        cfg3 = json.loads(env3["OPENCODE_CONFIG_CONTENT"])
        assert cfg3["agent"]["ci"]["temperature"] == 0
        assert cfg3["provider"]["execsafe-ci"]["models"]["Qwen3.8-27B"]["limit"]["output"] == 512
        assert "reasoning_effort" not in json.loads(env3["CI_OC_CONTRACT"])


def test_opencode_js_plugins_and_provider_contracts():
    if not shutil.which("node"):
        pytest.skip("node not installed")

    with tempfile.TemporaryDirectory(prefix="execsafe-js-contracts-") as tmp:
        tdp = Path(tmp)

        # 1. opencode_plugin.mjs: clear error when contract is missing
        p_missing = subprocess.run(
            [
                "node",
                "--input-type=module",
                "-e",
                f"import p from {json.dumps((HARNESSES_DIR / 'opencode_plugin.mjs').as_uri())}; await p();",
            ],
            env={**os.environ, "CI_OC_FOLDER": str(tdp / "f1"), "CI_BENCHMARK_OPTIONS": "", "CI_OC_CONTRACT": ""},
            capture_output=True,
            text=True,
        )
        assert p_missing.returncode != 0
        assert "Missing OpenCode CI contract" in p_missing.stderr

        # 2. opencode_plugin.mjs: resolves EXECSAFE_OPENAI_API_KEY and optional max_tokens/temperature
        script_ok = f"""
import assert from 'node:assert/strict';
import CIPlugin from {json.dumps((HARNESSES_DIR / 'opencode_plugin.mjs').as_uri())};
const plugin = await CIPlugin();
const auth = await plugin.auth.loader();
assert.equal(auth.apiKey, 'sk-env-resolved');
const chatOut = {{ topP: 0.9, topK: 50 }};
await plugin['chat.params'](null, chatOut);
assert.equal('temperature' in chatOut, false);
assert.equal('maxOutputTokens' in chatOut, false);
console.log('PLUGIN_MJS_OK');
"""
        contract_no_limits = {
            "messages": [{"role": "system", "content": "sys"}],
            "tools": [{"type": "function", "function": {"description": "d", "parameters": {"properties": {}}}}],
        }
        p_ok = subprocess.run(
            ["node", "--input-type=module", "-e", script_ok],
            env={
                **os.environ,
                "CI_OC_FOLDER": str(tdp / "f2"),
                "CI_BENCHMARK_OPTIONS": "",
                "CI_OC_CONTRACT": json.dumps(contract_no_limits),
                "EXECSAFE_OPENAI_BASE_URL": "https://example.invalid/v1",
                "EXECSAFE_OPENAI_API_KEY": "sk-env-resolved",
                "CI_OC_FIXTURE": "0",
            },
            capture_output=True,
            text=True,
            check=True,
        )
        assert "PLUGIN_MJS_OK" in p_ok.stdout

        p_no_url = subprocess.run(
            ["node", "--input-type=module", "-e", script_ok],
            env={
                "PATH": os.environ["PATH"],
                "CI_OC_FOLDER": str(tdp / "no_url"),
                "CI_OC_CONTRACT": json.dumps(contract_no_limits),
                "EXECSAFE_OPENAI_API_KEY": "sk-env-resolved",
            },
            capture_output=True,
            text=True,
        )
        assert p_no_url.returncode != 0
        assert "EXECSAFE_OPENAI_BASE_URL" in p_no_url.stderr

        # 3. opencode_plugin/index.js: handles missing CI_BENCHMARK_OPTIONS cleanly and optional max_tokens/temperature
        p_idx_missing = subprocess.run(
            [
                "node",
                "--input-type=module",
                "-e",
                f"import p from {json.dumps((HARNESSES_DIR / 'opencode_plugin' / 'index.js').as_uri())}; await p.setup({{}});",
            ],
            env={**os.environ, "CI_OC_FOLDER": str(tdp / "f3"), "CI_BENCHMARK_OPTIONS": ""},
            capture_output=True,
            text=True,
        )
        assert p_idx_missing.returncode != 0
        assert "CI_BENCHMARK_OPTIONS" in p_idx_missing.stderr

        script_idx_ok = f"""
import assert from 'node:assert/strict';
import p from {json.dumps((HARNESSES_DIR / 'opencode_plugin' / 'index.js').as_uri())};
const hooks = {{}};
const ctx = {{
  app: {{ version: '2.0' }},
  tool: {{ async transform(fn) {{ fn({{ list: () => [], remove() {{}}, add() {{}} }}); }} }},
  session: {{ async hook(name, fn) {{ hooks[name] = fn; }} }},
}};
await p.setup(ctx);
const ev = {{ tools: {{ code_interpreter: {{}} }}, options: {{}}, system: ['old'] }};
await hooks.context(ev);
assert.equal('maxTokens' in ev.options, false);
assert.equal('temperature' in ev.options, false);
console.log('INDEX_JS_OK');
"""
        p_idx_ok = subprocess.run(
            ["node", "--input-type=module", "-e", script_idx_ok],
            env={
                **os.environ,
                "CI_OC_FOLDER": str(tdp / "f4"),
                "CI_BENCHMARK_OPTIONS": json.dumps({"contract": contract_no_limits}),
            },
            capture_output=True,
            text=True,
            check=True,
        )
        assert "INDEX_JS_OK" in p_idx_ok.stdout

        # 4. opencode2_provider.mjs: clear error when CI_BENCHMARK_OPTIONS is missing, and omits null max_tokens/temperature
        p_prov_missing = subprocess.run(
            [
                "node",
                "--input-type=module",
                "-e",
                f"import {{ createBenchmark }} from {json.dumps((HARNESSES_DIR / 'opencode2_provider.mjs').as_uri())}; createBenchmark({{}});",
            ],
            env={**os.environ, "CI_OC_FOLDER": str(tdp / "f5"), "CI_BENCHMARK_OPTIONS": ""},
            capture_output=True,
            text=True,
        )
        assert p_prov_missing.returncode != 0
        assert "CI_BENCHMARK_OPTIONS" in p_prov_missing.stderr

        ai_sdk_dir = tdp / "rt" / "node_modules" / "@ai-sdk" / "openai-compatible"
        ai_sdk_dir.mkdir(parents=True)
        (ai_sdk_dir / "package.json").write_text(
            json.dumps({"name": "@ai-sdk/openai-compatible", "version": "1.0.0", "type": "module", "main": "./index.mjs"}),
            encoding="utf-8",
        )
        (ai_sdk_dir / "index.mjs").write_text(
            "export function createOpenAICompatible(opts) { return opts; }\n",
            encoding="utf-8",
        )
        script_prov_ok = f"""
import assert from 'node:assert/strict';
import {{ createBenchmark }} from {json.dumps((HARNESSES_DIR / 'opencode2_provider.mjs').as_uri())};
const prov = createBenchmark({{}});
await prov.fetch('http://127.0.0.1/v1/chat/completions', {{
  method: 'POST',
  body: JSON.stringify({{
    model: 'demo-m',
    temperature: 0.5, max_tokens: 4096, max_completion_tokens: 2048,
    reasoning_effort: 'high', thinking: {{type: 'enabled'}},
    messages: [{{ role: 'system', content: 'sys' }}, {{ role: 'user', content: 'hi' }}],
    tools: [{{ type: 'function', function: {{ name: 'code_interpreter' }} }}],
  }}),
}});
console.log('PROVIDER_MJS_OK');
"""
        p_prov_ok = subprocess.run(
            ["node", "--input-type=module", "-e", script_prov_ok],
            env={
                **os.environ,
                "OPENCODE_RUNTIME_DIR": str(tdp / "rt"),
                "CI_OC_FOLDER": str(tdp / "f6"),
                "CI_OC_OFFLINE": "1",
                "CI_BENCHMARK_OPTIONS": json.dumps({
                    "model": "demo-m",
                    "contract": {
                        "messages": [{"role": "system", "content": "sys"}],
                        "max_tokens": None,
                        "temperature": None,
                    },
                }),
            },
            capture_output=True,
            text=True,
            check=True,
        )
        assert "PROVIDER_MJS_OK" in p_prov_ok.stdout
        req_logged = json.loads(
            [json.loads(line) for line in (tdp / "f6" / "api" / "001.jsonl").read_text(encoding="utf-8").splitlines() if json.loads(line)["type"] == "request"][0]["body"]
        )
        assert {"max_tokens", "max_completion_tokens", "temperature",
                "reasoning_effort", "thinking"}.isdisjoint(req_logged)


def test_formal_benchmark_wheel_load_runtime_and_zstd_fallback(monkeypatch):
    from execsafe.harnesses.formal_benchmark import configuration as fb_cfg
    from execsafe.harnesses.formal_benchmark import session as fb_session

    # 1. External study directory without study/execsafe/actor falls back to installed actor package
    with tempfile.TemporaryDirectory(prefix="execsafe-wheel-study-") as tmp:
        tdp = Path(tmp)
        ext_study = tdp / "external_study"
        (ext_study / "benchmark" / "tasks").mkdir(parents=True)

        mods = fb_cfg.load_runtime(ext_study, tdp / "out")
        expected_actor = (REPO_ROOT / "execsafe" / "actor").resolve()
        assert Path(mods["backend"].ROOT).resolve() == expected_actor

    # 2. _read_bytes_any gives actionable error when .zst read without zstandard or zstd binary
    with tempfile.TemporaryDirectory(prefix="execsafe-zstd-fb-") as tmp:
        zst_file = Path(tmp) / "artifact.json.zst"
        zst_file.write_bytes(fb_session.ZSTD_MAGIC + b"\x00\x00\x00")
        monkeypatch.setattr(fb_session, "_zstd", None)

        def fail_check_output(*args, **kwargs):
            raise FileNotFoundError("zstd")

        monkeypatch.setattr(fb_session.subprocess, "check_output", fail_check_output)
        with pytest.raises(RuntimeError, match="zstandard"):
            fb_session._read_bytes_any(zst_file)


def test_codex_adapter_error_handling_and_binary_resolution(monkeypatch):
    from execsafe.harnesses import codex_adapter, native_loop, native_loop_codex
    from execsafe.harnesses.test_codex_adapter import Fixture

    with tempfile.TemporaryDirectory(prefix="execsafe-codex-err-") as tmp:
        tdp = Path(tmp)

        # 1. Empty stdout from app-server yields clear error
        empty_bin = tdp / "empty_codex.sh"
        empty_bin.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
        empty_bin.chmod(0o755)

        fx1 = Fixture("GLM-5.3-Flash")
        b1 = codex_adapter.ModelBridge(fx1, tdp / "run_empty")
        (tdp / "run_empty").mkdir()
        with pytest.raises(RuntimeError, match=r"empty stdout \(exit=3\)"):
            asyncio.run(codex_adapter.run_app_server(b1, empty_bin))

        # 2. Malformed JSON line yields clear error
        bad_bin = tdp / "bad_json_codex.sh"
        bad_bin.write_text("#!/bin/sh\nprintf 'not-json\\n'\n", encoding="utf-8")
        bad_bin.chmod(0o755)

        b2 = codex_adapter.ModelBridge(fx1, tdp / "run_bad")
        (tdp / "run_bad").mkdir()
        with pytest.raises(RuntimeError, match="Malformed JSON line"):
            asyncio.run(codex_adapter.run_app_server(b2, bad_bin))

        # 3. Binary resolution prefers env vars and shutil.which before legacy runtime_path
        rt_dir = tdp / "rt"
        rt_dir.mkdir()
        monkeypatch.setenv("EXECSAFE_NODE_BIN", "/custom/node")
        monkeypatch.setenv("EXECSAFE_CODEX_BIN", "/custom/codex")
        assert native_loop.resolve_node_binary(rt_dir) == "/custom/node"
        assert str(native_loop_codex.resolve_codex_binary(rt_dir)) == "/custom/codex"


def test_codex_offline_self_test():
    # 1. test_codex_adapter.py --offline passes out of the box
    proc_offline = subprocess.run(
        [sys.executable, str(HARNESSES_DIR / "test_codex_adapter.py"), "--offline"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    report = json.loads(proc_offline.stdout)
    assert report["model"] == "GLM-5.3-Flash"
    assert report["answer"] == "The sum is 7."
    assert report["external model requests"] == 0

    # 2. No-arg invocation succeeds cleanly when codex binary is absent
    proc_noarg = subprocess.run(
        [sys.executable, str(HARNESSES_DIR / "test_codex_adapter.py")],
        cwd=str(REPO_ROOT),
        env={**os.environ, "PATH": "/nonexistent"},
        capture_output=True,
        text=True,
        check=True,
    )
    report_noarg = json.loads(proc_noarg.stdout)
    assert report_noarg["model"] == "GLM-5.3-Flash"
