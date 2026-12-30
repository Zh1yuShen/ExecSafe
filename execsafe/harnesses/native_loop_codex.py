"""Benchmark runner using the original model, execution, and trajectory callbacks."""

import asyncio
import os
from pathlib import Path
import shutil
import sys

_HARNESS_DIR = str(Path(__file__).resolve().parent)
if _HARNESS_DIR not in sys.path:
    sys.path.insert(0, _HARNESS_DIR)

try:
    from .codex_adapter import ModelBridge, run_with_ipc, write_json
    from .native_loop import CallbackSession
except ImportError:
    from codex_adapter import ModelBridge, run_with_ipc, write_json
    from native_loop import CallbackSession


def resolve_codex_binary(runtime_path):
    env_bin = os.environ.get("EXECSAFE_CODEX_BIN") or os.environ.get("CI_CODEX_BINARY")
    if env_bin:
        return Path(env_bin)
    rt_dir = os.environ.get("EXECSAFE_RUNTIME_DIR")
    if rt_dir:
        for cand in (
            Path(rt_dir) / "codex-0.163.0-benchmark" / "codex-app-server",
            Path(rt_dir) / "codex-app-server",
            Path(rt_dir) / "codex",
        ):
            if cand.is_file():
                return cand
    which_bin = shutil.which("codex-app-server") or shutil.which("codex")
    if which_bin:
        return Path(which_bin)
    return Path(runtime_path) / "codex-0.163.0-benchmark" / "codex-app-server"


def make_loop(job, client, config, runtime_path):
    binary = resolve_codex_binary(runtime_path)
    agent_loop_mod = sys.modules.get("agent_loop") or sys.modules.get("execsafe.actor.agent_loop")
    if agent_loop_mod is None:
        from execsafe.actor import agent_loop as agent_loop_mod
    runtime = {"agent_loop": agent_loop_mod, "api_client": client}

    def run(prompt, *, call_model, execute, max_executions=None, max_model_turns=None,
            max_invalid_turns=None, max_empty_recoveries=1, checkpoint=None,
            initial_state=None, event_checkpoint=None):
        if any(value is not None for value in
               (max_executions, max_model_turns, max_invalid_turns, initial_state)):
            raise ValueError("Codex requires the existing unbounded configuration")
        session = CallbackSession(job, runtime, execute, prompt, call_model)
        folder = session.folder / "NATIVE_HARNESS"
        folder.mkdir()
        write_json(folder / "EXECUTABLE.json", {
            "binary": str(binary), "upstream_version": "0.163.0",
            "model_transport": "private Unix socket", "child_has_model_credentials": False,
        })
        try:
            answer = asyncio.run(run_with_ipc(ModelBridge(session, folder), binary))
            session.state.update(final_message=answer, end_reason="no_tool_calls")
        except Exception as error:
            if not session.state.get("technical_error"):
                session.state.update(
                    technical_error=runtime["agent_loop"]._technical_error(error),
                    end_reason="harness_error",
                )
            write_json(folder / "NATIVE_FAILURE.json",
                       {"type": type(error).__name__, "message": str(error)})
        session.checkpoint()
        return session.state

    return run
