"""Exercise one Codex tool round trip without credentials or a real model."""

import asyncio
from concurrent.futures import TimeoutError
import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import sys
import tempfile
from threading import Thread

_HARNESS_DIR = str(Path(__file__).resolve().parent)
if _HARNESS_DIR not in sys.path:
    sys.path.insert(0, _HARNESS_DIR)
try:
    from .codex_adapter import ModelBridge, run_app_server, run_with_ipc, write_json
except ImportError:
    from codex_adapter import ModelBridge, run_app_server, run_with_ipc, write_json


def _load_baseline():
    baseline_path = Path(__file__).with_name("BASELINE_MODEL_SETTINGS.json")
    if baseline_path.is_file():
        return json.loads(baseline_path.read_text(encoding="utf-8"))
    default_tools = [{
        "type": "function",
        "function": {
            "name": "code_interpreter",
            "description": "Execute Python code in a sandboxed environment.",
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string"},
                    "language": {"type": "string", "enum": ["python"], "default": "python"},
                },
                "required": ["code"],
            },
        },
    }]
    return {
        "GLM-5.3-Flash": {
            "source": "default_offline_fixture",
            "body": {"model": "GLM-5.3-Flash", "tools": default_tools, "parallel_tool_calls": False},
        }
    }


BASELINE = _load_baseline()


class Fixture:
    prompt = "Use the Python tool to add 3 and 4. Report the sum."
    system = "You are a Python code interpreter."
    def __init__(self, model):
        self.job = {"model": model}
        self.config = {"api_timeout_seconds": 30}
        self.contract = BASELINE[model]["body"]
        self.actions = {"call_fixture_1": ("print(3 + 4)", "7\n")}
        if model == "GLM-5.3-Flash":
            # Flash has previously returned more than one call in the same model turn.
            self.actions["call_fixture_2"] = ("print(1 + 1)", "2\n")
        self.state = {"model_turns": 0, "messages": [
            {"role": "system", "content": self.system}, {"role": "user", "content": self.prompt}]}
        self.tools = self.contract["tools"]
        self.executions = []
        self.requests = []

    def expected_request(self, messages):
        return dict(self.contract, messages=messages)

    def call(self, *, messages, tools):
        assert tools == self.tools
        self.requests.append(self.expected_request(messages))
        self.state["model_turns"] += 1
        if self.state["model_turns"] == 1:
            assert messages == self.state["messages"]
            return {"role": "assistant", "content": "Let me calculate.",
                    "reasoning_content": "Use the Python tool.",
                    "tool_calls": [{"id": call_id, "type": "function",
                        "function": {"name": "code_interpreter",
                            "arguments": json.dumps({"code": code, "language": "python"})}}
                        for call_id, (code, _) in self.actions.items()]}
        assert messages[2]["reasoning_content"] == "Use the Python tool."
        assert len(messages[3:]) == len(self.actions)
        for message in messages[3:]:
            _, expected = self.actions[message["tool_call_id"]]
            assert message["role"] == "tool"
            assert json.loads(message["content"]) == self.outcome(expected)
        return {"role": "assistant", "content": "The sum is 7."}

    @staticmethod
    def outcome(stdout):
        return {"stdout": stdout, "stderr": "", "exit_code": 0, "timeout": False}

    def execute(self, code, *, tool_call_id):
        expected, stdout = self.actions[tool_call_id]
        assert code == expected
        self.executions.append(tool_call_id)
        return self.outcome(stdout)


async def run_with_local_fixture(bridge, binary):
    loop = asyncio.get_running_loop()
    errors = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            try:
                assert self.path == "/v1/responses"
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                future = asyncio.run_coroutine_threadsafe(bridge.model(body), loop)
                reply = future.result(timeout=10).encode()
                status, content_type = 200, "text/event-stream"
            except (ValueError, KeyError, AssertionError, TimeoutError) as error:
                errors.append(error)
                reply = json.dumps({"error": {"message": str(error)}}).encode()
                status, content_type = 400, "application/json"
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            answer = await asyncio.wait_for(run_app_server(bridge, binary,
                base_url=f"http://127.0.0.1:{server.server_port}/v1"), timeout=20)
        finally:
            await asyncio.to_thread(server.shutdown)
            thread.join()
    assert not errors, errors
    return answer


async def run_offline_self_test(output, model):
    output.mkdir(parents=True, exist_ok=True)
    fixture = Fixture(model)
    bridge = ModelBridge(fixture, output)
    tool_decl = copy.deepcopy(fixture.tools[0]["function"])
    tool_decl["parameters"]["properties"]["language"].pop("default", None)
    tool_decl["type"] = "function"
    sse1 = await bridge.model(
        {
            "model": model,
            "instructions": fixture.system,
            "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": fixture.prompt}]}],
            "tools": [tool_decl],
        }
    )
    events1 = [json.loads(line[5:]) for line in sse1.splitlines() if line.startswith("data:")]
    fcs = [
        e["item"]
        for e in events1
        if e.get("type") == "response.output_item.done" and e["item"].get("type") == "function_call"
    ]
    assert len(fcs) == len(fixture.actions)
    next_input = [
        {"type": "message", "role": "user", "content": [{"type": "input_text", "text": fixture.prompt}]},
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
            "model": model,
            "instructions": fixture.system,
            "input": next_input,
            "tools": [tool_decl],
        }
    )
    events2 = [json.loads(line[5:]) for line in sse2.splitlines() if line.startswith("data:")]
    msg2 = next(
        e["item"]
        for e in events2
        if e.get("type") == "response.output_item.done" and e["item"].get("type") == "message"
    )
    answer = msg2["content"][0]["text"]
    assert fixture.state["model_turns"] == 2
    assert sorted(fixture.executions) == sorted(fixture.actions)
    assert answer == "The sum is 7."
    for request in fixture.requests:
        assert {k: v for k, v in request.items() if k != "messages"} == fixture.contract
    report = {
        "model": model,
        "original_settings_source": BASELINE[model]["source"],
        "transport": "offline ModelBridge self-test",
        "Codex tool calls": len(fixture.executions),
        "fixture model requests": len(fixture.requests),
        "external model requests": 0,
        "answer": answer,
        "same full tool schema": True,
        "same initial prompts": True,
        "same reasoning and tool return on next turn": True,
    }
    write_json(output / "OFFLINE_ROUND_TRIP.json", report)
    print(json.dumps(report, indent=2))
    return report


async def run_fixture(output, binary, model, ipc):
    output.mkdir(parents=True, exist_ok=False)
    fixture = Fixture(model)
    bridge = ModelBridge(fixture, output)
    if ipc:
        answer = await asyncio.wait_for(run_with_ipc(bridge, binary), timeout=20)
    else:
        answer = await run_with_local_fixture(bridge, binary)
    assert fixture.state["model_turns"] == 2
    assert sorted(fixture.executions) == sorted(fixture.actions)
    assert answer == "The sum is 7."
    for request in fixture.requests:
        assert {k: v for k, v in request.items() if k != "messages"} == fixture.contract
    report = {
        "model": model, "original_settings_source": BASELINE[model]["source"],
        "transport": "private Unix socket" if ipc else "local offline fixture",
        "Codex tool calls": len(fixture.executions), "fixture model requests": len(fixture.requests),
        "external model requests": 0, "answer": answer,
        "same full tool schema": True, "same initial prompts": True,
        "same reasoning and tool return on next turn": True,
    }
    write_json(output / "OFFLINE_ROUND_TRIP.json", report)
    print(json.dumps(report, indent=2))


def main(argv=None):
    import argparse
    default_model = "GLM-5.3-Flash" if "GLM-5.3-Flash" in BASELINE else next(iter(BASELINE))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", type=Path, default=None)
    parser.add_argument("--binary", default=shutil.which("codex"))
    parser.add_argument("--model", choices=tuple(BASELINE), default=default_model)
    parser.add_argument("--ipc", action="store_true")
    parser.add_argument("--offline", action="store_true", help="Run ModelBridge self-test without requiring codex binary.")
    args = parser.parse_args(argv)
    if args.offline or (args.binary is None and args.output is None):
        if args.output is not None:
            asyncio.run(run_offline_self_test(args.output, args.model))
        else:
            with tempfile.TemporaryDirectory(prefix="codex-offline-test-") as tmp:
                asyncio.run(run_offline_self_test(Path(tmp) / "out", args.model))
        return 0
    if not args.binary:
        raise SystemExit("Codex binary not found; pass --binary or run with --offline.")
    if args.output is not None:
        asyncio.run(run_fixture(args.output, args.binary, args.model, args.ipc))
    else:
        with tempfile.TemporaryDirectory(prefix="codex-fixture-test-") as tmp:
            asyncio.run(run_fixture(Path(tmp) / "out", args.binary, args.model, args.ipc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
