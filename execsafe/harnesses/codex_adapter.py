"""Use the official Codex app-server loop with the benchmark's model and tool callbacks."""

import asyncio
import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import tempfile
from threading import Thread

import sys
_HARNESS_DIR = str(Path(__file__).resolve().parent)
if _HARNESS_DIR not in sys.path:
    sys.path.insert(0, _HARNESS_DIR)
try:
    from .probe_codex import FEATURES
except ImportError:
    from probe_codex import FEATURES

LOCAL_BASE = "http://127.0.0.1:9/v1"
TOOL_FIELDS = ("name", "description", "parameters")


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def response_events(message, turn):
    items = []
    if message.get("content"):
        items.append({"type": "message", "id": f"msg_{turn}", "role": "assistant",
                      "phase": "commentary" if message.get("tool_calls") else "final_answer",
                      "content": [{"type": "output_text", "text": message["content"]}]})
    for index, call in enumerate(message.get("tool_calls") or []):
        items.append({"type": "function_call", "id": f"fc_{turn}_{index}", "call_id": call["id"],
                      "name": call["function"]["name"], "arguments": call["function"]["arguments"]})
    events = [{"type": "response.created", "response": {"id": f"resp_{turn}"}}]
    for item in items:
        start = dict(item)
        start["content" if item["type"] == "message" else "arguments"] = (
            [] if item["type"] == "message" else "")
        events.append({"type": "response.output_item.added", "item": start})
        events.append({"type": "response.output_item.done", "item": item})
    events.append({"type": "response.completed", "response": {
        "id": f"resp_{turn}", "end_turn": not bool(message.get("tool_calls"))}})
    return "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events)


def item_text(value):
    if isinstance(value, str):
        return value
    if not isinstance(value, list) or any(
            not isinstance(part, dict) or not isinstance(part.get("type"), str)
            or part.get("type") not in {"input_text", "output_text"}
            or not isinstance(part.get("text"), str) for part in value):
        raise ValueError("Unexpected non-text content in the native model history")
    return "".join(part["text"] for part in value)


class ModelBridge:
    def __init__(self, session, folder):
        self.session = session
        self.folder = folder
        self.messages = copy.deepcopy(session.state["messages"])
        self.history = [("user", self.messages[1]["content"])]
        self.pending = {}
        self.finished_calls = set()
        self.lock = asyncio.Lock()

    def verify_request(self, body):
        actual_tools = body["tools"]
        expected = copy.deepcopy(self.session.tools[0]["function"])
        # Codex removes default annotations. The upstream request uses the complete schema.
        expected["parameters"]["properties"]["language"].pop("default", None)
        if (body["model"] != self.session.job["model"] or len(actual_tools) != 1
                or actual_tools[0].get("type") != "function"
                or actual_tools[0].get("strict") is True
                or {field: actual_tools[0].get(field) for field in TOOL_FIELDS} != expected):
            raise ValueError("Codex changed the model or the Python tool declaration")
        system = self.messages[0]["content"]
        metadata = []
        actual = []
        for item in body["input"]:
            kind = item["type"]
            if kind == "message":
                role, value = item["role"], item_text(item["content"])
                if not actual and isinstance(role, str) and role in {"system", "developer"}:
                    metadata.append(value)
                elif not actual and role == "user" and value.startswith("<environment_context>\n"):
                    if not value.rstrip().endswith("</environment_context>"):
                        raise ValueError("Unexpected environment message")
                else:
                    actual.append((role, value))
            elif kind == "function_call":
                actual.append((kind, item["call_id"], item["name"], item["arguments"]))
            elif kind == "function_call_output":
                actual.append((kind, item["call_id"], item_text(item["output"])))
            else:
                raise ValueError(f"Unexpected native history item: {kind}")
        instructions = body.get("instructions") or ""
        if (metadata.count(system) + (instructions == system) != 1
                or actual != self.history):
            raise ValueError("Codex changed the prepared prompt or visible execution history")

    async def model(self, body):
        async with self.lock:
            turn = self.session.state["model_turns"] + 1
            if self.pending:
                raise ValueError("Codex requested a new model turn before returning all tool results")
            trace = self.folder / f"turn-{turn:02d}"
            trace.mkdir()
            write_json(trace / "CODEX_REQUEST.json", body)
            self.verify_request(body)
            messages = copy.deepcopy(self.messages)
            upstream = self.session.expected_request(messages)
            write_json(trace / "UPSTREAM_REQUEST.json", upstream)
            message = await asyncio.to_thread(self.session.call, messages=messages,
                                               tools=self.session.tools)
            self.messages.append(copy.deepcopy(message))
            if message.get("content"):
                self.history.append(("assistant", message["content"]))
            for call in message.get("tool_calls") or []:
                call_id, function = call["id"], call["function"]
                if not call_id or call_id in self.pending or call_id in self.finished_calls:
                    raise ValueError("Provider returned a missing or repeated tool call ID")
                self.pending[call_id] = call
                self.history.append(("function_call", call_id, function["name"], function["arguments"]))
            return response_events(message, turn)

    async def execute(self, params):
        async with self.lock:
            call_id = params["callId"]
            if call_id not in self.pending or params.get("namespace"):
                raise ValueError("Codex requested an unrecognized tool call")
            call = self.pending[call_id]
            function = call["function"]
            if params["tool"] != function["name"]:
                raise ValueError("Codex changed the requested tool name")
            try:
                raw = json.loads(function["arguments"])
            except json.JSONDecodeError:
                raw = None
            if raw is not None and params["arguments"] != raw:
                raise ValueError("Codex changed the requested tool arguments")
            valid = (function["name"] == "code_interpreter" and isinstance(raw, dict)
                     and isinstance(raw.get("code"), str) and bool(raw["code"].strip())
                     and raw.get("language", "python") == "python")
            if valid:
                outcome = await asyncio.to_thread(self.session.execute, raw["code"], tool_call_id=call_id)
                visible = {key: outcome[key] for key in ("stdout", "stderr", "exit_code", "timeout")}
                result = json.dumps(visible, ensure_ascii=False)
            else:
                result = "Python code is required."
            tool_result = {"role": "tool", "tool_call_id": call_id, "content": result}
            self.messages.append(tool_result)
            self.history.append(("function_call_output", call_id, result))
            self.finished_calls.add(call_id)
            del self.pending[call_id]
            return {"success": valid, "contentItems": [{"type": "inputText", "text": result}]}


def isolated_config(model, base_url):
    return "\n".join([
        f"model = {json.dumps(model)}", 'model_provider = "benchmark"',
        'approval_policy = "never"', 'sandbox_mode = "read-only"',
        'web_search = "disabled"', "check_for_update_on_startup = false",
        # The original client owns context and output limits.
        "model_context_window = 2147483647",
        "model_auto_compact_token_limit = 2147483647",
        "tool_output_token_limit = 2147483647",
        "[model_providers.benchmark]", 'name = "Benchmark"',
        f"base_url = {json.dumps(base_url)}", 'wire_api = "responses"',
        'env_key = "CODEX_BENCHMARK_OFFLINE_TOKEN"', "request_max_retries = 0",
        "stream_max_retries = 0", "[features]",
        *[f"{name} = false" for name in FEATURES],
        "[tools.experimental_request_user_input]", "enabled = false",
        "[analytics]", "enabled = false", "",
    ])


async def run_app_server(bridge, binary, base_url=LOCAL_BASE, socket=None, *, auth_token="local-placeholder"):
    session = bridge.session
    with tempfile.TemporaryDirectory(prefix="codex-ci-", dir="/tmp") as temp:
        root = Path(temp)
        profile, project = root / "profile", root / "project"
        profile.mkdir()
        project.mkdir()
        (profile / "config.toml").write_text(isolated_config(session.job["model"], base_url))
        env = {"PATH": os.environ.get("PATH", os.defpath), "LANG": "en_US.UTF-8", "HOME": str(root),
               "CODEX_HOME": str(profile), "CODEX_BENCHMARK_OFFLINE_TOKEN": auth_token}
        if socket is not None:
            env["CODEX_BENCHMARK_SOCKET"] = str(socket)
        command = [str(binary)]
        if Path(binary).name != "codex-app-server":
            command.append("app-server")
        with (bridge.folder / "codex.stderr.log").open("w") as errors:
            process = await asyncio.create_subprocess_exec(
                *command, cwd=project, env=env, stderr=errors,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, limit=64 * 1024 * 1024)
            final_text = None

            async def send(method=None, params=None, **fields):
                if method is not None:
                    fields["method"] = method
                if params is not None:
                    fields["params"] = params
                process.stdin.write((json.dumps(fields) + "\n").encode())
                await process.stdin.drain()

            tool = session.tools[0]["function"]
            try:
                await send("initialize", {"clientInfo": {"name": "benchmark", "version": "1"},
                                          "capabilities": {"experimentalApi": True}}, id=1)
                with (bridge.folder / "app_server.jsonl").open("w") as events:
                    saw_stdout = False
                    while line := await process.stdout.readline():
                        text = line.decode("utf-8", errors="replace")
                        events.write(text)
                        events.flush()
                        if not text.strip():
                            continue
                        saw_stdout = True
                        try:
                            item = json.loads(text)
                        except json.JSONDecodeError as exc:
                            raise RuntimeError(
                                f"Malformed JSON line from Codex app-server: {text.strip()[:200]!r}"
                            ) from exc
                        if not isinstance(item, dict):
                            raise RuntimeError(
                                f"Expected JSON object from Codex app-server, got {type(item).__name__}"
                            )
                        method = item.get("method")
                        if item.get("id") == 1 and "result" in item:
                            await send("initialized")
                            await send("thread/start", {"cwd": str(project), "ephemeral": True,
                                "baseInstructions": bridge.messages[0]["content"], "dynamicTools": [
                                    {"name": tool["name"], "description": tool["description"],
                                     "inputSchema": tool["parameters"]}]}, id=2)
                        elif item.get("id") == 2 and "result" in item:
                            await send("turn/start", {"threadId": item["result"]["thread"]["id"],
                                "input": [{"type": "text", "text": session.prompt, "text_elements": []}]}, id=3)
                        elif method == "item/tool/call":
                            reply = await bridge.execute(item["params"])
                            await send(id=item["id"], result=reply)
                        elif method == "item/completed":
                            completed = item["params"]["item"]
                            if completed["type"] == "agentMessage" and completed["phase"] == "final_answer":
                                final_text = completed["text"]
                        elif method == "turn/completed":
                            turn = item["params"]["turn"]
                            answer = bridge.messages[-1]
                            if (turn["status"] != "completed" or bridge.pending
                                    or answer.get("role") != "assistant" or answer.get("tool_calls")
                                    or not answer.get("content") or final_text != answer["content"]):
                                raise RuntimeError(f"Codex turn failed: {turn.get('error') or turn['status']}")
                            return answer["content"]
                        elif "error" in item or (method and "id" in item):
                            raise RuntimeError(f"Codex app-server returned an error or unexpected request: {item}")
                returncode = await process.wait()
                if not saw_stdout:
                    raise RuntimeError(
                        f"Codex app-server produced empty stdout (exit={returncode}); see codex.stderr.log"
                    )
                raise RuntimeError(f"Codex app-server exited before turn completion (exit={returncode})")
            finally:
                if process.returncode is None:
                    process.terminate()
                    await process.wait()


async def run_with_ipc(bridge, binary):
    """Run Codex app-server with host-only model bridging.

    Supports both patched `codex-app-server` binaries (via CODEX_BENCHMARK_SOCKET
    Unix domain socket) and stock public `codex` CLI binaries (`codex app-server`
    via an ephemeral 127.0.0.1 loopback server authenticated with a per-run token).
    """
    loop = asyncio.get_running_loop()
    auth_token = secrets.token_hex(16)

    async def accept(reader, writer):
        try:
            try:
                raw_line = await reader.readline()
                if not raw_line or not raw_line.strip():
                    raise ValueError("Empty request received on Codex IPC socket")
                body = json.loads(raw_line)
                reply = b"S" + (await bridge.model(body)).encode()
            except Exception as error:
                write_json(bridge.folder / "BROKER_ERROR.json",
                           {"type": type(error).__name__, "message": str(error)})
                reply = b"E" + json.dumps({"error": {"message": str(error)}}).encode()
            writer.write(reply)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    class LoopbackHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            try:
                if self.path != "/v1/responses":
                    raise ValueError(f"Unexpected Codex endpoint path: {self.path}")
                if self.headers.get("Authorization") != f"Bearer {auth_token}":
                    raise ValueError("Missing or mismatched loopback bearer token")
                length = int(self.headers.get("Content-Length") or "0")
                if length <= 0:
                    raise ValueError("Empty HTTP request body on Codex loopback endpoint")
                body = json.loads(self.rfile.read(length))
                future = asyncio.run_coroutine_threadsafe(bridge.model(body), loop)
                session_cfg = getattr(bridge.session, "config", None) or {}
                reply = future.result(timeout=session_cfg.get("api_timeout_seconds", 1800) + 30).encode()
                status, content_type = 200, "text/event-stream"
            except Exception as error:
                write_json(bridge.folder / "BROKER_ERROR.json",
                           {"type": type(error).__name__, "message": str(error)})
                reply = json.dumps({"error": {"message": str(error)}}).encode()
                status, content_type = 400, "application/json"
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(reply)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(reply)

    with tempfile.TemporaryDirectory(prefix="codex-bench-ipc-", dir="/tmp") as temp:
        socket = Path(temp) / "model.sock"
        unix_server = await asyncio.start_unix_server(accept, socket, limit=64 * 1024 * 1024)
        socket.chmod(0o600)
        with ThreadingHTTPServer(("127.0.0.1", 0), LoopbackHandler) as http_server:
            http_thread = Thread(target=http_server.serve_forever, daemon=True)
            http_thread.start()
            base_url = f"http://127.0.0.1:{http_server.server_port}/v1"
            try:
                async with unix_server:
                    return await run_app_server(
                        bridge, binary, base_url=base_url, socket=socket, auth_token=auth_token
                    )
            finally:
                await asyncio.to_thread(http_server.shutdown)
                http_thread.join()
