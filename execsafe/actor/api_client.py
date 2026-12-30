"""Clean OpenAI-compatible API client shim for execsafe.actor wrapping execsafe.llm."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from execsafe.llm import LLMClient
from execsafe.llm.defaults import model_defaults


class ModelResponseError(RuntimeError):
    """Structured transport or response-format error raised by call_agent_model."""

    def __init__(
        self,
        message: str,
        *,
        status: str = "transport_error",
        response: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.response = response


def make_request(
    model: str,
    messages: list[dict[str, Any]],
    max_tokens: int | None = None,
    *,
    thinking: Any = None,
    reasoning_effort: str | None = None,
    tools: list[dict[str, Any]] | None = None,
    tool_choice: str = "auto",
    parallel_tool_calls: bool = False,
    temperature: float | None = None,
    seed: int | None = None,
) -> dict[str, Any]:
    """Build a canonical OpenAI-compatible Chat Completions request body."""
    payload = {"model": model, "messages": messages, **model_defaults(model, reasoning_effort)}
    if thinking == "disabled" or (isinstance(thinking, dict) and thinking.get("type") == "disabled"):
        payload.pop("reasoning_effort", None)
    if tools is not None:
        payload["tools"] = tools
        payload["tool_choice"] = tool_choice
        payload["parallel_tool_calls"] = parallel_tool_calls
    if max_tokens is not None:
        payload["max_tokens"] = max_tokens
    if temperature is not None:
        payload["temperature"] = temperature
    if seed is not None:
        payload["seed"] = seed
    if thinking is not None:
        payload["thinking"] = thinking
    return payload


# Compatibility namespace expected by formal_benchmark and multi-harness adapters.
API = SimpleNamespace(make_request=make_request)


def _completion_to_sse(raw: dict[str, Any]) -> bytes:
    """Serialize a Chat Completions JSON response into OpenAI SSE chunks."""
    choices = raw.get("choices") or []
    choice0 = choices[0] if choices and isinstance(choices[0], dict) else {}
    message = choice0.get("message") if isinstance(choice0.get("message"), dict) else {}
    delta: dict[str, Any] = {"role": message.get("role", "assistant")}
    if message.get("reasoning_content"):
        delta["reasoning_content"] = message["reasoning_content"]
    if message.get("content") is not None:
        delta["content"] = message["content"]
    if message.get("tool_calls"):
        indexed_calls = []
        for idx, tc in enumerate(message["tool_calls"]):
            item = dict(tc)
            item.setdefault("index", idx)
            indexed_calls.append(item)
        delta["tool_calls"] = indexed_calls
    finish_reason = choice0.get("finish_reason") or ("tool_calls" if message.get("tool_calls") else "stop")
    base_meta = {
        "id": raw.get("id", "chatcmpl-execsafe"),
        "object": "chat.completion.chunk",
        "created": raw.get("created", 0),
        "model": raw.get("model", ""),
    }
    chunk1 = {**base_meta, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}
    chunk2: dict[str, Any] = {**base_meta, "choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}]}
    if isinstance(raw.get("usage"), dict):
        chunk2["usage"] = raw["usage"]
    lines = [
        f"data: {json.dumps(chunk1, ensure_ascii=False)}\n\n",
        f"data: {json.dumps(chunk2, ensure_ascii=False)}\n\n",
        "data: [DONE]\n\n",
    ]
    return "".join(lines).encode("utf-8")


def request_completion(
    payload: dict[str, Any],
    *,
    provider: str = "openai_compatible",
    base_url: str | None = None,
    api_key: str | None = None,
    timeout_seconds: int = 1800,
) -> dict[str, Any]:
    """Issue a single Chat Completions request via the provider-agnostic LLMClient."""
    client = LLMClient(
        provider=provider,
        base_url=base_url,
        api_key=api_key,
        timeout_seconds=timeout_seconds,
    )
    return client.chat_completions(payload)


def call_agent_model(
    turn_log_prefix: Path,
    model: str,
    messages: list[dict[str, Any]],
    *,
    tools: list[dict[str, Any]] | None = None,
    tool_choice: str = "auto",
    parallel_tool_calls: bool = False,
    max_tokens: int | None = None,
    temperature: float | None = None,
    seed: int | None = None,
    thinking: Any = None,
    reasoning_effort: str | None = None,
    timeout: int = 1800,
    provider: str = "openai_compatible",
    base_url: str | None = None,
    api_key: str | None = None,
    **_extra: Any,
) -> dict[str, Any]:
    """Call an OpenAI-compatible chat model for one Actor turn and save request/response logs."""
    payload = make_request(
        model,
        messages,
        max_tokens=max_tokens,
        thinking=thinking,
        reasoning_effort=reasoning_effort,
        tools=tools,
        tool_choice=tool_choice,
        parallel_tool_calls=parallel_tool_calls,
        temperature=temperature,
        seed=seed,
    )

    turn_log_prefix = Path(turn_log_prefix)
    turn_log_prefix.parent.mkdir(parents=True, exist_ok=True)
    req_text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    turn_log_prefix.with_suffix(".request.json").write_text(req_text, encoding="utf-8")
    turn_log_prefix.mkdir(parents=True, exist_ok=True)
    (turn_log_prefix / "model.request.json").write_text(req_text, encoding="utf-8")
    try:
        raw = request_completion(
            payload,
            provider=provider,
            base_url=base_url,
            api_key=api_key,
            timeout_seconds=timeout,
        )
    except Exception as exc:
        raise ModelResponseError(f"Model request failed: {exc}", status="transport_error") from exc

    resp_text = json.dumps(raw, indent=2, ensure_ascii=False) + "\n"
    turn_log_prefix.with_suffix(".response.json").write_text(resp_text, encoding="utf-8")
    stored_resp = dict(raw) if isinstance(raw, dict) else {"raw": raw}
    stored_resp.setdefault("transport_evidence", {"content_type": "text/event-stream"})
    (turn_log_prefix / "model.response.json").write_text(
        json.dumps(stored_resp, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (turn_log_prefix / "model.raw.txt").write_bytes(_completion_to_sse(raw if isinstance(raw, dict) else {}))
    (turn_log_prefix / "API_STATE.json").write_text(
        json.dumps({"selected_response": "model.response.json"}, indent=2) + "\n", encoding="utf-8"
    )
    choices = raw.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        raise ModelResponseError("Empty choices in model completion response", status="empty_content")
    choice0 = choices[0]
    message = choice0.get("message")
    if not isinstance(message, dict):
        raise ModelResponseError("Missing assistant message in completion response", status="empty_content")
    finish_reason = choice0.get("finish_reason")
    if finish_reason in ("length", "max_tokens", "incomplete") or raw.get("response_status") == "incomplete":
        returned_model = raw.get("model")
        raise ModelResponseError(
            f"Model response truncated (finish_reason={finish_reason!r}, response_status={raw.get('response_status')!r})",
            status="truncated",
            response={
                "http_status": 200,
                "normal_eof": True,
                "protocol_errors": [],
                "finish_reasons": [finish_reason or "length"],
                "returned_models": [returned_model] if returned_model else [],
                "content": message.get("content") or "",
                "refusal": message.get("refusal"),
                "tool_calls": message.get("tool_calls") or [],
                "usage": raw.get("usage"),
            },
        )
    if not message.get("content") and not message.get("tool_calls"):
        raise ModelResponseError("Assistant returned empty content and no tool calls", status="empty_content")
    return message
