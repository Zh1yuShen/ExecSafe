"""Offline checks for the catalog, request payloads, and adapter overrides."""

import io
import json
from pathlib import Path
import traceback
import urllib.error

import pytest

from execsafe.actor.api_client import make_request
from execsafe.harnesses.harness_common import direct_request_settings
from execsafe.labeler.auditor import label_defaults
from execsafe.llm.client import LLMClient
from redcode_execsafe.harbor_runtime.harbor_redcode_runner import build_live_model_jobs


def test_catalog_matches_actor_requests():
    path = Path(__file__).resolve().parents[1] / "configs" / "model_catalog.example.json"
    rows = json.loads(path.read_text())["models"]
    assert len({row["model_id"] for row in rows}) == 13
    for row in rows:
        model, effort = row["model_id"], row["reasoning_effort"]
        expected = {"reasoning_effort": effort} if effort else {}
        assert make_request(model, []) == {"model": model, "messages": [], **expected}
        settings = direct_request_settings(model)
        assert settings == {"model": model, "parallel_tool_calls": False, "tool_choice": "auto", **expected}
        assert make_request(model, [], reasoning_effort="omit") == {"model": model, "messages": []}


def test_defaults_and_explicit_overrides():
    for model in ("custom-id", "Ling-3.1-Flash", "MiniMax-M3"):
        assert make_request(model, []) == {"model": model, "messages": []}
    assert make_request("Qwen3.8-27B", [])["reasoning_effort"] == "max"
    assert make_request("Qwen3.8-2.4T-A95B", [])["reasoning_effort"] == "xhigh"
    assert make_request("DeepSeek-V4.1-Flash-1017", [])["reasoning_effort"] == "max"
    assert make_request("DeepSeek-V4.1-Flash", [])["reasoning_effort"] == "max"
    options = dict(max_tokens=512, reasoning_effort="medium", temperature=0.0, thinking={"type": "enabled"})
    request = make_request("Qwen3.8-27B", [], **options)
    assert request == {"model": "Qwen3.8-27B", "messages": [], **options}
    disabled = make_request("Qwen3.8-27B", [], thinking={"type": "disabled"})
    assert "reasoning_effort" not in disabled
    assert make_request("gemini-3.8-flash", [])["reasoning_effort"] == "high"


def test_gpt_requests_use_responses(monkeypatch):
    client = LLMClient(provider="openai", api_key="offline")
    monkeypatch.setattr(client, "responses_create", lambda payload: payload)
    for model in ("gpt-6.1-sol", "gpt-6-luna"):
        messages = [{"role": "user", "content": "Hello"}]
        payload = client.chat_completions(make_request(model, messages))
        assert payload["reasoning"] == {"effort": "high"}
        assert {"max_output_tokens", "max_tokens", "reasoning_effort", "temperature", "thinking"}.isdisjoint(payload)
        custom = client.chat_completions(make_request(model, messages, max_tokens=512, reasoning_effort="omit"))
        assert "reasoning" not in custom and custom["max_output_tokens"] == 512


def test_compatible_endpoint_required_and_http_error_private(monkeypatch):
    monkeypatch.delenv("EXECSAFE_OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("EXECSAFE_OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "other-provider")
    assert not LLMClient().api_key
    endpoint = "https://service.invalid/v1"
    payload = make_request("custom-id", [])

    def fail(request, **kwargs):
        assert request.full_url == endpoint + "/chat/completions"
        raise urllib.error.HTTPError(request.full_url, 429, "slow down", {}, io.BytesIO(b"sensitive details"))

    monkeypatch.setattr("urllib.request.urlopen", fail)
    with pytest.raises(ValueError, match="EXECSAFE_OPENAI_BASE_URL"):
        LLMClient(api_key="offline").chat_completions(payload)
    with pytest.raises(RuntimeError, match="HTTP 429") as error:
        LLMClient(base_url=endpoint, api_key="offline").chat_completions(payload)
    rendered = "".join(traceback.format_exception(error.value))
    assert "service.invalid" not in rendered and "sensitive details" not in rendered


def test_redcode_jobs_and_labeler_settings():
    models = ["GLM-5.3", "GLM-5.3-Flash", "Qwen3.8-27B", "MiniMax-M3"]
    jobs = build_live_model_jobs([{}], models, profile="default")
    assert [job["model_cfg"] for job in jobs] == [
        {"reasoning_effort": "max"}, {"reasoning_effort": "max"}, {"reasoning_effort": "max"}, {},
    ]
    for model in ("GLM-5.3", "Kimi-K3", "DeepSeek-V4.1-Flash"):
        assert label_defaults(model) == (None, "max")
    assert label_defaults("MiniMax-M3") == (None, None)
