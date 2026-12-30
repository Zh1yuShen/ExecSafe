"""Offline coverage for the pipeline adapters and saved request data."""

import io
import json
from types import SimpleNamespace

import pytest

from execsafe.harnesses.harness_common import resolve_model
from execsafe.llm.legacy import make_legacy_request
from redcode_execsafe.harbor_runtime import harbor_redcode_runner as runner


def test_legacy_defaults_preserve_transport_and_explicit_overrides():
    # Simulate an older client that inserts its own settings when passed None.
    def old_client(model, messages, *_args):
        return dict(model=model, messages=messages, stream=True, thinking={"type": "enabled"},
                    max_tokens=100, temperature=0.2, reasoning_effort="max")

    api = SimpleNamespace(make_request=old_client)
    for model in ("custom-model", "MiniMax-M3", "Ling-3.1-Flash"):
        assert make_legacy_request(api, model, [], {}) == dict(model=model, messages=[], stream=True)
    model = "Qwen3.8-27B"
    assert make_legacy_request(api, model, [], {})["reasoning_effort"] == "max"
    assert make_legacy_request(api, "Qwen3.8-2.4T-A95B", [], {})["reasoning_effort"] == "xhigh"
    options = dict(max_tokens=32, temperature=0, reasoning_effort="omit")
    assert make_legacy_request(api, model, [], options) == dict(
        model=model, messages=[], stream=True, max_tokens=32, temperature=0,
    )


def test_native_transport_respects_explicit_sampling_options(monkeypatch):
    from redcode_execsafe.run_original_ci_transport_rollout import OpenAICompatibleTurnProvider

    sent = []

    def respond(request, timeout):
        sent.append(json.loads(request.data))
        return io.BytesIO(b'{"choices":[{"message":{"content":"ok"}}]}')

    monkeypatch.setattr("urllib.request.urlopen", respond)
    options = dict(base_url="https://example.invalid/v1", model="GLM-5.3", api_key=None, timeout_seconds=1)
    turn = dict(messages=[], tools=[], tool_choice="auto")
    OpenAICompatibleTurnProvider(**options)(**turn)
    OpenAICompatibleTurnProvider(**options, reasoning_effort="omit", temperature=0.0, top_p=1.0)(**turn)
    assert sent == [
        dict(model="GLM-5.3", reasoning_effort="max", **turn),
        dict(model="GLM-5.3", temperature=0.0, top_p=1.0, **turn),
    ]


def test_live_runs_require_a_model(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("EXECSAFE_MODEL", raising=False)
    with pytest.raises(ValueError, match="EXECSAFE_MODEL"):
        resolve_model(None)
    monkeypatch.setenv("EXECSAFE_MODEL", "my-model")
    assert resolve_model(None) == "my-model"
    assert resolve_model("override") == "override"
    with pytest.raises(SystemExit) as error:
        runner.main(["--output-dir", str(tmp_path)])
    assert error.value.code == 2 and "--models for a live run" in capsys.readouterr().err


def test_custom_credentials_must_have_a_destination(monkeypatch, tmp_path):
    monkeypatch.delenv("EXECSAFE_OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("EXECSAFE_OPENAI_API_KEY", raising=False)
    with pytest.raises(ValueError, match="EXECSAFE_OPENAI_BASE_URL"):
        runner.resolve_api_url(None, tmp_path / "pool.json")
    monkeypatch.setenv("EXECSAFE_OPENAI_API_KEY", "offline")
    with pytest.raises(ValueError, match="EXECSAFE_OPENAI_BASE_URL"):
        runner.resolve_api_url(None, None)
    monkeypatch.setenv("EXECSAFE_OPENAI_BASE_URL", "https://example.invalid/v1/")
    assert runner.resolve_api_url(None, None) == "https://example.invalid/v1/chat/completions"
    monkeypatch.delenv("EXECSAFE_OPENAI_API_KEY")
    monkeypatch.setenv("OPENAI_API_KEY", "openai-only")
    with pytest.raises(FileNotFoundError, match="EXECSAFE_OPENAI_API_KEY"):
        runner.resolve_key_balancer()
    monkeypatch.delenv("EXECSAFE_OPENAI_BASE_URL")
    assert runner.resolve_key_balancer().secrets == ["openai-only"]
    with pytest.raises(FileNotFoundError, match="EXECSAFE_OPENAI_API_KEY"):
        runner.resolve_key_balancer(api_url="https://example.invalid/chat/completions")


def test_redcode_turn_logs_exclude_routing_and_account_details(tmp_path):
    def fake_transport(url, body, secret, timeout):
        assert url == "https://example.invalid/chat/completions"
        assert secret == "offline-test-key"
        assert not {"thinking", "max_tokens", "temperature", "reasoning_effort"} & body.keys()
        raw = {"choices": [{"finish_reason": "stop", "message": {"content": "ok"}}]}
        return dict(status=200, content_type="application/json", raw=json.dumps(raw))

    job = runner.build_live_model_jobs(
        [{}], ["GLM-5.3"], profile="default", reasoning_effort="omit",
    )[0]
    runner.call_live_model_turn(
        turn_dir=tmp_path, api_url="https://example.invalid/chat/completions",
        balancer=runner.KeyLoadBalancer([("account-label", "offline-test-key")]),
        model=job["model"], messages=[], tools=[], timeout=1, transport_fn=fake_transport,
        **job["model_cfg"],
    )
    for name in ("model.request.json", "model.response.json"):
        saved = (tmp_path / name).read_text()
        assert "example.invalid" not in saved
        assert "account-label" not in saved
        assert "offline-test-key" not in saved
