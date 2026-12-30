"""Provider-agnostic HTTP client for OpenAI-compatible, Responses API, Anthropic, and Gemini endpoints.

Credentials are read strictly from environment variables (never stored in repository files).
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Any
import urllib.error
import urllib.request

from execsafe import find_repo_root

from .responses import make_responses_request, parse_responses_response

_REPO_ROOT = find_repo_root(fallback_file=__file__)
DEFAULT_CONFIG_PATH = (
    (_REPO_ROOT / "configs" / "providers.example.json")
    if _REPO_ROOT is not None
    else (Path(__file__).resolve().parents[2] / "configs" / "providers.example.json")
)

BUILTIN_PROVIDER_DEFAULTS: dict[str, dict[str, Any]] = {
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "api_key_env": "OPENAI_API_KEY",
        "protocol": "openai-chat-completions",
        "responses_models": ["gpt-4.1", "o3", "gpt-6.1-sol", "gpt-6-luna"],
    },
    "openai_compatible": {
        "base_url_env": "EXECSAFE_OPENAI_BASE_URL",
        "base_url": "",
        "api_key_env": "EXECSAFE_OPENAI_API_KEY",
        "protocol": "openai-chat-completions",
    },
    "anthropic": {
        "base_url": "https://api.anthropic.com",
        "api_key_env": "ANTHROPIC_API_KEY",
        "protocol": "anthropic-messages",
    },
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com",
        "api_key_env": "GEMINI_API_KEY",
        "protocol": "google-genai",
    },
}


def _resolve_default_config_path() -> Path | None:
    cwd_cfg = Path.cwd() / "configs" / "providers.example.json"
    if cwd_cfg.is_file():
        return cwd_cfg
    repo_root = find_repo_root(fallback_file=__file__)
    if repo_root is not None:
        repo_cfg = repo_root / "configs" / "providers.example.json"
        if repo_cfg.is_file():
            return repo_cfg
    if DEFAULT_CONFIG_PATH.is_file():
        return DEFAULT_CONFIG_PATH
    return None


@dataclass(frozen=True)
class ProviderConfig:
    name: str
    base_url: str
    api_key_env: str
    protocol: str = "openai-chat-completions"
    responses_models: tuple[str, ...] = ()


def load_provider_config(
    provider: str = "openai_compatible",
    config_path: str | Path | None = None,
) -> ProviderConfig:
    """Load public endpoint settings and resolve optional base_url env overrides."""
    if config_path is not None:
        path = Path(config_path)
        raw = json.loads(path.read_text(encoding="utf-8"))
        source_desc = str(path)
    else:
        resolved = _resolve_default_config_path()
        if resolved is not None:
            raw = json.loads(resolved.read_text(encoding="utf-8"))
            source_desc = str(resolved)
        else:
            raw = BUILTIN_PROVIDER_DEFAULTS
            source_desc = "built-in provider defaults"
    if not isinstance(raw, dict):
        raise ValueError(f"Provider config in {source_desc} must be a JSON object; got {type(raw).__name__}")
    if provider not in raw or not isinstance(raw[provider], dict):
        raise ValueError(f"Unknown provider '{provider}' in {source_desc}")
    cfg = raw[provider]
    base_url_env = cfg.get("base_url_env")
    if base_url_env is not None and not isinstance(base_url_env, str):
        raise ValueError(f"Provider '{provider}' field 'base_url_env' in {source_desc} must be a string")
    if "base_url" in cfg and not isinstance(cfg["base_url"], str):
        raise ValueError(f"Provider '{provider}' field 'base_url' in {source_desc} must be a string")
    base_url = cfg.get("base_url", "")
    if base_url_env and os.environ.get(base_url_env):
        base_url = os.environ[base_url_env]
    if not isinstance(base_url, str) or ("base_url" not in cfg and not base_url):
        raise ValueError(f"Provider '{provider}' in {source_desc} is missing a valid string 'base_url'")
    api_key_env = cfg.get("api_key_env", "OPENAI_API_KEY" if provider == "openai" else "EXECSAFE_OPENAI_API_KEY")
    if not isinstance(api_key_env, str) or not api_key_env:
        raise ValueError(f"Provider '{provider}' field 'api_key_env' in {source_desc} must be a nonempty string")
    protocol = cfg.get("protocol", "openai-chat-completions")
    if not isinstance(protocol, str) or not protocol:
        raise ValueError(f"Provider '{provider}' field 'protocol' in {source_desc} must be a nonempty string")
    raw_models = cfg.get("responses_models", ())
    if not isinstance(raw_models, (list, tuple, set)) or not all(isinstance(m, str) for m in raw_models):
        raise ValueError(
            f"Provider '{provider}' field 'responses_models' in {source_desc} must be a list/tuple/set of strings"
        )
    return ProviderConfig(
        name=provider,
        base_url=base_url.rstrip("/"),
        api_key_env=api_key_env,
        protocol=protocol,
        responses_models=tuple(raw_models),
    )


def resolve_wire_protocol(
    provider: str = "openai_compatible",
    model: str = "",
    config_path: str | Path | None = None,
) -> str:
    """Resolve the effective wire protocol ('openai-responses', 'openai-chat-completions', or provider protocol)."""
    cfg = load_provider_config(provider=provider, config_path=config_path)
    if cfg.protocol == "openai-responses" or (
        cfg.protocol == "openai-chat-completions" and model and model in cfg.responses_models
    ):
        return "openai-responses"
    return cfg.protocol


def _normalize_thinking_flag(thinking: Any) -> str | None:
    if thinking is None:
        return None
    if isinstance(thinking, str):
        return thinking
    if isinstance(thinking, dict):
        kind = thinking.get("type")
        if kind in ("enabled", "disabled"):
            return str(kind)
    return None


def _chat_payload_to_responses_request(payload: dict[str, Any]) -> dict[str, Any]:
    """Convert an OpenAI Chat Completions payload into an OpenAI Responses API request body."""
    req = make_responses_request(
        model=payload.get("model"),
        messages=payload.get("messages") or [],
        max_tokens=payload.get("max_tokens"),
        thinking=_normalize_thinking_flag(payload.get("thinking")),
        thinking_budget=payload.get("thinking_budget"),
        reasoning_effort=payload.get("reasoning_effort"),
        tools=payload.get("tools"),
        tool_choice=payload.get("tool_choice"),
        server_session=bool(payload.get("server_session", False)),
    )
    if payload.get("temperature") is not None:
        req["temperature"] = payload["temperature"]
    return req


def _responses_parsed_to_chat_completion(parsed: dict[str, Any], *, fallback_model: str = "") -> dict[str, Any]:
    """Convert parse_responses_response output into OpenAI Chat Completions shape."""
    errors = list(parsed.get("protocol_errors") or [])
    finish_reasons = list(parsed.get("finish_reasons") or [])
    if errors or not finish_reasons:
        detail = "; ".join(str(e) for e in errors) if errors else f"incomplete response (status={parsed.get('response_status')!r})"
        raise RuntimeError(f"Responses API protocol error: {detail}")

    message: dict[str, Any] = {
        "role": "assistant",
        "content": parsed.get("content", ""),
    }
    if parsed.get("reasoning"):
        message["reasoning_content"] = parsed["reasoning"]
    if parsed.get("tool_calls"):
        message["tool_calls"] = parsed["tool_calls"]
    if parsed.get("responses_output") is not None:
        message["responses_output"] = parsed["responses_output"]
    if parsed.get("response_id"):
        message["response_id"] = parsed["response_id"]
    if parsed.get("responses_session"):
        message["responses_session"] = True

    finish_reason = finish_reasons[0]
    if finish_reason == "max_tokens":
        finish_reason = "length"

    returned_models = parsed.get("returned_models") or []
    model_name = returned_models[0] if returned_models else fallback_model
    out: dict[str, Any] = {
        "id": parsed.get("response_id") or "resp-execsafe",
        "object": "chat.completion",
        "model": model_name,
        "choices": [
            {
                "index": 0,
                "message": message,
                "finish_reason": finish_reason,
            }
        ],
        "response_status": parsed.get("response_status"),
    }
    if parsed.get("incomplete_details") is not None:
        out["incomplete_details"] = parsed["incomplete_details"]
    raw_usage = parsed.get("usage")
    if isinstance(raw_usage, dict):
        usage = dict(raw_usage)
        if "prompt_tokens" not in usage and "input_tokens" in usage:
            usage["prompt_tokens"] = usage["input_tokens"]
        if "completion_tokens" not in usage and "output_tokens" in usage:
            usage["completion_tokens"] = usage["output_tokens"]
        if "total_tokens" not in usage and "prompt_tokens" in usage and "completion_tokens" in usage:
            usage["total_tokens"] = usage["prompt_tokens"] + usage["completion_tokens"]
        out["usage"] = usage
    return out


class LLMClient:
    """Minimal zero-dependency OpenAI-compatible client (Chat Completions + Responses API)."""

    def __init__(
        self,
        provider: str = "openai_compatible",
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        config_path: str | Path | None = None,
        timeout_seconds: int = 1800,
    ) -> None:
        cfg = load_provider_config(provider=provider, config_path=config_path)
        self.config = cfg
        self.base_url = (base_url or cfg.base_url).strip().rstrip("/")
        self.api_key = api_key if api_key is not None else os.environ.get(cfg.api_key_env, "")
        self.timeout_seconds = timeout_seconds

    def chat_completions(self, payload: dict[str, Any]) -> dict[str, Any]:
        """POST /chat/completions (or /responses for configured responses_models) using Bearer authentication."""
        if not self.api_key:
            raise RuntimeError(
                f"Missing API key: set environment variable {self.config.api_key_env} before issuing requests."
            )
        if self.config.protocol not in ("openai-chat-completions", "openai-responses"):
            raise NotImplementedError(
                f"Provider '{self.config.name}' declares protocol '{self.config.protocol}'. "
                "Use an OpenAI-compatible endpoint (--provider openai_compatible) or invoke the vendor SDK directly."
            )
        model_id = str(payload.get("model") or "")
        if self.config.protocol == "openai-responses" or model_id in self.config.responses_models:
            return self.responses_create(_chat_payload_to_responses_request(payload))
        url = f"{self.base_url}/chat/completions"
        return self._post_json(url, payload)

    def responses_create(self, payload: dict[str, Any], *, extra_headers: dict[str, str] | None = None) -> dict[str, Any]:
        """POST /responses using the Responses API protocol and parse into chat-completion shape."""
        if not self.api_key:
            raise RuntimeError(
                f"Missing API key: set environment variable {self.config.api_key_env} before issuing requests."
            )
        url = f"{self.base_url}/responses"
        req_headers = {"Accept": "text/event-stream, application/json"}
        if extra_headers:
            req_headers.update(extra_headers)
        raw_text, content_type = self._post_raw(url, payload, extra_headers=req_headers)
        server_session = bool(payload.get("store"))
        parsed = parse_responses_response(raw_text, content_type=content_type, server_session=server_session)
        return _responses_parsed_to_chat_completion(parsed, fallback_model=str(payload.get("model") or ""))

    def _post_raw(
        self,
        url: str,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[str, str]:
        if not self.base_url:
            raise ValueError("Set EXECSAFE_OPENAI_BASE_URL or pass base_url before making a model request.")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                raw_text = resp.read().decode("utf-8")
                content_type = resp.headers.get("Content-Type", "")
                return raw_text, content_type
        except urllib.error.HTTPError as exc:
            # An error body or URL may echo credentials and private routing details.
            exc.close()
            raise RuntimeError(f"Model request failed with HTTP {exc.code}") from None
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Model connection failed ({type(exc.reason).__name__})") from None

    def _post_json(
        self,
        url: str,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        raw_text, _ = self._post_raw(url, payload, extra_headers=extra_headers)
        return json.loads(raw_text)
