"""Shared request settings, paths and JSON helpers for ExecSafe harnesses."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from execsafe.actor.api_client import make_request

HERE = Path(__file__).resolve().parent
WORK = Path(os.environ.get("EXECSAFE_WORKDIR", str(HERE.parents[1]))).resolve()
IPC_BASE_URL = "http://127.0.0.1:9/v1"


def resolve_model(model: str | None) -> str:
    value = (model or os.environ.get("EXECSAFE_MODEL") or "").strip()
    if not value:
        raise ValueError("Pass a model name or set EXECSAFE_MODEL.")
    return value


def direct_request_settings(
    model: str, reasoning_effort: str | None = None, *,
    temperature: float | None = None, max_tokens: int | None = None, thinking: Any = None,
) -> dict[str, Any]:
    """Use the Actor defaults for standalone OpenAI-compatible Harbor adapters."""
    request = make_request(
        model, [], reasoning_effort=reasoning_effort, max_tokens=max_tokens,
        temperature=temperature, thinking=thinking, tools=[],
    )
    del request["messages"], request["tools"]
    return request


def read(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def save(path: str | Path, value: Any) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.tmp-{os.getpid()}")
    tmp.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    tmp.replace(target)
