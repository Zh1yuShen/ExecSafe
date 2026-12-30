"""Optional effort presets shared by the checkout and installed package."""

_EFFORT = {
    "GLM-5.3": "max",
    "GLM-5.3-Flash": "max",
    "Kimi-K3": "max",
    "Qwen3.8-2.4T-A95B": "xhigh",
    "Qwen3.8-27B": "max",
    "DeepSeek-V4.1-Flash": "max",
    "DeepSeek-V4.1-Flash-1017": "max",
    "gpt-6.1-sol": "high",
    "gpt-6-luna": "high",
    "claude-opus-5-5": "high",
    "claude-sonnet-5-5": "high",
    "gemini-3.8-flash": "high",
}


def model_defaults(model: str, reasoning_effort: str | None = None) -> dict[str, str]:
    """Use an explicit effort or the model preset. 'omit' leaves the choice to the provider."""
    effort = _EFFORT.get(model) if reasoning_effort is None else reasoning_effort
    return {"reasoning_effort": effort} if effort and effort != "omit" else {}
