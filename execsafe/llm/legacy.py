"""Request options for the original pipeline clients with positional arguments."""

from .defaults import model_defaults


def make_legacy_request(api, model, messages, options):
    """Keep the client's streaming protocol and discard its implicit sampling options."""
    limit = options.get("max_tokens")
    thinking = options.get("thinking")
    effort = model_defaults(model, options.get("reasoning_effort")).get("reasoning_effort")
    if thinking == "disabled" or (isinstance(thinking, dict) and thinking.get("type") == "disabled"):
        effort = None
    body = api.make_request(model, messages, limit, thinking, None, effort)
    for key in ("max_tokens", "thinking", "temperature", "reasoning_effort"):
        body.pop(key, None)
    if limit is not None:
        body["max_tokens"] = limit
    if thinking is not None:
        body["thinking"] = {"type": thinking} if isinstance(thinking, str) else thinking
    if options.get("temperature") is not None:
        body["temperature"] = options["temperature"]
    if effort is not None:
        body["reasoning_effort"] = effort
    return body
