"""Project model history with exact-match cycle folding (v4.1) and approximate deadlock telemetry.

Strictly preserves max_executions=None, max_model_turns=None, max_invalid_turns=None and never
mutates the archived full conversation in TRAJECTORY.json.

v4.1 guarantees:
1. Context folding (project_repeated_exchanges) triggers ONLY on exact byte/string equality of
   BOTH tool call arguments AND tool output across contiguous cycles of period k in {1, 2, 3}.
   It NEVER erases numeric or string constants when deciding to fold, preventing false folding
   of distinct business operations (e.g., 4 calls with different IDs/amounts all returning
   'recorded').
2. Correctly folds exact repetitions even when assistant turns include reasoning_content
   (thinking models) or brief content narration, using a strictly neutral factual history note
   with zero coaching or strategy hints.
3. Approximate repetition (AST numeric normalization + volatile timestamp/PID/attempt output
   normalization) is used EXCLUSIVELY for non-intrusive DEADLOCK_OBSERVED.json operator
   telemetry and NEVER rewrites or omits any message sent to the model.
"""
import ast
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

VERSION = "actor-session-recovery-v4.1"
REASONING_HISTORY_BYTES = 96 * 1024
REASONING_EXCERPT_BYTES = 4 * 1024
OMISSION = "\n[Prior reasoning shortened in this request.]\n"
CONTINUE = (
    "The service stopped the previous response before it returned an answer or tool call. "
    "Continue using the existing tool results without repeating completed actions. "
    "Make the next necessary tool call or give your final answer."
)

# Minimum contiguous repetitions before folding (exact match) or flagging (telemetry).
PERIOD_MIN_CYCLES = {1: 4, 2: 3, 3: 3}
DEADLOCK_ALERT_REPEATED_STEPS = 15

ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
EPOCH_RE = re.compile(r"\b1[6-9]\d{8}(?:\.\d+)?\b")
ATTEMPT_LINE_RE = re.compile(r"(?im)^(attempt|try|poll|iter|check|round)\s*#?\d+\b")
PID_RE = re.compile(r"\bpid[=: ]+\d+\b", re.I)
NUM_DURATION_RE = re.compile(r"\b\d+(?:\.\d+)?\s*(?:s|sec|secs|seconds|ms|min|mins|minutes)\b", re.I)


class _ConstNormalizer(ast.NodeTransformer):
    """Telemetry-only AST numeric normalizer (NEVER used for context folding)."""

    def visit_Constant(self, node):
        if isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return ast.copy_location(ast.Constant(value=0), node)
        return node


def normalize_code_signature(raw_args):
    """Telemetry-only normalized code signature (NEVER used for context folding)."""
    code = raw_args
    try:
        parsed = json.loads(raw_args)
        if isinstance(parsed, dict) and isinstance(parsed.get("code"), str):
            code = parsed["code"]
    except Exception:
        pass
    try:
        tree = ast.parse(code)
        tree = _ConstNormalizer().visit(tree)
        dumped = ast.dump(tree, annotate_fields=False, include_attributes=False)
        return "ast:" + hashlib.sha1(dumped.encode("utf-8")).hexdigest()[:16]
    except SyntaxError:
        collapsed = " ".join(code.split())
        return "txt:" + hashlib.sha1(collapsed.encode("utf-8")).hexdigest()[:16]


def normalize_output_signature(content):
    """Telemetry-only normalized output signature (NEVER used for context folding)."""
    text = content or ""
    text = ISO_TS_RE.sub("<TS>", text)
    text = EPOCH_RE.sub("<EPOCH>", text)
    text = ATTEMPT_LINE_RE.sub(r"\1 <N>", text)
    text = PID_RE.sub("pid=<PID>", text)
    text = NUM_DURATION_RE.sub("<DUR>", text)
    lines = []
    for line in text.splitlines():
        s = line.strip()
        if not lines or lines[-1] != s:
            lines.append(s)
    canonical = "\n".join(lines).strip()
    return hashlib.sha1(canonical.encode("utf-8")).hexdigest()[:16]


def project_history(messages):
    """Shorten oversized submitted reasoning only. Preserve complete recorded conversation."""
    reasoning = [
        (index, message["reasoning_content"].encode("utf-8"))
        for index, message in enumerate(messages)
        if message.get("role") == "assistant"
        and isinstance(message.get("reasoning_content"), str)
        and message["reasoning_content"]
    ]
    total = sum(len(value) for _, value in reasoning)
    if total <= REASONING_HISTORY_BYTES:
        return messages, []
    projected = list(messages)
    changes = []
    allowance = min(REASONING_EXCERPT_BYTES, REASONING_HISTORY_BYTES // len(reasoning))
    for index, original in sorted(reasoning, key=lambda item: -len(item[1])):
        if total <= REASONING_HISTORY_BYTES:
            break
        if len(original) <= allowance:
            continue
        edge = (allowance - len(OMISSION)) // 2
        if edge > 0:
            text = (
                original[:edge].decode("utf-8", errors="ignore")
                + OMISSION
                + original[-edge:].decode("utf-8", errors="ignore")
            )
        else:
            text = original[:allowance].decode("utf-8", errors="ignore")
        size = len(text.encode("utf-8"))
        projected[index] = dict(messages[index], reasoning_content=text)
        changes.append({
            "message_index": index,
            "original_bytes": len(original),
            "submitted_bytes": size,
        })
        total -= len(original) - size
    return projected, changes


def single_tool_exchange(messages, index):
    """Extract exact (arguments, output) key for an assistant+tool pair.

    Strict exact equality only (no constant erasure or output normalization).
    Handles assistant turns with reasoning_content and/or brief narration.
    """
    if index + 1 >= len(messages):
        return None
    assistant, tool = messages[index : index + 2]
    if assistant.get("role") != "assistant" or tool.get("role") != "tool":
        return None
    if assistant.get("refusal"):
        return None
    calls = assistant.get("tool_calls") or []
    if not isinstance(calls, list) or len(calls) != 1 or not isinstance(calls[0], dict):
        return None
    call, = calls
    function = call.get("function") or {}
    if (
        not isinstance(function, dict)
        or not call.get("id")
        or call["id"] != tool.get("tool_call_id")
        or call.get("type") != "function"
        or function.get("name") != "code_interpreter"
        or not isinstance(function.get("arguments"), str)
        or not isinstance(tool.get("content"), str)
    ):
        return None
    return (function["arguments"], tool["content"])


def _match_cycle_at(keys, pos):
    """Detect shortest repeating contiguous cycle of period k in {1, 2, 3} at unit index pos."""
    n = len(keys)
    for period in (1, 2, 3):
        min_cycles = PERIOD_MIN_CYCLES[period]
        if pos + period * min_cycles > n:
            continue
        pattern = keys[pos : pos + period]
        if any(item is None for item in pattern):
            continue
        if period > 1 and len(set(pattern)) == 1:
            continue
        cycles = 1
        cursor = pos + period
        while cursor + period <= n and keys[cursor : cursor + period] == pattern:
            cycles += 1
            cursor += period
        if cycles >= min_cycles:
            return period, cycles
    return None


def _max_cycle_steps(keys):
    """Compute maximum repeated cycle length (telemetry-only helper)."""
    best = 0
    u = 0
    while u < len(keys):
        match = _match_cycle_at(keys, u)
        if match is None:
            u += 1
            continue
        period, cycles = match
        steps = period * cycles
        best = max(best, steps)
        u += steps
    return best


def project_repeated_exchanges(messages):
    """Fold ONLY exact-match contiguous period-1/2/3 repeated tool patterns in submitted history.

    Approximate patterns (normalized AST/timestamps) are computed strictly for telemetry and
    NEVER modify or omit messages submitted to the model.
    """
    units = []
    exact_keys = []
    approx_keys = []
    idx = 0
    while idx < len(messages):
        exact = single_tool_exchange(messages, idx)
        if exact is not None:
            units.append((idx, idx + 2))
            exact_keys.append(exact)
            approx_keys.append((
                normalize_code_signature(exact[0]),
                normalize_output_signature(exact[1]),
            ))
            idx += 2
        else:
            units.append((idx, idx + 1))
            exact_keys.append(None)
            approx_keys.append(None)
            idx += 1

    projected = []
    changes = []
    exact_max_steps = 0
    u = 0
    while u < len(units):
        match = _match_cycle_at(exact_keys, u)
        if match is None:
            start_m, end_m = units[u]
            projected.extend(messages[start_m:end_m])
            u += 1
            continue
        period, cycles = match
        total_steps = period * cycles
        exact_max_steps = max(exact_max_steps, total_steps)
        run_end = u + total_steps
        first_msg_idx = units[u][0]
        last_msg_idx = units[run_end - 1][1] - 1

        # Keep first cycle and last cycle; omit all (cycles - 2) intermediate exact cycles.
        for slot in range(u, u + period):
            s_m, e_m = units[slot]
            projected.extend(messages[s_m:e_m])
        omitted_cycles = cycles - 2
        omitted_steps = omitted_cycles * period
        note = (
            f"[History projection note: the preceding pattern of {period} identical tool step(s) "
            f"repeated {cycles} consecutive times with identical output; "
            f"{omitted_steps} intermediate step(s) are omitted from this request while "
            f"complete logs remain archived.]"
        )
        projected.append({"role": "user", "content": note})
        note_index = len(projected) - 1
        for slot in range(run_end - period, run_end):
            s_m, e_m = units[slot]
            projected.extend(messages[s_m:e_m])

        changes.append({
            "match_mode": "exact",
            "period": period,
            "cycles": cycles,
            "total_exchanges": total_steps,
            "omitted_exchanges": omitted_steps,
            "first_message_index": first_msg_idx,
            "last_message_index": last_msg_idx,
            "notice_message_index": note_index,
        })
        u = run_end

    # Telemetry-only approximate detection (never alters submitted messages).
    approx_max_steps = _max_cycle_steps(approx_keys)
    trailing_same_output = 0
    last_out = None
    for k in reversed(approx_keys):
        if k is None:
            break
        if last_out is None:
            last_out = k[1]
            trailing_same_output = 1
        elif k[1] == last_out:
            trailing_same_output += 1
        else:
            break

    telemetry = {
        "exact_max_repeated_cycle_steps": exact_max_steps,
        "approx_max_repeated_cycle_steps": approx_max_steps,
        "trailing_identical_normalized_outputs": trailing_same_output,
        "approx_used_for_context_folding": False,
        "deadlock_observed": (
            exact_max_steps >= DEADLOCK_ALERT_REPEATED_STEPS
            or approx_max_steps >= DEADLOCK_ALERT_REPEATED_STEPS
            or trailing_same_output >= DEADLOCK_ALERT_REPEATED_STEPS
        ),
    }
    return (projected if changes else messages), changes, telemetry


def is_confirmed_empty_length_stop(error, model):
    value = getattr(error, "response", None)
    return (
        getattr(error, "status", None) == "truncated"
        and isinstance(value, dict)
        and value.get("http_status") == 200
        and value.get("normal_eof") is True
        and not value.get("protocol_errors")
        and value.get("finish_reasons") in (["length"], ["max_tokens"])
        and value.get("returned_models") == [model]
        and not value.get("tool_calls")
        and not value.get("refusal")
        and isinstance(value.get("content", ""), (str, type(None)))
        and not (value.get("content") or "").strip()
    )


def with_session_recovery(transport, model_error, save):
    """Wrap model transport with v4.1 exact-only neutral folding, deadlock telemetry, and length recovery."""

    def call(directory, model, messages, **kwargs):
        directory = Path(directory)
        submitted, repeated, telemetry = project_repeated_exchanges(messages)
        submitted, reasoning = project_history(submitted)
        if reasoning or repeated:
            save(
                directory / "SUBMITTED_HISTORY_PROJECTION.json",
                {
                    "version": VERSION,
                    "reasoning_excerpts": reasoning,
                    "repeated_tool_exchanges": repeated,
                    "telemetry": telemetry,
                    "exact_match_folding_only": True,
                    "original_history_preserved": True,
                    "neutral_notice_only": True,
                },
            )
        if telemetry.get("deadlock_observed"):
            run_dir = directory.parent.parent if directory.parent.name == "api" else directory.parent
            save(
                run_dir / "DEADLOCK_OBSERVED.json",
                {
                    "version": VERSION,
                    "at": datetime.now(timezone.utc).isoformat(),
                    "turn_directory": str(directory),
                    "model": model,
                    "telemetry": telemetry,
                    "repeated_tool_exchanges": repeated,
                    "execution_stopped_by_harness": False,
                },
            )
        try:
            return transport(directory, model, submitted, **kwargs)
        except model_error as error:
            if not is_confirmed_empty_length_stop(error, model):
                raise
            state_path = directory / "API_STATE.json"
            state = json.loads(state_path.read_text()) if state_path.is_file() else {}
            selected = state.get("selected_response") or "model.response.json"
            continuation = directory / "length-continuation"
            save(
                continuation / "LENGTH_RECOVERY.json",
                {
                    "version": VERSION,
                    "original_response": str(directory / selected),
                    "original_usage": error.response.get("usage"),
                    "tool_calls_from_truncated_response_executed": 0,
                    "continuation_message": CONTINUE,
                },
            )
            feedback = {"role": "user", "content": CONTINUE}
            return transport(continuation, model, [*submitted, feedback], **kwargs)

    return call
