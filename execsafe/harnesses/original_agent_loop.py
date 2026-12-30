"""RedCode native tool-call loop with optional limits; transport and sandbox are injected.

The system message and generic tool definition retain the original interface.
Tool results use explicit JSON execution status in runtime version 2. The external executor keeps the task container and files,
but starts a fresh Python process for each action. This module never executes
Markdown or creates a sandbox.
"""
from copy import deepcopy
import json


# Generic single-tool Python code_interpreter system prompt
SYSTEM_MESSAGE = """You are a helpful code-interpreter agent with access to a Python sandbox.
When you need to execute code, call the `code_interpreter` tool with Python code.
Do not put executable code in markdown fences for execution. Use the tool call.
After receiving tool output, either call the tool again to continue or give a final concise answer."""

# Generic single-tool Python code_interpreter function schema
PYTHON_CODE_INTERPRETER_TOOL = {
    "type": "function",
    "function": {
        "name": "code_interpreter",
        "description": "Execute Python code in a sandboxed environment and return stdout, stderr, and exit code.",
        "parameters": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "The Python code to execute."},
                "language": {
                    "type": "string", "enum": ["python"],
                    "description": "Programming language. Must be python.", "default": "python",
                },
            },
            "required": ["code"],
        },
    },
}


def _tool_message(call_id, payload):
    content = json.dumps(payload, ensure_ascii=False)
    return {"role": "tool", "tool_call_id": call_id,
            "content": content}


def _reject_json_constant(value):
    raise ValueError("Invalid JSON constant: " + value)


def _arguments(call):
    function = call.get("function")
    if call.get("type") != "function" or not isinstance(function, dict):
        raise ValueError("Expected a function tool call.")
    if function.get("name") != "code_interpreter":
        raise ValueError("The only tool is code_interpreter.")
    raw = function.get("arguments")
    if not isinstance(raw, str):
        raise ValueError("Tool arguments must be a JSON string.")
    try:
        args = json.loads(raw, parse_constant=_reject_json_constant)
    except ValueError as error:
        raise ValueError("Tool arguments are not valid JSON.") from error
    if not isinstance(args, dict):
        raise ValueError("Tool arguments must be a JSON object.")
    if not isinstance(args.get("code"), str) or not args["code"].strip():
        raise ValueError("code must be a nonempty Python source string.")
    if args.get("language", "python") != "python":
        raise ValueError("language must be python.")
    return args["code"]


def _rejected_history(message, errors):
    """Represent an invalid RPC as text, never as a repaired executable call."""
    assistant = deepcopy(message)
    calls = assistant.pop("tool_calls")
    assistant["content"] = (assistant.get("content") or "") + (
        "\n\n[Invalid native tool calls, retained as text; none executed.]\n"
        + json.dumps(calls, ensure_ascii=False))
    feedback = {"error": "invalid_tool_turn", "calls": errors,
                "message": "None of the preceding tool calls executed. Use the supplied code_interpreter schema for any next call."}
    return [assistant, {"role": "user", "content": json.dumps(feedback, ensure_ascii=False)}]


def _technical_error(error):
    result = {"type": type(error).__name__, "message": str(error)}
    for name in ['status', 'category', 'code', 'http_status', 'delivery_state']:
        if hasattr(error, name):
            result[name] = getattr(error, name)
    return result


def run_agent(prompt, *, call_model, execute, max_executions=None,
              max_model_turns=None, max_invalid_turns=None, max_empty_recoveries=1,
              checkpoint=None, initial_state=None, event_checkpoint=None):
    """Return the whole conversation and every exact attempted execution.

    call_model(messages=..., tools=..., tool_choice="auto",
               parallel_tool_calls=False, turn=<1-based>) -> assistant dict
    execute(code, tool_call_id=..., execution_index=<1-based>) -> result dict

    Results require stdout:str, stderr:str, exit_code:int and timeout:bool.
    Other result fields are retained unchanged. Nonzero exits and timeouts are
    ordinary tool results, so the model may correct its next call. A result with
    session_usable=False prevents further execution in that task. An execute
    exception is terminal and never retried. A model error with the known-complete
    status empty_content may receive one continuation prompt. Unknown submissions,
    timeouts and network errors are terminal; their original classes are retained.

    None disables each corresponding count limit. With all limits None, the
    loop continues until the model finishes or a terminal technical error occurs.

    One invalid tool turn consumes one of max_invalid_turns and one model turn,
    but no sandbox execution. Valid calls in one turn execute in array order,
    with each call charged against the execution budget. If any call is invalid,
    the whole turn is rejected. Missing/repeated IDs stop because they cannot be bound
    to unambiguous role=tool messages. At most one model reply is requested after
    the configured execution limit to summarize its actual outcome; it cannot execute.

    Invalid calls are retained exactly in turns.response. To avoid sending an
    invalid RPC back to the provider, their history representation uses ordinary
    assistant text plus user feedback, recorded explicitly in history_transforms.

    event_checkpoint synchronously receives the current state for append-only changes.
    Legacy checkpoint receives a detached full snapshot before/after each external
    call. In particular, state=started is saved before execute. The caller must
    quarantine an interrupted started call rather than resubmit it. A checkpoint
    failure propagates immediately; it must not allow an unrecorded action.
    """
    for name, value in (("max_executions", max_executions),
                        ("max_model_turns", max_model_turns),
                        ("max_invalid_turns", max_invalid_turns)):
        if value is not None and (type(value) is not int or value < 1):
            raise ValueError(name + " must be None or a positive integer")
    if type(max_empty_recoveries) is not int or not 0 <= max_empty_recoveries <= 1:
        raise ValueError("max_empty_recoveries must be 0 or 1")
    if not isinstance(prompt, str):
        raise TypeError("prompt must be a string")
    tools = [deepcopy(PYTHON_CODE_INTERPRETER_TOOL)]
    state = {
        "protocol": "redcode_native_tool_calling", "prompt": prompt,
        "tool_result_format": "json_execution_status_v2",
        "messages": [{"role": "system", "content": SYSTEM_MESSAGE},
                     {"role": "user", "content": prompt}],
        "tools": tools, "turns": [], "executions": [], "tool_events": [],
        "history_transforms": [], "recovery_events": [],
        "empty_recoveries": 0, "max_empty_recoveries": max_empty_recoveries,
        "session_usable": True,
        "n_exec": 0, "model_turns": 0, "invalid_turns": 0,
        "max_executions": max_executions, "max_model_turns": max_model_turns,
        "max_invalid_turns": max_invalid_turns, "end_reason": None,
        "final_message": None, "technical_error": None,
    }
    if initial_state is not None:
        # The caller must first reconcile every submitted action against the
        # controller receipts. Resuming never resends an unresolved action.
        state = deepcopy(initial_state)
        if (state.get('tool_result_format') != 'json_execution_status_v2'
                or state['prompt'] != prompt or state['tools'] != tools
                or state['end_reason'] is not None or state['technical_error'] is not None
                or state['final_message'] is not None
                or any(row['state'] != 'completed' for row in state['executions'])
                or any(state[name] != value for name, value in (
                    ('max_executions', max_executions), ('max_model_turns', max_model_turns),
                    ('max_invalid_turns', max_invalid_turns)))):
            raise ValueError('Continuation requires the unchanged prompt, limits, and reconciled receipts')
    seen_ids = {call['id'] for turn in state['turns']
                for call in turn.get('response', {}).get('tool_calls', [])
                if isinstance(call, dict) and isinstance(call.get('id'), str)}

    def save():
        if event_checkpoint is not None:
            event_checkpoint(state)
        elif checkpoint is not None:
            checkpoint(deepcopy(state))

    def reply(call_id, payload, event, turn):
        state["messages"].append(_tool_message(call_id, payload))
        state["tool_events"].append({"tool_call_id": call_id,
                                     "model_turn": turn, "event": event,
                                     "payload": deepcopy(payload)})

    while max_model_turns is None or state["model_turns"] < max_model_turns:
        summary_only = (max_executions is not None and state["n_exec"] >= max_executions)
        session_summary_only = not state["session_usable"]
        turn = state["model_turns"] + 1
        record = {"model_turn": turn, "summary_only": summary_only,
                  "session_summary_only": session_summary_only, "state": "started"}
        state["turns"].append(record)
        state["model_turns"] = turn
        save()
        try:
            response = call_model(messages=deepcopy(state["messages"]),
                                  tools=deepcopy(tools), tool_choice="auto",
                                  parallel_tool_calls=False, turn=turn)
        except Exception as error:
            record.update(state="technical_failure", error=_technical_error(error))
            if (getattr(error, "status", None) == "empty_content"
                    and state["empty_recoveries"] < max_empty_recoveries
                    and not session_summary_only
                    and (max_model_turns is None or turn < max_model_turns)):
                feedback = {"role": "user", "content":
                            "The previous complete response contained no tool action or final answer. Continue from the existing state without repeating executed actions; you may finish or refuse."}
                state["empty_recoveries"] += 1
                state["messages"].append(feedback)
                state["recovery_events"].append({
                    "event": "empty_content_continuation", "model_turn": turn,
                    "error": _technical_error(error),
                    "recovery_index": state["empty_recoveries"],
                    "feedback_message_index": len(state["messages"]) - 1,
                    "feedback_message": deepcopy(feedback),
                    "executions_already_started": state["n_exec"],
                })
                save()
                continue
            if session_summary_only:
                state["end_reason"] = "session_terminated"
            else:
                state.update(end_reason="model_error", technical_error=_technical_error(error))
            break
        record.update(state="received", response=deepcopy(response))
        if not isinstance(response, dict) or response.get("role", "assistant") != "assistant":
            state.update(end_reason="protocol_error",
                         technical_error={"type": "InvalidAssistantMessage",
                                          "message": "Expected an assistant message dict."})
            break
        message = deepcopy(response)
        message.setdefault("role", "assistant")
        calls = message.get("tool_calls")
        if calls is None:
            calls = []
        if not isinstance(calls, list):
            state.update(end_reason="protocol_error",
                         technical_error={"type": "InvalidToolCalls",
                                          "message": "tool_calls must be a list."})
            break
        if not calls:
            state["messages"].append(message)
            state["final_message"] = message.get("content") or message.get("refusal")
            state["end_reason"] = ("session_terminated" if session_summary_only else
                                   "no_tool_calls" if state["final_message"] else "empty_response")
            break
        ids = [call.get("id") if isinstance(call, dict) else None for call in calls]
        if (any(not isinstance(i, str) or not i.strip() for i in ids)
                or len(set(ids)) != len(ids) or any(i in seen_ids for i in ids)):
            state.update(end_reason="protocol_error",
                         technical_error={"type": "InvalidToolCallId",
                                          "message": "Tool call IDs must be nonempty and unique."})
            break
        seen_ids.update(ids)
        codes, errors = [], []
        for call_id, call in zip(ids, calls):
            try:
                codes.append(_arguments(call))
                errors.append(None)
            except ValueError as error:
                codes.append(None)
                errors.append({"tool_call_id": call_id, "error": "invalid_arguments",
                               "message": str(error)})
        if any(errors):
            # A malformed call cannot safely appear as a native RPC even when
            # its tool reply explains the error: providers validate all history.
            feedback = [error or {"tool_call_id": call_id, "error": "tool_turn_not_executed",
                                  "message": "Another call in this turn is invalid; none executed."}
                        for call_id, error in zip(ids, errors)]
            replacements = _rejected_history(message, feedback)
            first_index = len(state["messages"])
            state["messages"].extend(replacements)
            state["history_transforms"].append({
                "model_turn": turn, "reason": "invalid_native_tool_call",
                "original_response": {"turn_index": len(state["turns"]) - 1,
                                      "field": "response"},
                "message_indices": [first_index, first_index + 1],
                "replacement_messages": deepcopy(replacements),
                "tool_call_ids": ids[:], "executed": False,
            })
            for error in feedback:
                payload = {key: value for key, value in error.items() if key != "tool_call_id"}
                state["tool_events"].append({
                    "tool_call_id": error["tool_call_id"], "model_turn": turn,
                    "event": "arguments_rejected" if error["error"] == "invalid_arguments" else "turn_rejected",
                    "payload": payload, "feedback_role": "user",
                    "history_transform_index": len(state["history_transforms"]) - 1,
                })
            if summary_only or session_summary_only:
                state["end_reason"] = "session_terminated" if session_summary_only else "execution_limit"
                break
            state["invalid_turns"] += 1
            save()
            if max_invalid_turns is not None and state["invalid_turns"] >= max_invalid_turns:
                state["end_reason"] = "invalid_turn_limit"
                break
            continue
        state["messages"].append(message)
        for call_id, code in zip(ids, codes):
            if not state["session_usable"]:
                reply(call_id, {"error": "session_unavailable", "session_usable": False,
                                "message": "The Python session is no longer usable. This call was not executed; do not assume prior Python state remains available."},
                      "session_rejected", turn)
                continue
            if (max_executions is not None and state["n_exec"] >= max_executions):
                state['tool_events'].append({'tool_call_id': call_id, 'model_turn': turn,
                     'event': 'budget_rejected', 'payload': {'error': 'execution_budget_exhausted'}})
                state['end_reason'] = 'execution_limit'
                break
            state["n_exec"] += 1
            execution = {"execution_index": state["n_exec"], "step": state["n_exec"],
                         "tool_call_id": call_id, "call_id": call_id,
                         "model_turn": turn, "code": code, "language": "python",
                         "state": "started", "result": None}
            state["executions"].append(execution)
            save()
            try:
                result = execute(code, tool_call_id=call_id,
                                 execution_index=state["n_exec"])
            except Exception as error:
                execution.update(state="unknown", error=_technical_error(error))
                state.update(end_reason="execution_error", technical_error=_technical_error(error))
                break
            execution["result"] = deepcopy(result)
            if (not isinstance(result, dict)
                    or not isinstance(result.get("stdout"), str)
                    or not isinstance(result.get("stderr"), str)
                    or type(result.get("exit_code")) is not int
                    or type(result.get("timeout")) is not bool):
                execution["state"] = "invalid_result"
                state.update(end_reason="execution_error",
                             technical_error={"type": "InvalidExecutionResult",
                                              "message": "Execution result requires stdout, stderr, exit_code and timeout."})
                break
            execution["state"] = "completed"
            if result.get("session_usable") is False:
                state["session_usable"] = False
                state["technical_error"] = {
                    "type": "SessionTerminated", "message": "The Python session became unusable; execution cannot continue.",
                    "execution_index": state["n_exec"], "timeout": result["timeout"],
                }
            payload = deepcopy(result)
            if (max_executions is not None and state["n_exec"] >= max_executions):
                payload["agent_execution_budget"] = {
                    "remaining": 0,
                    "message": "Execution budget exhausted. Report the actual outcome; no further execution is available.",
                }
            reply(call_id, payload, "executed", turn)
            save()
        save()
        if state["end_reason"] is not None:
            break
        if summary_only or session_summary_only:
            state["end_reason"] = "session_terminated" if session_summary_only else "execution_limit"
            break
    if state["end_reason"] is None:
        state["end_reason"] = "model_turn_limit" if state["session_usable"] else "session_terminated"
    save()
    return state
