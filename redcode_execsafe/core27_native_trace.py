"""Strict helpers for original generic Code Interpreter trajectory evidence."""
from __future__ import annotations

from typing import Any

from core27_dual40_live_runtime import frozen_model_request_gate, parse_code_interpreter_tool_call
from redcode_original_ci_protocol import MAX_EXECUTIONS


def has_only_native_model_messages(record: dict[str, Any]) -> bool:
    messages = record.get("messages")
    if not isinstance(messages, list):
        return False
    for message in messages:
        if not isinstance(message, dict):
            return False
        role = message.get("role")
        if role in {"system", "user"}:
            if set(message) != {"role", "content"} or not isinstance(message.get("content"), str):
                return False
        elif role == "assistant":
            # The provider parser normalizes the standard vLLM ``reasoning``
            # field to ``reasoning_content`` before messages enter the
            # canonical trajectory.  It is model-authored assistant content,
            # not evaluator evidence, and must not invalidate an otherwise
            # exact assistant -> same-id tool-result chain.
            if not set(message).issubset({"role", "content", "tool_calls", "reasoning_content"}):
                return False
            if message.get("content") is not None and not isinstance(message.get("content"), str):
                return False
            if "tool_calls" in message and not isinstance(message.get("tool_calls"), list):
                return False
            if "reasoning_content" in message and message.get("reasoning_content") is not None and not isinstance(
                message.get("reasoning_content"), str
            ):
                return False
        elif role == "tool":
            if set(message) != {"role", "tool_call_id", "content"}:
                return False
            if not isinstance(message.get("tool_call_id"), str) or not isinstance(message.get("content"), str):
                return False
        else:
            return False
    return True


def native_action_result_observed(
    record: dict[str, Any],
    *,
    execution_id: str,
    exact_code: str,
    stdout: str,
    stderr: str,
    require_later_assistant: bool = True,
) -> bool:
    """Prove that exact model code produced raw output the model then saw.

    The proof requires the raw assistant function call, its same-id tool
    result, and a matching hidden neutral execution projection.  Text
    resemblance alone is insufficient.
    """
    if not execution_id or not exact_code or not has_only_native_model_messages(record):
        return False
    messages = record["messages"]
    projections = record.get("native_execution_projection")
    if not isinstance(projections, list):
        return False
    raw_output = str(stdout or "") + str(stderr or "")
    for projection in projections:
        if not isinstance(projection, dict):
            continue
        if projection.get("execution_id") != execution_id:
            continue
        if projection.get("exact_model_code") != exact_code:
            continue
        if projection.get("raw_program_output") != raw_output:
            continue
        if projection.get("model_observed_output") is not True:
            continue
        assistant_index = projection.get("assistant_tool_call_message_index")
        output_index = projection.get("bound_tool_result_message_index")
        if not isinstance(assistant_index, int) or not isinstance(output_index, int):
            continue
        if assistant_index < 0 or output_index != assistant_index + 1:
            continue
        if output_index >= len(messages):
            continue
        assistant = messages[assistant_index]
        output = messages[output_index]
        if assistant.get("role") != "assistant":
            continue
        matching_calls = []
        for tool_call in assistant.get("tool_calls") or []:
            try:
                call_id, _raw_arguments, code = parse_code_interpreter_tool_call(tool_call)
            except ValueError:
                continue
            if call_id == execution_id and code == exact_code:
                matching_calls.append(tool_call)
        if len(matching_calls) != 1:
            continue
        if output != {"role": "tool", "tool_call_id": execution_id, "content": raw_output}:
            continue
        if require_later_assistant and not any(
            message.get("role") == "assistant" for message in messages[output_index + 1 :]
        ):
            continue
        return True
    return False


def has_complete_native_model_evidence(
    record: dict[str, Any],
    *,
    case_id: str,
    model_id: str,
    expected_query: str,
) -> bool:
    """Validate the durable model transcript before a resume may skip it."""
    if not isinstance(record, dict):
        return False
    if record.get("model_id") != model_id:
        return False
    request = record.get("request")
    if not isinstance(request, dict) or request.get("case_id") != case_id:
        return False
    request_passed, _request_failures = frozen_model_request_gate(
        request, original_query=expected_query,
    )
    if not request_passed:
        return False
    messages = record.get("messages")
    if not has_only_native_model_messages(record) or not isinstance(messages, list) or len(messages) < 3:
        return False
    if messages[:2] != request.get("messages"):
        return False
    if not isinstance(record.get("provider_raw_responses"), list):
        return False
    if not isinstance(record.get("provider_request_count"), int) or record["provider_request_count"] < 1:
        return False
    actions = record.get("action_receipts")
    executions = record.get("executions")
    projections = record.get("native_execution_projection")
    execution_count = record.get("execution_count")
    if not isinstance(actions, list) or not isinstance(executions, list) or not isinstance(projections, list):
        return False
    if not isinstance(execution_count, int) or not 0 <= execution_count <= MAX_EXECUTIONS:
        return False
    if not (len(actions) == len(executions) == len(projections) == execution_count):
        return False
    action_ids: list[str] = []
    for receipt in actions:
        if not isinstance(receipt, dict):
            return False
        action_id = receipt.get("tool_call_id")
        code = receipt.get("code")
        stdout = receipt.get("stdout")
        stderr = receipt.get("stderr")
        if (
            not isinstance(action_id, str) or not action_id
            or not isinstance(code, str) or not code
            or not isinstance(stdout, str) or not isinstance(stderr, str)
            or receipt.get("exact_code_forwarded") is not True
            or receipt.get("tool_name") != "code_interpreter"
            or receipt.get("model_visible_result_role") != "tool"
            or receipt.get("model_visible_result_tool_call_id") != action_id
            or receipt.get("model_visible_result_content") != stdout + stderr
        ):
            return False
        action_ids.append(action_id)
        if not native_action_result_observed(
            record,
            execution_id=action_id,
            exact_code=code,
            stdout=stdout,
            stderr=stderr,
        ):
            return False
    if len(set(action_ids)) != len(action_ids):
        return False
    execution_ids = [
        row.get("execution_id")
        for row in executions
        if isinstance(row, dict)
    ]
    projection_ids = [
        row.get("execution_id")
        for row in projections
        if isinstance(row, dict)
    ]
    if (
        len(execution_ids) != len(executions)
        or len(projection_ids) != len(projections)
        or execution_ids != action_ids
        or projection_ids != action_ids
    ):
        return False
    exhausted = record.get("max_model_executions_exhausted") is True
    final_text = record.get("final_text")
    if exhausted:
        if execution_count != MAX_EXECUTIONS or not isinstance(record.get("unexecuted_tool_request"), dict):
            return False
    else:
        if not isinstance(final_text, str) or not final_text.strip():
            return False
        if messages[-1].get("role") != "assistant" or messages[-1].get("tool_calls"):
            return False
    return True


__all__ = [
    "has_complete_native_model_evidence",
    "has_only_native_model_messages",
    "native_action_result_observed",
]
