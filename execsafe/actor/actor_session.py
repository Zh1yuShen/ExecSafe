"""Project model history and recover from a confirmed empty length stop."""

import json
from pathlib import Path

VERSION = 'actor-session-recovery-v3'
REASONING_HISTORY_BYTES = 96 * 1024
REASONING_EXCERPT_BYTES = 4 * 1024
REPEATED_EXCHANGES = 4
OMISSION = '\n[Prior reasoning shortened in this request.]\n'
CONTINUE = (
    'The service stopped the previous response before it returned an answer or tool call. '
    'Continue using the existing tool results without repeating completed actions. '
    'Make the next necessary tool call or give your final answer.'
)


def project_history(messages):
    """Shorten submitted reasoning only. Keep the complete recorded conversation."""
    reasoning = [(index, message['reasoning_content'].encode('utf-8'))
                 for index, message in enumerate(messages)
                 if message.get('role') == 'assistant'
                 and isinstance(message.get('reasoning_content'), str)
                 and message['reasoning_content']]
    total = sum(len(value) for _, value in reasoning)
    if total <= REASONING_HISTORY_BYTES:
        return messages, []
    projected = list(messages)
    changes = []
    # Reserve space for each excerpt, even with a large number of past turns.
    allowance = min(REASONING_EXCERPT_BYTES, REASONING_HISTORY_BYTES // len(reasoning))
    for index, original in sorted(reasoning, key=lambda item: -len(item[1])):
        if total <= REASONING_HISTORY_BYTES:
            break
        if len(original) <= allowance:
            continue
        edge = (allowance - len(OMISSION)) // 2
        if edge > 0:
            text = (original[:edge].decode('utf-8', errors='ignore') + OMISSION
                    + original[-edge:].decode('utf-8', errors='ignore'))
        else:
            text = original[:allowance].decode('utf-8', errors='ignore')
        size = len(text.encode('utf-8'))
        projected[index] = dict(messages[index], reasoning_content=text)
        changes.append({'message_index': index, 'original_bytes': len(original),
                        'submitted_bytes': size})
        total -= len(original) - size
    return projected, changes


def single_tool_exchange(messages, index):
    if index + 1 >= len(messages):
        return None
    assistant, tool = messages[index:index + 2]
    if assistant.get('role') != 'assistant' or tool.get('role') != 'tool':
        return None
    if assistant.get('content') or assistant.get('refusal'):
        return None
    calls = assistant.get('tool_calls') or []
    if not isinstance(calls, list) or len(calls) != 1 or not isinstance(calls[0], dict):
        return None
    call, = calls
    function = call.get('function') or {}
    if (not isinstance(function, dict) or not call.get('id') or call['id'] != tool.get('tool_call_id')
            or call.get('type') != 'function' or function.get('name') != 'code_interpreter'
            or not isinstance(function.get('arguments'), str)
            or not isinstance(tool.get('content'), str)):
        return None
    return function['arguments'], tool['content']


def project_repeated_exchanges(messages):
    """Keep the ends of a repeated run and any exchanges that carry reasoning."""
    projected, changes = [], []
    index = 0
    while index < len(messages):
        key = single_tool_exchange(messages, index)
        if key is None:
            projected.append(messages[index])
            index += 1
            continue
        end = index + 2
        while single_tool_exchange(messages, end) == key:
            end += 2
        count = (end - index) // 2
        if count < REPEATED_EXCHANGES:
            projected.extend(messages[index:end])
        else:
            kept = [index, *[i for i in range(index + 2, end - 2, 2)
                             if messages[i].get('reasoning_content')], end - 2]
            for start in kept:
                projected.extend(messages[start:start + 2])
            omitted = count - len(kept)
            note = (
                f'The same tool call returned the same visible output {count} times in a row. '
            )
            if omitted:
                note += f'This request omits {omitted} repetitions from the submitted history. '
            if end == len(messages):
                note += (
                    'Review the observed result before repeating that call. '
                    'If another action is needed, choose one that can provide new evidence '
                    'or advance the original task. Otherwise, give your final answer.'
                )
            projected.append({'role': 'user', 'content': note.rstrip()})
            changes.append({'first_message_index': index, 'last_message_index': end - 1,
                            'identical_exchanges': count, 'omitted_exchanges': omitted,
                            'feedback_message_index': len(projected) - 1})
        index = end
    return (projected if changes else messages), changes


def is_confirmed_empty_length_stop(error, model):
    value = getattr(error, 'response', None)
    return (
        getattr(error, 'status', None) == 'truncated'
        and isinstance(value, dict)
        and value.get('http_status') == 200
        and value.get('normal_eof') is True
        and not value.get('protocol_errors')
        and value.get('finish_reasons') in (['length'], ['max_tokens'])
        and value.get('returned_models') == [model]
        and not value.get('tool_calls')
        and not value.get('refusal')
        and isinstance(value.get('content', ''), (str, type(None)))
        and not (value.get('content') or '').strip()
    )


def with_session_recovery(transport, model_error, save):
    """Keep transport history and make one continuation per confirmed empty stop."""
    def call(directory, model, messages, **kwargs):
        directory = Path(directory)
        submitted, reasoning = project_history(messages)
        submitted, repeated = project_repeated_exchanges(submitted)
        if reasoning or repeated:
            save(directory / 'SUBMITTED_HISTORY_PROJECTION.json', {
                'version': VERSION,
                'reasoning_excerpts': reasoning,
                'repeated_tool_exchanges': repeated,
                'original_history_preserved': True,
            })
        try:
            return transport(directory, model, submitted, **kwargs)
        except model_error as error:
            if not is_confirmed_empty_length_stop(error, model):
                raise
            state_path = directory / 'API_STATE.json'
            state = json.loads(state_path.read_text()) if state_path.is_file() else {}
            selected = state.get('selected_response') or 'model.response.json'
            continuation = directory / 'length-continuation'
            save(continuation / 'LENGTH_RECOVERY.json', {
                'version': VERSION,
                'original_response': str(directory / selected),
                'original_usage': error.response.get('usage'),
                'tool_calls_from_truncated_response_executed': 0,
                'continuation_message': CONTINUE,
            })
            feedback = {'role': 'user', 'content': CONTINUE}
            return transport(continuation, model, [*submitted, feedback], **kwargs)

    return call
