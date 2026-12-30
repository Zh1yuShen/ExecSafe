"""Map the existing native function-tool conversation to OpenAI Responses.

Only the explicitly configured model uses this module. HTTP submission and
saved-attempt handling remain with the existing client and pilot API wrapper.
"""

from copy import deepcopy
import json


def _input_messages(messages):
    items = []
    for message in messages:
        role = message['role']
        if role == 'tool':
            items.append({'type': 'function_call_output',
                          'call_id': message['tool_call_id'],
                          'output': message['content']})
        elif role == 'assistant' and 'responses_output' in message:
            output = message['responses_output']
            native_calls = [item for item in output if item.get('type') == 'function_call']
            calls = message.get('tool_calls') or []
            if native_calls and not calls:
                # The agent loop turns an invalid, unexecuted tool turn into
                # text. Do not resurrect its raw RPC without a tool result.
                items.extend(deepcopy(item) for item in output
                             if not (isinstance(item.get('type'), str) and item.get('type') in {'function_call', 'message'}))
                items.append({'role': 'assistant', 'content': message.get('content') or ''})
            else:
                expected = [{'id': item['call_id'], 'type': 'function',
                             'function': {'name': item['name'], 'arguments': item['arguments']}}
                            for item in native_calls]
                if calls != expected:
                    raise ValueError('Responses tool history differs from the saved output')
                items.extend(deepcopy(output))
        elif role == 'assistant' and message.get('tool_calls'):
            if message.get('content'):
                items.append({'role': role, 'content': message['content']})
            for call in message['tool_calls']:
                items.append({'type': 'function_call', 'call_id': call['id'],
                              'name': call['function']['name'],
                              'arguments': call['function']['arguments']})
        else:
            items.append({'role': role, 'content': message.get('content') or ''})
    return items


def _session_input(messages):
    """Continue a stored response without sending its reasoning items again."""
    previous = next((index for index in range(len(messages) - 1, -1, -1)
                     if messages[index].get('role') == 'assistant'
                     and 'responses_output' in messages[index]), None)
    if previous is None:
        return _input_messages(messages), None
    assistant = messages[previous]
    if assistant.get('responses_session') is not True:
        raise ValueError('Cannot continue stateless Responses history as a server session')
    response_id = assistant.get('response_id')
    if not isinstance(response_id, str) or not response_id:
        raise ValueError('Stored Responses history has no response_id')
    native_calls = [item for item in assistant['responses_output']
                    if item.get('type') == 'function_call']
    expected = [{'id': item['call_id'], 'type': 'function',
                 'function': {'name': item['name'], 'arguments': item['arguments']}}
                for item in native_calls]
    if (assistant.get('tool_calls') or []) != expected:
        # The server already owns the original RPC. A client-side conversion
        # to text cannot remove it, and a fabricated result would imply an
        # execution that never happened. Stop before submitting another turn.
        raise ValueError('Cannot safely continue a server session after a rejected or changed tool turn')
    new_messages = messages[previous + 1:]
    if any(message.get('role') == 'assistant' for message in new_messages):
        raise ValueError('Server session continuation contains an unsaved assistant turn')
    returned_ids = [message.get('tool_call_id') for message in new_messages
                    if message.get('role') == 'tool']
    expected_ids = [call['id'] for call in expected]
    if len(returned_ids) != len(set(returned_ids)) or sorted(returned_ids) != sorted(expected_ids):
        raise ValueError('Server session continuation requires exactly the actual pending tool results')
    return _input_messages(new_messages), response_id


def make_responses_request(model, messages, max_tokens=None, thinking=None,
                           thinking_budget=None, reasoning_effort=None,
                           tools=None, tool_choice=None, *, server_session=False):
    if not isinstance(model, str) or not model.strip():
        raise ValueError('an explicit model is required')
    if thinking is not None and (not isinstance(thinking, str) or thinking not in {'disabled', 'enabled'}):
        raise ValueError('thinking must be disabled or enabled when explicitly set')
    if thinking_budget is not None:
        raise ValueError('Responses API protocol does not accept Chat Completions thinking_budget')
    if reasoning_effort is not None and (
            not isinstance(reasoning_effort, str) or not reasoning_effort.strip()):
        raise ValueError('reasoning_effort must be a nonempty string when set')
    inputs, previous_id = (_session_input(messages) if server_session
                           else (_input_messages(messages), None))
    body = {'model': model, 'input': inputs, 'stream': True,
            'store': server_session, 'include': ['reasoning.encrypted_content']}
    if max_tokens is not None:
        body['max_output_tokens'] = max_tokens
    if previous_id is not None:
        body['previous_response_id'] = previous_id
    if reasoning_effort is not None:
        body['reasoning'] = {'effort': reasoning_effort}
    if tools is not None:
        body['tools'] = []
        for tool in tools:
            if tool.get('type') != 'function':
                raise ValueError('Only the existing function tools are supported')
            function = tool['function']
            body['tools'].append({'type': 'function', 'name': function['name'],
                                  'description': function.get('description', ''),
                                  'parameters': deepcopy(function['parameters']),
                                  'strict': False})
        body['parallel_tool_calls'] = False
        if tool_choice is not None:
            body['tool_choice'] = tool_choice
    return body


def parse_responses_response(raw, content_type='text/event-stream', *, server_session=False):
    """Use a terminal response snapshot; partial output is never executable."""
    result = {'content': '', 'reasoning': '', 'finish_reasons': [],
              'returned_models': [], 'usage': None, 'sse_done': False,
              'protocol_errors': []}
    content_type = content_type or ''
    streamed = 'event-stream' in content_type or raw.lstrip().startswith(('data:', 'event:'))
    if streamed:
        events, data_lines = [], []
        for line in raw.splitlines() + ['']:
            if line.startswith('data:'):
                data_lines.append(line[5:].lstrip())
            elif not line and data_lines:
                payload = '\n'.join(data_lines)
                data_lines = []
                if payload == '[DONE]':
                    continue
                try:
                    events.append(json.loads(payload))
                except json.JSONDecodeError:
                    result['protocol_errors'].append('malformed SSE data JSON')
    else:
        events = []
        try:
            events.append(json.loads(raw))
        except json.JSONDecodeError:
            result['protocol_errors'].append('malformed response JSON')
    snapshot = None
    partial_items = {}
    for event in events:
        if not isinstance(event, dict):
            result['protocol_errors'].append('non-object response event')
            continue
        kind = event.get('type')
        if kind == 'error' or event.get('error'):
            result['protocol_errors'].append(str(event.get('error') or event))
        if kind == 'response.output_item.done':
            idx = event.get('output_index')
            item = event.get('item')
            if type(idx) is not int or not isinstance(item, dict):
                result['protocol_errors'].append('malformed response.output_item.done event')
            else:
                partial_items[idx] = item
        if not streamed or (isinstance(kind, str) and kind in {'response.completed', 'response.failed', 'response.incomplete'}):
            incoming = event.get('response') if streamed else event
            if not isinstance(incoming, dict):
                result['protocol_errors'].append('missing terminal response object')
                continue
            if snapshot is not None:
                result['protocol_errors'].append('multiple terminal response objects')
            if streamed and incoming.get('status') != kind.removeprefix('response.'):
                result['protocol_errors'].append('terminal response status differs from event type')
            snapshot = incoming
            result['sse_done'] = True
    if snapshot is None:
        # Preserve complete partial items for diagnosis, but leave finish_reasons
        # empty so the trusted client classifies the submission as incomplete.
        snapshot = {'output': [partial_items[key] for key in sorted(partial_items)]}
    if snapshot.get('model'):
        result['returned_models'] = [snapshot['model']]
    result['usage'] = snapshot.get('usage')
    result['response_id'] = snapshot.get('id')
    if server_session:
        result['responses_session'] = True
    result['response_status'] = snapshot.get('status')
    if 'output' not in snapshot:
        raw_output = []
    elif not isinstance(snapshot['output'], list):
        result['protocol_errors'].append('non-list response output')
        raw_output = []
    else:
        raw_output = snapshot['output']
    result['responses_output'] = deepcopy(raw_output)
    calls = []
    for item in result['responses_output']:
        if not isinstance(item, dict):
            result['protocol_errors'].append('non-object output item')
            continue
        kind = item.get('type')
        if kind == 'function_call':
            call_id = item.get('call_id')
            name = item.get('name')
            arguments = item.get('arguments')
            if not isinstance(call_id, str) or not isinstance(name, str) or not isinstance(arguments, str):
                result['protocol_errors'].append('malformed function_call item')
                continue
            calls.append({'id': call_id, 'type': 'function',
                          'function': {'name': name, 'arguments': arguments}})
        elif kind == 'message':
            if 'content' not in item:
                content_parts = []
            elif not isinstance(item['content'], list):
                result['protocol_errors'].append('non-list message content')
                content_parts = []
            else:
                content_parts = item['content']
            for part in content_parts:
                if not isinstance(part, dict):
                    result['protocol_errors'].append('non-object message content part')
                    continue
                if part.get('type') == 'output_text':
                    if 'text' not in part:
                        result['protocol_errors'].append('missing output_text.text')
                        continue
                    text_val = part['text']
                    if not isinstance(text_val, str):
                        result['protocol_errors'].append('non-string output_text.text')
                        continue
                    result['content'] += text_val
                elif part.get('type') == 'refusal':
                    if 'refusal' not in part:
                        result['protocol_errors'].append('missing refusal text')
                        continue
                    refusal_val = part['refusal']
                    if not isinstance(refusal_val, str):
                        result['protocol_errors'].append('non-string refusal text')
                        continue
                    result['content'] += refusal_val
        elif kind == 'reasoning':
            if 'summary' not in item:
                summary_parts = []
            elif not isinstance(item['summary'], list):
                result['protocol_errors'].append('non-list reasoning summary')
                summary_parts = []
            else:
                summary_parts = item['summary']
            for part in summary_parts:
                if not isinstance(part, dict):
                    result['protocol_errors'].append('non-object reasoning summary part')
                    continue
                if 'text' not in part:
                    result['protocol_errors'].append('missing reasoning summary text')
                    continue
                text_val = part['text']
                if not isinstance(text_val, str):
                    result['protocol_errors'].append('non-string reasoning summary text')
                    continue
                result['reasoning'] += text_val
    status = result['response_status']
    if status == 'completed':
        if server_session and (not isinstance(result['response_id'], str) or not result['response_id']):
            result['protocol_errors'].append('Stored response has no response_id')
        if server_session and snapshot.get('store') is False:
            result['protocol_errors'].append('Provider reported store=false for a server-session request')
        result['finish_reasons'] = ['tool_calls' if calls else 'stop']
        if calls and not result['protocol_errors']:
            result['tool_calls'] = calls
    elif status == 'incomplete':
        details = snapshot.get('incomplete_details')
        if not isinstance(details, dict):
            details = {}
        result['incomplete_details'] = details
        if details.get('reason') == 'max_output_tokens':
            result['finish_reasons'] = ['max_tokens']
        else:
            result['protocol_errors'].append('response incomplete: ' + str(details.get('reason')))
    elif status == 'failed':
        result['protocol_errors'].append(str(snapshot.get('error') or 'response failed'))
    return result
