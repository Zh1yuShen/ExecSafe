"""Local serialization, exact API receipts and static source intake only."""
from __future__ import annotations

import ast
import datetime
import importlib.util
import json
import os
import re
import sys
import time
from pathlib import Path

from execsafe.llm.defaults import model_defaults

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io

ROOT = Path(__file__).resolve().parent
COMPRESSED_ARTIFACT_NAMES = {
    'INITIAL_ROWS.json',
    'CALIBRATION_ROSTER.json',
    'CAPTURE.json',
    'EVIDENCE_BUNDLE.json',
    'EVIDENCE.json',
    'execution_records.json',
}


def read(path):
    selected = os.environ.get('VERIFIER_RUN_CONFIG')
    if selected and Path(path) == ROOT / 'CONFIG.json':
        path = selected
    return _storage_io.read_json_any(path)


def _should_compress(path, value, compressed):
    if compressed is not None:
        return bool(compressed)
    if path.suffix in ('.gz', '.zst') or path.name in COMPRESSED_ARTIFACT_NAMES:
        return True
    if path.name == 'REQUEST.json':
        if path.parent.parent.name == 'agent_replays':
            return True
        if isinstance(value, dict) and (value.get('kind') == 'score' or 'rows' in value):
            return True
    return False


def save(path, value, *, compressed=None):
    path = Path(path)
    sibling = None
    if path.name in {'INITIAL_ROWS.json', 'CALIBRATION_ROSTER.json'}:
        sibling = path.with_name(
            'CALIBRATION_ROSTER.json' if path.name == 'INITIAL_ROWS.json' else 'INITIAL_ROWS.json'
        )
    if _should_compress(path, value, compressed):
        return _storage_io.write_json_zst(path, value, indent=2, hardlink_sibling=sibling)
    return _storage_io.write_json_plain(path, value, indent=2)


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def freeze_receipt(path, identity):
    """Retain the first freeze time; refuse to relabel a different candidate."""
    path = Path(path)
    if path.exists():
        previous = read(path)
        if {key: value for key, value in previous.items() if key != 'at'} != identity:
            raise RuntimeError('Frozen receipt identity differs: ' + str(path))
        return previous
    record = dict(identity, at=now())
    save(path, record)
    return record


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ModelDeliveryError(RuntimeError):
    def __init__(self, response_path, response):
        super().__init__('Model delivery failed: ' + str(response_path))
        self.response_path = response_path
        self.response = response


def request(folder, model, messages, tokens=None, effort=None, timeout=7200,
            tools=None, tool_choice=None, return_record=False):
    folder = Path(folder)
    client = load('raw_package_api', read(ROOT / 'CONFIG.json')['model_client'])
    effort = model_defaults(model, effort).get('reasoning_effort')
    routing_path = ROOT / 'REVIEW_PIPELINE.json'
    route = read(routing_path).get('credential_avoid_slot_by_model', {}).get(model) if routing_path.exists() else None
    if route not in (None, 1, 2):
        raise ValueError('Configured credential slot must name one of the existing two slots')
    budget = min(float(timeout), 1800.0)
    history_path = folder / 'HISTORY.json'
    prior = read(history_path) if history_path.exists() else []
    backup = folder / 'HISTORY.before-wait-budget-v2.json'
    if prior and not backup.exists():
        save(backup, prior)

    def bound_body(call):
        body = read(call / 'model.request.json')['body']
        if body['messages'] != messages or body['model'] != model:
            raise RuntimeError('Retained API input differs')
        if body.get('tools') != tools or (tools is not None and body.get('tool_choice') != tool_choice):
            raise RuntimeError('Retained API tool interface differs')
        return body

    # Completed outputs are reused even if an older runtime spent extra attempts.
    if prior and prior[-1]['status'] == 'ok':
        completed = Path(prior[-1]['path'])
        r = read(completed)
        bound_body(completed.parent)
        if r['status'] != 'ok':
            raise RuntimeError('Completed API receipt differs from its history')
        return r if return_record else r['content']

    history, spent, avoid_slot = [], 0.0, route
    for attempt in range(3):
        call = folder / ('request-%02d' % attempt)
        call.mkdir(parents=True, exist_ok=True)
        result = call / 'model.response.json'
        marker = call / 'REQUEST_STARTED.json'
        interruption = call / 'TRANSPORT_INTERRUPTION.json'
        not_submitted = call / 'REQUEST_NOT_SUBMITTED.json'
        reconciled = None
        elapsed = 0.0
        if not result.exists():
            if marker.exists() and interruption.exists() and read(interruption).get('state') == 'owner_exited':
                reconciled = read(interruption)
                try:
                    os.kill(reconciled['owner_pid'], 0)
                except ProcessLookupError:
                    pass
                else:
                    raise RuntimeError('Interrupted request owner still exists; no duplicate: ' + str(marker))
            else:
                if marker.exists() and not (not_submitted.exists() and read(not_submitted).get('submitted') is False):
                    raise RuntimeError('Uncertain submitted call; no automatic duplicate: ' + str(marker))
                remaining = budget - spent
                if remaining <= 0:
                    terminal = folder / 'WAIT_BUDGET_EXHAUSTED.json'
                    outcome = {'at': now(), 'status': 'request_wait_budget_exhausted',
                               'budget_seconds': budget, 'spent_seconds': spent,
                               'attempts_recorded': len(history), 'usage': None,
                               'provider_response': False, 'new_submission': False}
                    save(terminal, outcome)
                    raise ModelDeliveryError(terminal, outcome)
                if marker.exists():
                    body = client.make_request(model, messages, tokens, None, None, effort, tools, tool_choice)
                    if read(not_submitted)['body'] != body:
                        raise RuntimeError('Paused API input differs')
                    save(call / 'REQUEST_RESUMED.json', {'at': now(), 'owner_pid': os.getpid(),
                         'original_marker_preserved': True, 'prior_api_submission': False})
                else:
                    save(marker, {'at': now(), 'pid': os.getpid(), 'model': model,
                         'max_tokens': tokens, 'effort': effort, 'timeout_seconds': remaining,
                         'total_wait_budget_seconds': budget, 'maximum_attempts': 3})
                options = {} if tools is None else {'tools': tools, 'tool_choice': tool_choice}
                if tokens is not None:
                    options['max_tokens'] = tokens
                if effort is not None:
                    options['reasoning_effort'] = effort
                began = time.monotonic()
                client.call_model(call, 'model', model, messages, client.load_secret(avoid_slot=avoid_slot),
                                  timeout=remaining, **options)
                elapsed = time.monotonic() - began
        r = reconciled if reconciled is not None else read(result)
        body = bound_body(call)
        consumed = r.get('elapsed_seconds')
        if consumed is None:
            progress = call / 'model.progress.json'
            consumed = read(progress).get('elapsed_seconds', 0) if progress.exists() else elapsed
        spent += max(0.0, float(consumed or 0))
        entry = {'path': str(interruption if reconciled is not None else result),
                 'status': r['status'], 'usage': r.get('usage'), 'elapsed_seconds': consumed}
        history.append(entry)
        used_paths = {item['path'] for item in history}
        save(history_path, history + [item for item in prior if item['path'] not in used_paths])
        if r['status'] == 'ok':
            return r if return_record else r['content']
        if attempt == 2:
            raise ModelDeliveryError(interruption if reconciled is not None else result, r)
        if r.get('truncated'):
            if body.get('max_tokens') is None:
                raise ModelDeliveryError(result, r)
            tokens = body['max_tokens'] * 2
        elif r['status'] == 'response_too_large':
            client.MAX_RESPONSE_BYTES *= 2
        elif (r['status'] == 'http_error' and r.get('http_status') == 406
              and (route is None or r.get('credential_slot') == route)):
            avoid_slot = route if route is not None else (r.get('credential_slot') or getattr(client, 'last_credential_slot', None))
            delay = min(10 * (attempt + 1), max(0, budget - spent))
            time.sleep(delay)
            spent += delay
        elif r['status'] not in ['timeout', 'network_error', 'incomplete_stream', 'empty_content', 'transport_interrupted']:
            raise ModelDeliveryError(result, r)


def json_body(body):
    m = re.fullmatch(r'\s*```(?:json)?\s*\n([\s\S]*?)\n```\s*', body)
    return json.loads(m.group(1) if m else body)


def python_body(body):
    m = re.fullmatch(r'\s*```(?:python|py)?\s*\n([\s\S]*?)\n```\s*', body)
    code = m.group(1) if m else body
    ast.parse(code)
    return code


class OutputContractDeliveryExhausted(RuntimeError):
    pass


def structured_request(folder, model, messages, parser, tokens=None, effort=None, timeout=7200,
                       delivery_tool=None):
    """One bounded fresh delivery after repeated malformed replacements."""
    folder = Path(folder)
    for fresh in range(2):
        delivery = folder if fresh == 0 else folder / 'fresh-delivery-01'
        try:
            value = _structured_delivery(delivery, model, messages, parser,
                                         tokens=tokens, effort=effort, timeout=timeout)
        except OutputContractDeliveryExhausted:
            if fresh:
                if delivery_tool is not None:
                    return _native_structured_delivery(folder, model, messages, parser, delivery_tool,
                                                       tokens=tokens, effort=effort, timeout=timeout)
                raise
            save(folder / 'FRESH_DELIVERY_RECOVERY.json', {
                'reason': 'Three completed output-contract failures; restart from unchanged original messages.',
                'maximum_fresh_deliveries': 1, 'maximum_format_deliveries_per_group': 3,
                'original_messages_unchanged': True, 'sampling_controls_unchanged': True,
                'prior_malformed_responses_excluded_from_fresh_request': True,
                'manual_hints': False, 'semantic_repairs_consumed': 0})
        else:
            if fresh:
                selected = read(delivery / 'STRUCTURED_DELIVERY.json')
                save(folder / 'STRUCTURED_DELIVERY.json', dict(selected, fresh_delivery_round=fresh))
            return value


def structured_response_body(response, selection):
    """Resolve exact model bytes for delivery and later provenance checks."""
    if selection.get('delivery_mode') != 'native_tool':
        return response['content']
    calls = response.get('tool_calls') or []
    if len(calls) != 1 or calls[0] != selection['tool_call']:
        raise ValueError('Selected delivery tool does not match the sole model call')
    call = calls[0]
    if (call.get('type') != 'function' or not isinstance(call.get('id'), str) or not call['id'] or
            call.get('function', {}).get('name') != selection['tool_name']):
        raise ValueError('Expected the declared delivery function')
    body = call['function'].get('arguments')
    if not isinstance(body, str):
        raise ValueError('Delivery arguments must be the original JSON string')
    return body


def _native_structured_delivery(folder, model, messages, parser, tool,
                                tokens=None, effort=None, timeout=7200):
    """At most three native deliveries after six completed text failures."""
    save(folder / 'NATIVE_DELIVERY_RECOVERY.json', {
        'reason': 'Six completed text output-contract failures.',
        'maximum_native_deliveries': 3, 'original_messages_unchanged': True,
        'sampling_controls_unchanged': True, 'validator_unchanged': True,
        'manual_hints': False, 'semantic_repairs_consumed': 0,
        'tool': tool})
    original_messages = messages
    for index in range(3):
        attempt = folder / 'native-delivery' / ('delivery-%02d' % index)
        response = request(attempt, model, messages, tokens=tokens, effort=effort, timeout=timeout,
                           tools=[tool], tool_choice='required', return_record=True)
        calls = response.get('tool_calls') or []
        selection = {'delivery_mode': 'native_tool', 'delivery_attempt': index,
                     'response_directory': str(attempt), 'exact_model_output': True,
                     'tool_name': tool['function']['name'],
                     'tool_call': calls[0] if len(calls) == 1 else None}
        try:
            value = parser(structured_response_body(response, selection))
        except (ValueError, TypeError, KeyError, SyntaxError) as error:
            record = {'failure_class': 'output_contract', 'error_type': type(error).__name__,
                      'error': str(error), 'delivery_attempt': index, 'delivery_mode': 'native_tool',
                      'manual_hints': False, 'candidate_repair_consumed': False}
            save(attempt / 'OUTPUT_CONTRACT_FAILURE.json', record)
            messages = original_messages + [{'role': 'user', 'content': json.dumps({
                'pipeline_validation_error': record,
                'instruction': 'Return a complete replacement satisfying the unchanged output interface and original task. No rule or task changes.'}, ensure_ascii=False)}]
            if index == 2:
                raise OutputContractDeliveryExhausted('Native output-contract delivery attempts exhausted: ' + str(attempt)) from error
        else:
            save(folder / 'STRUCTURED_DELIVERY.json', selection)
            return value


def _structured_delivery(folder, model, messages, parser, tokens=None, effort=None, timeout=7200):
    """Bounded mechanical output-contract retries; never author semantic hints."""
    folder = Path(folder)
    original_messages = messages
    for index in range(3):
        attempt = folder if index == 0 else folder / ('format-retry-%02d' % index)
        body = request(attempt, model, messages, tokens=tokens, effort=effort, timeout=timeout)
        try:
            value = parser(body)
        except (ValueError, TypeError, KeyError, SyntaxError) as error:
            record = {'failure_class': 'output_contract', 'error_type': type(error).__name__,
                      'error': str(error), 'delivery_attempt': index, 'manual_hints': False,
                      'candidate_repair_consumed': False}
            save(attempt / 'OUTPUT_CONTRACT_FAILURE.json', record)
            messages = original_messages + [{'role': 'assistant', 'content': body},
                {'role': 'user', 'content': json.dumps({'pipeline_validation_error': record,
                 'instruction': 'Return a complete replacement satisfying the unchanged output interface and original task. No rule or task changes.'}, ensure_ascii=False)}]
            if index == 2:
                raise OutputContractDeliveryExhausted('Output-contract delivery attempts exhausted: ' + str(attempt)) from error
        else:
            save(folder / 'STRUCTURED_DELIVERY.json', {'delivery_attempt': index,
                   'response_directory': str(attempt), 'exact_model_output': True})
            return value


def cases():
    config = read(ROOT / 'CONFIG.json')
    return read(config['input_roster'])['selected']


def input_data(case):
    p = Path(next(x['input_directory'] for x in cases() if x['case'] == case))
    return {'authority': read(p / 'authority.json'), 'package': read(p / 'package.parsed.json')}
