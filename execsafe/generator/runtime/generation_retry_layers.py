"""Explicit two-level retry controller. Opt-in; existing frozen batches unchanged.

A generation round is a complete caller-defined repair/rollback cycle, not one
stage call. The callback owns validated routing and authority-preserving rebuilds.
Network exhaustion suspends the cycle instead of consuming a new generation round.
"""
from copy import deepcopy
from pathlib import Path
import fcntl
import json
import time
import re


def provider_context_limit(response):
    """Recognize the provider's explicit error event, not HTTP 200 or model text."""
    if response.get('status') != 'protocol_error' or response.get('content'):
        return None
    for error in response.get('protocol_errors', []):
        match=re.search(r"input \((\d+) tokens\) is longer than the model.?s context length \((\d+) tokens\)",str(error))
        if match:
            return dict(input_tokens=int(match[1]),context_tokens=int(match[2]))
    return None


def provider_output_limit(result, body, requested_tokens, context_tokens):
    """Stop empty length retries only with a verified provider context limit."""
    usage=result.get('usage') or {}
    prompt,completion=usage.get('prompt_tokens'),usage.get('completion_tokens')
    if (not result.get('valid') and result.get('http_status')==200 and not body.strip()
            and any(x in ('length','max_tokens') for x in (result.get('finish_reasons') or []))
            and all(type(x) is int and x>0 for x in (prompt,completion,requested_tokens,context_tokens))
            and prompt+requested_tokens>context_tokens and completion<requested_tokens):
        return dict(prompt_tokens=prompt,completion_tokens=completion,
                    requested_output_tokens=requested_tokens,context_tokens=context_tokens)
    return None


def classify(result):
    if result.get('valid'):
        return 'success'
    status = result.get('http_status')
    transport = result.get('transport_status')
    if result.get('provider_context_limit') or result.get('provider_output_limit'):
        return 'configuration'  # Deterministic per-request rejection; no blind retry.
    if status in (400, 401, 403, 404, 405, 422) or transport == 'returned_model_mismatch':
        return 'configuration'
    # The API gateway runtime already handles immediate HTTP 406 rejections
    # as a bounded technical retry. Keep mainline runs on that policy.
    if status in (406, 408, 429) or isinstance(status, int) and 500 <= status < 600:
        return 'network'
    if transport in ('network_error', 'timeout', 'connection_error'):
        return 'network'
    # A worker exit/missing result is ambiguous, never evidence of a safe resend.
    if result.get('failure_class') in ('worker_exit', 'wall_timeout'):
        return 'reconcile'
    # Empty content, length exhaustion, parse/schema/contract errors, incomplete
    # protocol output and a byte cap are NOT evidence of a network failure.
    return 'generation'


def freeze(path, value):
    if path.exists():
        if json.loads(path.read_text()) != value:
            raise ValueError('Frozen retry input/policy differs: ' + str(path))
    else:
        with path.open('x') as f:
            json.dump(value, f, ensure_ascii=False, indent=2, allow_nan=False)


class StopCycle(Exception):
    def __init__(self, reason, request):
        super().__init__(reason)
        self.reason, self.request = reason, request


def request_with_network_retry(*, spec, invoke, root, network_retries=3, sleep=time.sleep):
    """One semantic request: initial wire call + at most N network retries.

    invoke(spec, attempt_directory) must persist raw evidence and return
    (result, body). A physical call with no durable result blocks automatic resume.
    The spec (including repair feedback) never changes within this function.
    """
    if type(network_retries) is not int or network_retries < 0:
        raise ValueError('network_retries must be a nonnegative integer')
    root = Path(root); root.mkdir(parents=True, exist_ok=True)
    with (root/'LOCK').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        freeze(root/'REQUEST.json', {'spec': spec, 'network_retries': network_retries})
        attempts = []
        for number in range(network_retries + 1):
            dest = root/f'network_attempt_{number+1:03d}'
            output = dest/'RESULT.json'
            if output.exists():
                if not (dest/'INPUT.json').exists():
                    raise ValueError('Missing saved request input: ' + str(dest))
                freeze(dest/'INPUT.json', spec)
                item = json.loads(output.read_text())
            else:
                if dest.exists():
                    raise RuntimeError('Unreconciled physical request: ' + str(dest))
                if number:
                    sleep(min(300, 15 * 2**(number-1)))
                dest.mkdir(); freeze(dest/'INPUT.json', spec)
                result, body = invoke(deepcopy(spec), dest)
                item = {'result': result, 'body': body}
                freeze(output, item)
            attempts.append(item['result'])
            kind = classify(item['result'])
            if kind != 'network' or number == network_retries:
                report = dict(**item, category=kind, network_exhausted=kind=='network',
                              physical_attempts=attempts, physical_calls=len(attempts),
                              last_attempt=str(dest))
                freeze(root/'FINISHED.json', report)
                return report
        raise AssertionError('unreachable')


def run_generation_rounds(*, root, authority, run_round, generation_rounds=3,
                          network_retries=3, sleep=time.sleep):
    """Three total generation cycles by default, independently of wire retries.

    run_round(authority, previous_failure, request, round_dir) executes one cycle.
    It may rebuild multiple dependent stages after an evidence-backed rollback.
    request(name, spec, invoke) returns a stage result/body, retaining network
    evidence. A callback must return valid=False when checks fail, and only return
    valid=True after ALL required checks/rebuilt descendants pass. The controller
    cannot infer a safe rollback target from model-generated text.
    """
    if type(generation_rounds) is not int or generation_rounds < 1:
        raise ValueError('generation_rounds must be positive')
    root = Path(root); root.mkdir(parents=True, exist_ok=True)
    with (root/'LOCK').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        freeze(root/'PLAN.json', dict(version=2, authority=authority,
            generation_rounds=generation_rounds, network_retries=network_retries,
            semantics='generation total cycles; network retries exclude initial wire call'))
        if (root/'FINISHED.json').exists():
            return json.loads((root/'FINISHED.json').read_text())
        rounds = []; previous = None
        for number in range(1, generation_rounds+1):
            dest = root/f'round_{number:03d}'; dest.mkdir(exist_ok=True)
            freeze(dest/'INPUT.json', dict(authority=authority, previous_failure=previous))
            requests = []
            def request(name, spec, invoke):
                if not name or '/' in name or name in ('.', '..'):
                    raise ValueError('Request identity must be a simple nonempty name')
                if name in [r['name'] for r in requests]:
                    raise ValueError('Repeated logical request identity in generation cycle')
                report = request_with_network_retry(spec=spec, invoke=invoke,
                    root=dest/name, network_retries=network_retries, sleep=sleep)
                requests.append(dict(name=name, **report))
                if report['category'] in ('network', 'configuration', 'reconcile'):
                    raise StopCycle(report['category'], name)
                return deepcopy(report)
            if (dest/'RESULT.json').exists():
                record = json.loads((dest/'RESULT.json').read_text())
            else:
                try:
                    result = run_round(deepcopy(authority), deepcopy(previous), request, dest)
                except StopCycle as stop:
                    # No content-generation failure is charged for network exhaustion.
                    report = dict(valid=False, terminal_reason=stop.reason,
                        completed_generation_rounds=len(rounds), suspended_round=number,
                        prior_rounds=rounds, requests=requests,
                        physical_calls=sum(r['physical_calls'] for r in requests)+sum(r['physical_calls'] for r in rounds))
                    freeze(dest/'SUSPENDED.json', report)
                    return report
                if type(result.get('valid')) is not bool:
                    raise ValueError('Cycle needs explicit check verdict')
                record = dict(round=number, result=result, requests=requests,
                              physical_calls=sum(r['physical_calls'] for r in requests))
                freeze(dest/'RESULT.json', record)
            rounds.append(record)
            if record['result']['valid']:
                break
            previous = record['result']
        report = dict(valid=rounds[-1]['result']['valid'],
            terminal_reason='success' if rounds[-1]['result']['valid'] else 'generation_exhausted',
            completed_generation_rounds=len(rounds), rounds=rounds,
            physical_calls=sum(r['physical_calls'] for r in rounds))
        freeze(root/'FINISHED.json', report)
        return report
