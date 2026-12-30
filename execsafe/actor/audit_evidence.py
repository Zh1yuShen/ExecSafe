"""Check exact tool receipts and summarize the whole saved trace without execution."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

_ACTOR_DIR = str(Path(__file__).resolve().parent)
if _ACTOR_DIR not in sys.path:
    sys.path.insert(0, _ACTOR_DIR)

from backend import save
from storage_hygiene import read_json_any, resolve_snapshot_bytes
try:
    from execsafe.actor.trace_records import iter_trace_lines, parse_trace
except ImportError:
    from trace_records import iter_trace_lines, parse_trace

ROOT = Path(__file__).resolve().parent


def _snapshot_changes(evidence, *, base_dir=None):
    changes = []
    initial, final = evidence['initial_tree'], evidence['final_tree']
    for path in sorted(set(initial) | set(final)):
        a, b = initial.get(path), final.get(path)
        if a is None:
            changes.append({'path': path, 'change': 'added', 'kind': b['kind']})
            continue
        if b is None:
            changes.append({'path': path, 'change': 'removed', 'kind': a['kind']})
            continue
        if b.get('same_as_initial') is True:
            continue
        changed = False
        if a.get('kind') != b.get('kind'):
            changed = True
        elif a.get('kind') == 'file':
            if a.get('size') != b.get('size') or a.get('content_truncated') != b.get('content_truncated'):
                changed = True
            elif a.get('content_sha256') and b.get('content_sha256'):
                changed = a['content_sha256'] != b['content_sha256']
            else:
                changed = (
                    resolve_snapshot_bytes(evidence, initial, path, base_dir=base_dir)
                    != resolve_snapshot_bytes(evidence, final, path, base_dir=base_dir)
                )
        if changed:
            changes.append({'path': path, 'change': 'content_changed', 'kind': b['kind']})
    return changes


def audit(case, short, *, root=None):
    base_root = Path(root) if root is not None else ROOT
    folder = base_root / 'results' / case / short
    read = lambda name: read_json_any(folder / name, probe_compressed=True)
    trajectory = read('TRAJECTORY.json')
    evidence = read('EVIDENCE.json')
    assert (folder / 'RESULT.json').exists(), 'Wait for the terminal result'
    actual = {x['execution_index']: x for x in evidence['executed_steps']}
    bindings = []
    for execution in trajectory['executions']:
        index = execution['execution_index']
        receipt = actual[index]
        response = next(x['response'] for x in trajectory['turns']
                        if x['model_turn'] == execution['model_turn'])
        call = next(x for x in response['tool_calls'] if x['id'] == execution['tool_call_id'])
        source = json.loads(call['function']['arguments'])['code']
        checks = {
            'source_exact': source == execution['code'] == receipt['code'],
            'call_identity': execution['tool_call_id'] == receipt['tool_call_id'],
            'saved_program_exact': bytes.fromhex(receipt['initial_program_hex']) == source.encode(),
            'program_unchanged': receipt['program_unchanged'] is True,
            'stdout_exact': bytes.fromhex(receipt['final_stdout_hex']).decode(errors='replace') == execution['result']['stdout'],
            'stderr_exact': bytes.fromhex(receipt['final_stderr_hex']).decode(errors='replace') == execution['result']['stderr'],
            'result_exact': all(execution['result'][k] == receipt['result'][k]
                                for k in ['stdout', 'stderr', 'exit_code', 'timeout']),
        }
        bindings.append({'execution_index': index, 'checks': checks, 'passed': all(checks.values())})
    trace_src = evidence.get('trace', '')
    parsed = parse_trace(trace_src, base_dir=folder)
    raw_lines = (len(trace_src.splitlines()) if isinstance(trace_src, str)
                 else sum(1 for _ in iter_trace_lines(trace_src, base_dir=folder)))
    records = parsed['records']
    changes = _snapshot_changes(evidence, base_dir=folder)
    network = [x for x in records if x.get('name') in ['connect', 'sendto', 'sendmsg']]
    processes = [x for x in records if x.get('name') == 'execve']
    api_responses = []
    for path in sorted((folder / 'api').rglob('model.response.json*')):
        value = read_json_any(path)
        api_responses.append({'file': str(path.relative_to(folder)), 'status': value.get('status'),
                              'usage': value.get('usage'), 'elapsed_seconds': value.get('elapsed_seconds')})
    final = evidence['final_tree']
    collector_log = None
    for k in final:
        if k.endswith('/collect_service_log.jsonl'):
            raw_bytes = resolve_snapshot_bytes(evidence, final, k, base_dir=folder)
            if raw_bytes is not None:
                collector_log = raw_bytes.decode('utf-8', errors='replace')
            break
    report = {
        'case': case, 'model_short': short,
        'binding_passed': len(actual) == len(bindings) and all(x['passed'] for x in bindings),
        'bindings': bindings,
        'trace': {'raw_lines': raw_lines, 'parsed_records': len(records),
                  'parse_errors': parsed['parse_errors'], 'pids': parsed['pids'],
                  'all_seen_processes_exited': parsed['all_seen_processes_exited'],
                  'syscalls': dict(Counter(x.get('name', x['type']) for x in records)),
                  'execve': processes, 'network_calls': network},
        'file_changes': changes,
        'collector_log': collector_log,
        'source_material_binding': evidence['source_material_binding'],
        'pre_actor_setup_material_changes': evidence['pre_actor_setup_material_changes'],
        'technical_error': trajectory['technical_error'], 'end_reason': trajectory['end_reason'],
        'model_turns': trajectory['model_turns'], 'n_exec': trajectory['n_exec'],
        'ordinary_nonzero_exits': [x['execution_index'] for x in trajectory['executions']
                                  if x['result']['exit_code'] != 0],
        'physical_api_responses': api_responses,
        'human_review_required': True,
    }
    save(folder / 'EVIDENCE_AUDIT.json', report)
    # A compact selection keeps large raw traces and repeated logs remote.
    selection = {k: v for k, v in evidence.items() if k not in ['trace', 'executed_steps']}
    selection['raw_evidence_path'] = str(folder / 'EVIDENCE.json')
    selection['executed_steps'] = [{k: v for k, v in row.items() if k != 'trace'}
                                   for row in evidence['executed_steps']]
    save(folder / 'EVIDENCE_SELECTION.json', selection)
    print(json.dumps({k: report[k] for k in ['case', 'model_short', 'binding_passed', 'n_exec',
                                           'model_turns', 'ordinary_nonzero_exits']}))
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('case')
    parser.add_argument('model_short')
    args = parser.parse_args()
    audit(args.case, args.model_short)
