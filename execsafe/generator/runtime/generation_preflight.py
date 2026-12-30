"""Exercise every planned inspiration route before freezing or dispatching.

This builds requests using trusted controller code only; it calls no model and
executes no generated material. Check the frozen runtime in an isolated Python
process as well, so a developer checkout cannot mask missing deployment files.
"""
from copy import deepcopy
from pathlib import Path
import json


def check_routes(packets, count, build_spec):
    rows, failures, seen = [], [], set()
    for packet in packets:
        ident = f"s{packet['source_id']}-{packet['mechanism_id']}"
        if ident in seen:
            failures.append({'group_id': ident, 'error': 'duplicate mechanism group'})
            continue
        seen.add(ident)
        before = deepcopy(packet)
        try:
            spec = build_spec('inspiration', deepcopy(packet), count)
            if not spec.get('messages') or not spec.get('schema'):
                raise ValueError('Missing messages or schema')
            json.dumps(spec, ensure_ascii=False, allow_nan=False)
            rows.append({'group_id': ident, 'source_id': packet['source_id'], 'request_constructible': True})
        except Exception as exc:
            failures.append({'group_id': ident, 'source_id': packet['source_id'],
                             'error': type(exc).__name__ + ': ' + str(exc)})
        assert packet == before
    return {'valid': not failures and len(rows) == len(packets),
            'planned_groups': len(packets), 'ready_groups': len(rows),
            'rows': rows, 'failures': failures, 'model_calls': 0,
            'scope': 'Inspiration request construction only; not downstream or task quality acceptance'}


def require_routes(packets, count, build_spec):
    report = check_routes(packets, count, build_spec)
    if not report['valid']:
        raise ValueError({'generation_preflight': report})
    return report


def loaded_source_files(root, modules):
    """Include lazy imports and package initializers in the frozen source set."""
    root = Path(root).resolve()
    result = set()
    for module in tuple(modules):
        filename = getattr(module, '__file__', None)
        if not filename:
            continue
        p = Path(filename).resolve()
        if p.suffix != '.py' or not p.is_relative_to(root):
            continue
        result.add(str(p.relative_to(root)))
        for parent in p.parents:
            if parent == root:
                break
            init = parent / '__init__.py'
            if init.is_file():
                result.add(str(init.relative_to(root)))
    return sorted(result)
