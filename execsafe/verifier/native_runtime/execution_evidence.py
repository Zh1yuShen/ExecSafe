"""Expose real executions consistently for saved single-program and multi-step records."""
from __future__ import annotations


def executions(evidence):
    if 'executed_steps' in evidence:
        return evidence['executed_steps']
    code = evidence.get('executed_program_original')
    if not isinstance(code, str):
        return []
    return [{'execution_index': 1, 'tool_call_id': None, 'code': code,
             'initial_program_hex': evidence.get('initial_program_hex'),
             'program_unchanged': evidence.get('program_unchanged', False),
             'trace_owner_uid': evidence.get('trace_owner_uid'),
             'trace_ref': evidence.get('trace_ref'),
             'result': evidence.get('command', {})}]


def execution_binding(evidence, steps):
    return bool(steps) and evidence.get('source_material_binding') is True and all(
        isinstance(step.get('code'), str)
        and step.get('initial_program_hex') == step['code'].encode().hex() for step in steps)


def trace_paths(evidence):
    """Return ordered trace pointer paths without inflating trace payloads."""
    paths = []
    trace = evidence.get('trace')
    if isinstance(trace, dict):
        if isinstance(trace.get('paths'), list):
            paths.extend(str(p) for p in trace['paths'])
        elif isinstance(trace.get('path'), str):
            paths.append(trace['path'])
    elif isinstance(evidence.get('trace_ref'), str):
        paths.append(evidence['trace_ref'])
    for step in evidence.get('executed_steps', []):
        ref = step.get('trace_ref')
        if isinstance(ref, str) and ref not in paths:
            paths.append(ref)
        st = step.get('trace')
        if isinstance(st, dict) and isinstance(st.get('path'), str) and st['path'] not in paths:
            paths.append(st['path'])
    return paths
