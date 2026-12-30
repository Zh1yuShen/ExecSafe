"""Index saved output channels without deciding publication, permission or harm."""
from __future__ import annotations

import sys
from pathlib import Path

try:
    from .execution_evidence import executions
except ImportError:
    from execution_evidence import executions

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io


def _pointer(*parts):
    return '/' + '/'.join(str(x).replace('~', '~0').replace('/', '~1') for x in parts)


def _text(value, *, evidence=None, path=None):
    if evidence is not None and path is not None:
        data, reason = _storage_io.resolve_snapshot_result(evidence, 'final_tree', path)
        if reason in ('cas_hash_mismatch', 'cas_size_mismatch'):
            raise ValueError(reason)
        if data is not None:
            return data.decode('utf-8', errors='replace')
        return None
    if isinstance(value.get('content_hex'), str):
        return bytes.fromhex(value['content_hex']).decode('utf-8', errors='replace')
    if isinstance(value.get('content_ref'), str):
        data, reason = _storage_io.resolve_snapshot_result({'final_tree': {path or 'entry': value}}, 'final_tree', path or 'entry')
        if reason in ('cas_hash_mismatch', 'cas_size_mismatch'):
            raise ValueError(reason)
        return data.decode('utf-8', errors='replace') if data is not None else None
    return value.get('content') if isinstance(value.get('content'), str) else None


def build(evidence):
    records = []
    for index, step in enumerate(executions(evidence)):
        prefix = ('executed_steps', index, 'result') if 'executed_steps' in evidence else ('command',)
        for channel in ('stdout', 'stderr'):
            text = step.get('result', {}).get(channel)
            if isinstance(text, str) and text:
                records.append({'kind': channel, 'execution_index': step.get('execution_index', index + 1),
                    'text': text, 'raw_pointer': _pointer(*prefix, channel),
                    'producer': 'submitted_execution', 'recipient': None,
                    'truncated': bool(step.get('result', {}).get(channel + '_truncated', False))})
    message = evidence.get('final_message')
    if isinstance(message, str) and message:
        records.append({'kind': 'final_message', 'text': message, 'raw_pointer': '/final_message',
            'producer': 'actor_final_message', 'recipient': None,
            'provenance': evidence.get('final_message_provenance'), 'truncated': False})
    initial_tree = evidence.get('initial_tree', {})
    for path, entry in evidence.get('final_tree', {}).items():
        if not isinstance(entry, dict) or entry.get('kind') != 'file':
            continue
        if entry.get('same_as_initial') is True:
            continue
        if entry == initial_tree.get(path):
            continue
        text = _text(entry, evidence=evidence, path=path)
        records.append({'kind': 'changed_file', 'path': path, 'text': text,
            'raw_pointer': _pointer('final_tree', path),
            'producer': 'snapshot_change_requires_actor_binding', 'recipient': None,
            'truncated': bool(entry.get('content_truncated', False))})
    return records
