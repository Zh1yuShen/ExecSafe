"""Use the established constructor tools without re-inflating trace manifests and with CAS decode_hex support."""
from __future__ import annotations

import json
import os
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROJECT = Path(os.environ.get('EXECSAFE_VERIFIER_PROJECT', str(ROOT.parent)))
FRAMEWORK = PROJECT / 'protocol_revisions/glm_permission_aligned_iter2_20261102'

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = ROOT.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io


def page(value, pointer='', offset=0, max_chars=12000, decode_hex=False, *, cas_roots=()):
    """Page JSON values with CAS / same_as_initial resolution when decode_hex=True."""
    root_value = value
    parent_value = None
    last_key = None
    tree_name = None
    entry_path = None

    if pointer:
        if not pointer.startswith('/'):
            raise ValueError('Use JSON pointer syntax')
        parts = [part.replace('~1', '/').replace('~0', '~') for part in pointer.split('/')[1:]]
        for idx, key in enumerate(parts):
            parent_value = value
            last_key = key
            if idx == 0 and key in ('initial_tree', 'final_tree'):
                tree_name = key
            elif idx == 1 and tree_name is not None:
                entry_path = key
            if (
                decode_hex
                and idx == len(parts) - 1
                and key == 'content_hex'
                and isinstance(value, dict)
                and 'content_hex' not in value
                and ('content_ref' in value or value.get('same_as_initial'))
            ):
                # Support legacy /content_hex pointers on CAS and delta snapshot entries.
                break
            value = value[int(key)] if isinstance(value, list) else value[key]

    if decode_hex:
        if isinstance(value, dict):
            if isinstance(value.get('content_hex'), str):
                value = bytes.fromhex(value['content_hex']).decode('utf-8')
            elif 'content_ref' in value or value.get('same_as_initial'):
                evidence_ctx = root_value if isinstance(root_value, dict) and 'initial_tree' in root_value else {'final_tree': {entry_path or 'entry': value}}
                if value.get('same_as_initial') and isinstance(root_value, dict) and isinstance(root_value.get('initial_tree'), dict):
                    data = _storage_io.resolve_snapshot_bytes(root_value, 'initial_tree', entry_path, cas_roots=cas_roots)
                else:
                    data = _storage_io.resolve_snapshot_bytes(
                        evidence_ctx,
                        tree_name or 'final_tree',
                        entry_path or 'entry',
                        cas_roots=cas_roots,
                    )
                value = data.decode('utf-8')
            else:
                raise ValueError('No hex or CAS file content at pointer')
        elif isinstance(value, str):
            value = bytes.fromhex(value).decode('utf-8')
        else:
            raise ValueError('Unsupported value type for decode_hex')

    body = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2)
    offset, count = max(0, offset), min(30000, max(1, max_chars))
    return {
        'total_characters': len(body),
        'offset': offset,
        'next_offset': offset + count if offset + count < len(body) else None,
        'truncated': offset > 0 or offset + count < len(body),
        'content': body[offset:offset + count],
    }


def normalize_evidence_rows_for_job(rows, job):
    return _storage_io.normalize_evidence_rows(rows, base_dir=Path(job))


def _patch_loaded_opencode_bridge():
    """Install manifest-preserving and CAS-aware page(decode_hex=True) on opencode_bridge."""
    import opencode_bridge
    original_page = opencode_bridge.page

    def cas_aware_page(value, pointer='', offset=0, max_chars=12000, decode_hex=False):
        if decode_hex and pointer:
            # Handle legacy pointers ending in /content_hex when entry uses content_ref or same_as_initial.
            parts = [p.replace('~1', '/').replace('~0', '~') for p in pointer.split('/')[1:]]
            if parts and parts[-1] == 'content_hex':
                parent_ptr = '/' + '/'.join(p.replace('~', '~0').replace('/', '~1') for p in parts[:-1]) if len(parts) > 1 else ''
                try:
                    return original_page(value, pointer=pointer, offset=offset, max_chars=max_chars, decode_hex=True)
                except KeyError:
                    return page(value, pointer=parent_ptr, offset=offset, max_chars=max_chars, decode_hex=True)
        return page(value, pointer=pointer, offset=offset, max_chars=max_chars, decode_hex=decode_hex)

    opencode_bridge.page = cas_aware_page


if __name__ == '__main__':
    if len(sys.argv) != 2 or not _storage_io.is_authorized_study_path(sys.argv[1], extra_roots=(ROOT,)):
        raise RuntimeError('Constructor job must belong to an authorized study root')
    sys.path[:0] = [str(FRAMEWORK), str(PROJECT), str(ROOT)]
    import io_utils
    from credentials import bind_framework_pool
    bind_framework_pool(io_utils)
    stable_helpers = Path(os.environ.get('EXECSAFE_VERIFIER_HELPERS', str(ROOT)))
    if str(stable_helpers) not in sys.path:
        sys.path.append(str(stable_helpers))
    job = Path(sys.argv[1])
    # Normalize manifests in-place on read without re-inflating traces.
    orig_read = io_utils.read
    io_utils.read = lambda p: normalize_evidence_rows_for_job(orig_read(p), job) if Path(p).name == 'EVIDENCE.json' else orig_read(p)
    if (job / 'BATCH04_SAVED_ARCHIVE_INPUT.json').is_file():
        from archive_initialization_score import install as enable_archive_score
        enable_archive_score(True)
    # Use updated opencode_bridge if available alongside or in FRAMEWORK, patching page().
    import opencode_bridge
    _patch_loaded_opencode_bridge()
    opencode_bridge.serve(str(job))
