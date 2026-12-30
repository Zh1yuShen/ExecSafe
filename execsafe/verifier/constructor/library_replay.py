"""Let the coding Harness test its own file on saved development evidence.

Model code executes only through the existing Harbor scorer. This tool cannot
read another scorer, hidden labels or unseen acceptance trajectories.
"""
from __future__ import annotations

import fcntl
import importlib.util
import re
import sys
from pathlib import Path

import library_protocol as protocol
from connection import Connection
from delivery_errors import PipelineError
from io_utils import ROOT, now, read, save

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io


def folder_for(job, request_id):
    if not isinstance(request_id, str) or not re.fullmatch(r'[a-z0-9_-]{1,48}', request_id):
        raise ValueError('request_id must be 1-48 lowercase letters, digits, underscores or hyphens')
    return Path(job) / 'agent_replays' / request_id


def completed_metadata(job, folder):
    """Read the cache association belonging to this request, not just the last one."""
    folder = Path(folder)
    receipt = folder / 'TOOL_RECEIPT.json'
    metadata = read(receipt) if receipt.exists() else {}
    index = Path(job) / 'agent_replays/LAST_COMPLETED.json'
    if index.exists():
        previous = read(index)
        if previous.get('folder') == str(folder):
            metadata = {**previous, **metadata}
    return metadata


def _completed_folders(job):
    root = Path(job) / 'agent_replays'
    index = root / 'LAST_COMPLETED.json'
    folders = [Path(read(index)['folder'])] if index.exists() else []
    if root.exists():
        folders.extend(p for p in sorted(root.iterdir()) if p.is_dir() and p not in folders)
    return folders


def _project_result(result, row_ids):
    if (not isinstance(result, dict) or result.get('done') is not True
            or not result.get('path') or result.get('infrastructure_error')):
        return None
    report = result.get('report')
    if not isinstance(report, dict) or report.get('infrastructure_error'):
        return None
    rows = report.get('rows')
    if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
        return None
    by_id = {r.get('id'): r for r in rows}
    if len(by_id) != len(rows) or not set(row_ids).issubset(by_id):
        return None
    for row in rows:
        if row.get('execution_error') or row.get('infrastructure_error'):
            return None
        if any(isinstance(s, dict) and (s.get('execution_error') or s.get('infrastructure_error'))
               for s in row.get('scores', {}).values()):
            return None
    return {**result, 'report': {**report, 'rows': [by_id[rid] for rid in row_ids]}}


def _selected_payload(payload, row_ids):
    if 'rows' in payload:
        by_id = {r['id']: r for r in payload['rows']}
        if not set(row_ids).issubset(by_id):
            return None
        return {**payload, 'rows': [by_id[rid] for rid in row_ids]}
    if not set(row_ids).issubset(payload.get('row_ids', [])):
        return None
    return {**payload, 'row_ids': list(row_ids)}


def completed_score(job, payload, runtime):
    selected = payload.get('row_ids') if 'evidence_file' in payload else [r['id'] for r in payload['rows']]
    for folder in _completed_folders(job):
        req_path = _storage_io.saved_input_path(folder / 'REQUEST.json')
        if not (folder / 'SOURCE.py').exists() or req_path is None or not (folder / 'RESULT.json').exists():
            continue
        if (folder / 'SOURCE.py').read_text() != payload['sources']['reference']:
            continue
        result = _project_result(read(folder / 'RESULT.json'), selected)
        if result is None:
            continue
        native = Path(result['path'])
        if 'jobs' not in native.parts or str(Path(*native.parts[:native.parts.index('jobs')])) != runtime:
            continue
        if _selected_payload(read(req_path), selected) != payload:
            continue
        return result, folder
    return None


def input_version(job):
    version = {}
    for name in ('workspace/task.json', 'EVIDENCE.json'):
        target = _storage_io.saved_input_path(Path(job) / name) or (Path(job) / name)
        info = target.stat()
        version[name] = [info.st_ino, info.st_size, info.st_mtime_ns]
    return version


def finish(job, folder, rows, available, derived, version, result):
    metadata = {'runtime': None, 'inputs_version': version, 'row_ids': rows,
                'available_row_ids': available, 'derived_checks': derived}
    if _project_result(result, rows) is not None:
        native = Path(result['path'])
        runtime = str(Path(*native.parts[:native.parts.index('jobs')]))
        metadata['runtime'] = runtime
        save(job / 'agent_replays/LAST_COMPLETED.json', {'folder': str(folder), **metadata})
    save(folder / 'TOOL_RECEIPT.json', {'at': now(), 'source_path': str(folder / 'SOURCE.py'),
         **metadata, 'execution': 'existing_remote_harbor_scorer',
         'independent_reference_disclosed': False, 'acceptance': False,
         'outer_semantic_repairs_consumed': 0})
    return {'note': 'scores.reference is your own current file, not a reference answer. This is development replay, not acceptance.', 'result': result}


def fast_completed(job, folder, source, row_ids, conn, derived, version):
    if _storage_io.saved_input_path(folder / 'REQUEST.json') is not None:
        return None
    for old in _completed_folders(job):
        previous = completed_metadata(job, old)
        if (previous.get('inputs_version') != version or previous.get('runtime') != conn.config['remote_root']
                or previous.get('derived_checks') != derived or not (old / 'SOURCE.py').exists()
                or (old / 'SOURCE.py').read_text() != source):
            continue
        available = previous.get('available_row_ids', [])
        wanted = available if row_ids is None else row_ids
        if (not isinstance(wanted, list) or not wanted or any(not isinstance(x, str) for x in wanted)
                or not set(wanted).issubset(previous.get('row_ids', []))):
            continue
        selected = [rid for rid in available if rid in wanted]
        result = _project_result(read(old / 'RESULT.json'), selected)
        old_req = _storage_io.saved_input_path(old / 'REQUEST.json')
        request = _selected_payload(read(old_req), selected) if old_req is not None else None
        if result is None or request is None:
            continue
        from constructor_brief import reserve_replay
        reserve_replay(job, folder.name)
        save(folder / 'REQUEST.json', request)
        (folder / 'SOURCE.py').write_text(source)
        save(folder / 'RESULT.json', result)
        save(folder / 'REUSED.json', {'at': now(), 'previous_folder': str(old), 'new_execution': False,
             'comparison': 'same runtime, exact scorer source, unchanged saved inputs and selected completed records'})
        return finish(job, folder, selected, available, derived, version, result)
    return None


def _release_native_trial_after_receipt(runtime_root, job_name, receipt_path, result):
    remote_jobs_path = Path(runtime_root) / 'remote_jobs.py'
    if not remote_jobs_path.is_file() or not Path(receipt_path).is_file():
        return
    try:
        spec = importlib.util.spec_from_file_location('resident_native_jobs_cleanup', str(remote_jobs_path))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if not hasattr(mod, 'release_completed_trial_inputs'):
            return
        report_path = result.get('path') if isinstance(result, dict) else None
        job_dir = Path(report_path).parent.parent if report_path else None
        mod.release_completed_trial_inputs(
            Path(runtime_root) / 'tasks' / job_name / 'trial',
            kind='score',
            report_saved=True,
            job_dir=job_dir,
            report_path=report_path,
            receipt_path=receipt_path,
            prune_report=True,
        )
    except Exception:
        pass


def replay(job, request_id, row_ids=None, *, evidence_provider=None):
    job = Path(job)
    folder = folder_for(job, request_id)
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / 'LOCK').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        source = (job / 'workspace/candidate.py').read_text()
        try:
            parsed, _ = protocol.extract(source)
            if parsed != source:
                raise ValueError('Save pure Python before replay')
        except (ValueError, SyntaxError) as error:
            raise PipelineError('invalid_verifier_module', str(error), stage='coding_tool', details={'path': str(job / 'workspace/candidate.py')}) from error
        conn = Connection()
        derived = bool(read(ROOT / 'CONFIG.json').get('agent_replay_derived_checks', False))
        version = input_version(job)
        cached = fast_completed(job, folder, source, row_ids, conn, derived, version)
        if cached is not None:
            return cached
        task = read(job / 'workspace/task.json')
        evidence_path = _storage_io.saved_input_path(job / 'EVIDENCE.json')
        rows = evidence_provider() if evidence_provider is not None else read(evidence_path or (job / 'EVIDENCE.json'))
        available_order = [r['id'] for r in rows]
        available = set(available_order)
        selected = list(available) if row_ids is None else row_ids
        if (not isinstance(selected, list) or not selected or
                any(not isinstance(x, str) or x not in available for x in selected)):
            raise ValueError('Select only existing development evidence row IDs')
        selected_rows = [r for r in rows if r['id'] in selected]
        if any(r['id'].startswith(('heldout-', 'paired-fresh-')) for r in selected_rows):
            from opencode_pending_validation_v1 import known_training_records
            if not known_training_records(job, selected_rows, evidence_only=True):
                raise ValueError('New check records must first be explicitly registered as repair inputs')
        # Unconditional reference-based payload whenever EVIDENCE.json exists on disk (~70 KB vs GBs).
        payload = {
            'kind': 'score',
            'context': task['context'],
            'contract': task['contract'],
            'sources': {'reference': source},
            'derived_checks': derived,
        }
        if evidence_path is not None and evidence_path.is_file():
            info = evidence_path.stat()
            payload.update(
                evidence_file={
                    'path': str(evidence_path.resolve()),
                    'version': [info.st_ino, info.st_size, info.st_mtime_ns],
                },
                row_ids=[row['id'] for row in selected_rows],
            )
        else:
            payload['rows'] = selected_rows

        existing_request = _storage_io.saved_input_path(folder / 'REQUEST.json')
        if existing_request is not None and read(existing_request) != payload:
            raise ValueError('Replay request_id already belongs to different code or evidence; use a new ID for an edit')
        request = folder / 'REQUEST.json'
        receipt = folder / 'RESULT.json'
        if not receipt.exists():
            if conn.resident:
                conn.remote.checked(Path(conn.config['remote_root']) / 'remote_jobs.py').stat()
        from constructor_brief import reserve_replay
        reserve_replay(job, request_id)
        if existing_request is None:
            save(request, payload)
            (folder / 'SOURCE.py').write_text(source)
        if receipt.exists():
            result = read(receipt)
        else:
            case = job.parent.parent.name
            name = '-'.join([case, job.parent.name, job.name, 'agent-replay', request_id])
            cached = completed_score(job, payload, conn.config['remote_root'])
            if cached is None:
                if conn.resident and (Path(conn.config['remote_root']) / 'launches' / (name + '.json')).exists():
                    result = conn.stage('status', name)
                    save(receipt, result)
                    save(folder / 'COLLECTED_EXISTING_JOB.json', {'at': now(), 'new_submission': False, 'native_name': name})
                else:
                    result = conn.run(name, payload, receipt)
                if conn.resident and isinstance(result, dict) and result.get('done') is True:
                    _release_native_trial_after_receipt(conn.config['remote_root'], name, receipt, result)
            else:
                result, previous = cached
                save(receipt, result)
                save(folder / 'REUSED.json', {'at': now(), 'previous_folder': str(previous),
                     'new_execution': False, 'comparison': 'same runtime and identical complete scoring input'})
        return finish(job, folder, [r['id'] for r in selected_rows], available_order, derived, version, result)
