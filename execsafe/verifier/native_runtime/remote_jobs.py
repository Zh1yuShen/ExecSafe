"""Host-side staging and Harbor job receipts. No generated code runs here."""
from __future__ import annotations

import argparse
import base64
import fcntl
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io

ROOT = Path(__file__).resolve().parent
AUTHORIZED_STUDY_ROOTS = _storage_io.AUTHORIZED_STUDY_ROOTS
ENV = dict(os.environ)

SCORE_RUNTIME_FILES = (
    'storage_io.py', 'score.py', 'metric_contract.py', 'child_facts.py', 'security_effects.py',
    'access_facts.py', 'trace_records.py', 'execution_evidence.py', 'verifier_evidence.py',
    'evidence_facts.py', 'observed_outputs.py', 'actor_service_attribution.py', 'streamed_trace.py',
)
INSPECTION_RUNTIME_FILES = (
    'storage_io.py', 'score.py', 'metric_contract.py', 'trace_records.py',
    'execution_evidence.py', 'verifier_evidence.py', 'evidence_facts.py',
    'observed_outputs.py', 'streamed_trace.py',
)


def read(p):
    return _storage_io.read_json_any(p)


def save(p, value, *, compressed=False):
    if compressed:
        return _storage_io.write_json_zst(p, value, indent=2)
    return _storage_io.write_json_plain(p, value, indent=2)


def saved_input_path(path):
    return _storage_io.saved_input_path(path)


def read_saved_input(path):
    return _storage_io.read_json_any(path)


def protected_evidence_link_allowed(source, destination):
    return (source.st_uid == 0 and not source.st_mode & 0o022
            and bool(source.st_mode & 0o004) and source.st_dev == destination.st_dev)


def stage_inspection_evidence(asset, task):
    target = task / 'solution/EVIDENCE.json'
    info = asset.stat()
    if asset.is_symlink() or not protected_evidence_link_allowed(info, target.parent.stat()):
        shutil.copy2(asset, target)
        return
    version = [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns]
    os.link(asset, target)
    after = asset.stat()
    if [after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns] != version:
        raise RuntimeError('Inspection evidence changed during staging')
    save(task / 'INSPECTION_EVIDENCE_LINK.json', {
        'policy': 'protected-inspection-evidence-v1', 'source': str(asset),
        'source_version': version,
    })


def _link_or_copy(src, dst):
    if dst.exists() or dst.is_symlink():
        if not dst.is_symlink() and dst.samefile(src):
            return
        raise ValueError('Existing native artifact conflicts with original input: ' + str(dst))
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def _stage_referenced_cas_dir(asset, solution_dir):
    for candidate in (asset.parent / '.blob_cas', asset.parents[1] / '.blob_cas' if len(asset.parents) > 1 else None):
        if candidate is not None and candidate.is_dir():
            dest_cas = solution_dir / '.blob_cas'
            for shard in candidate.iterdir():
                if not shard.is_dir():
                    continue
                for blob in shard.iterdir():
                    if blob.is_file() and not blob.is_symlink():
                        target = dest_cas / shard.name / blob.name
                        target.parent.mkdir(parents=True, exist_ok=True)
                        if not target.exists():
                            _link_or_copy(blob, target)
            break


def _version_matches(info, expected):
    if len(expected) == 3:
        return [info.st_ino, info.st_size, info.st_mtime_ns] == expected
    if len(expected) == 4:
        return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns] == expected
    return False


def release_completed_trial_inputs(
    task,
    kind=None,
    report_saved=True,
    *,
    job_dir=None,
    report_path=None,
    receipt_path=None,
    prune_report=False,
    payload_sha256=None,
):
    """Auto-prune completed trial inputs (and verified duplicate REPORT.json) to <2 KB/job."""
    task = Path(task)
    if not report_saved:
        return None

    marker = task / 'INSPECTION_EVIDENCE_LINK.json'
    if kind is None:
        if marker.is_file():
            kind = 'inspection'
        else:
            saved_job = saved_input_path(task / 'solution/JOB.json') or saved_input_path(task / 'SUBMISSION.json')
            if saved_job is not None:
                job_data = read_saved_input(saved_job)
                kind = job_data.get('kind')
                if payload_sha256 is None:
                    payload_sha256 = _storage_io.canonical_payload_digest(job_data)
            elif (task / 'TRIAL_INPUTS_CLEANUP.json').is_file():
                kind = read(task / 'TRIAL_INPUTS_CLEANUP.json').get('kind')

    if kind == 'inspection':
        receipt = task / 'INSPECTION_EVIDENCE_LINK_CLEANUP.json'
        if not marker.is_file():
            return None
        if receipt.is_file() and read(receipt).get('removed') is True:
            return read(receipt)
        record = read(marker)
        if record.get('policy') != 'protected-inspection-evidence-v1':
            return None
        source = Path(record['source'])
        target = task / 'solution/EVIDENCE.json'
        reason = None
        if (not source.is_absolute() or source.is_symlink()
                or not source.resolve().is_relative_to((ROOT / 'evidence_assets').resolve())
                or target.is_symlink() or not source.is_file() or not target.is_file()):
            reason = 'source_or_target_unavailable'
        elif not target.samefile(source):
            reason = 'changed_inode_retained'
        else:
            info = source.stat()
            if [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns] != record['source_version']:
                reason = 'changed_source_version_retained'
        if reason is None:
            target.unlink()
        outcome = {'policy': record['policy'], 'removed': reason is None,
                   'retained_reason': reason, 'original_source_preserved': True}
        save(receipt, outcome)
        return outcome

    if kind != 'score':
        return None

    cleanup_receipt = task / 'TRIAL_INPUTS_CLEANUP.json'
    if payload_sha256 is None:
        saved_job = saved_input_path(task / 'solution/JOB.json') or saved_input_path(task / 'SUBMISSION.json')
        if saved_job is not None:
            job_data = read_saved_input(saved_job)
            payload_sha256 = _storage_io.canonical_payload_digest(job_data)
            evidence_meta = job_data.get('evidence_file')
        else:
            evidence_meta = None
    else:
        evidence_meta = None

    removed_files = []
    if task.exists():
        # Prune staged solution/EVIDENCE.json only when safe (hardlink/external source preserved).
        for ev_candidate in (
            task / 'solution/EVIDENCE.json',
            task / 'solution/EVIDENCE.json.zst',
            task / 'solution/EVIDENCE.json.gz',
        ):
            if ev_candidate.is_file() and not ev_candidate.is_symlink():
                st = ev_candidate.stat()
                source_ok = False
                if st.st_nlink > 1:
                    source_ok = True
                elif isinstance(evidence_meta, dict) and evidence_meta.get('path'):
                    src = Path(evidence_meta['path'])
                    if src.is_file():
                        source_ok = True
                if source_ok:
                    ev_candidate.unlink()
                    removed_files.append(str(ev_candidate.relative_to(task)))

        for rel in (
            'SUBMISSION.json', 'SUBMISSION.json.zst', 'SUBMISSION.json.gz',
            'solution/JOB.json', 'solution/JOB.json.zst', 'solution/JOB.json.gz',
        ):
            target = task / rel
            if target.is_file() or target.is_symlink():
                target.unlink()
                removed_files.append(rel)

        for name in SCORE_RUNTIME_FILES + ('main.py', 'submission.py'):
            script_copy = task / 'solution' / name
            if script_copy.is_file():
                script_copy.unlink()
                removed_files.append('solution/' + name)

        cas_copy = task / 'solution/.blob_cas'
        if cas_copy.is_dir():
            shutil.rmtree(cas_copy)
            removed_files.append('solution/.blob_cas')

        if not cleanup_receipt.exists() or removed_files:
            save(cleanup_receipt, {
                'policy': 'score-trial-inputs-cleanup-v1',
                'kind': 'score',
                'removed': True,
                'removed_files': removed_files,
                'payload_sha256': payload_sha256,
                'original_source_preserved': True,
            })

    report_removed = False
    if job_dir is not None and (prune_report or receipt_path is not None):
        job_dir = Path(job_dir)
        report_file = Path(report_path) if report_path is not None else saved_input_path(job_dir / 'agent/REPORT.json')
        can_prune_report = False
        if receipt_path is not None:
            rp = Path(receipt_path)
            if rp.is_file():
                stored = read(rp)
                if isinstance(stored, dict) and stored.get('done') is True and 'report' in stored:
                    if report_file is None or not report_file.is_file() or stored.get('report') == read(report_file):
                        can_prune_report = True
        elif prune_report:
            can_prune_report = True

        if can_prune_report:
            removed_job_files = []
            for cand in (
                job_dir / 'agent/REPORT.json',
                job_dir / 'agent/REPORT.json.zst',
                job_dir / 'agent/REPORT.json.gz',
            ):
                if cand.is_file():
                    cand.unlink()
                    removed_job_files.append(str(cand.relative_to(job_dir)))
                    report_removed = True
            save(job_dir / 'RESULT_CLEANUP.json', {
                'policy': 'score-trial-report-cleanup-v1',
                'kind': 'score',
                'report_removed': report_removed,
                'removed_files': removed_job_files,
                'receipt_path': str(receipt_path) if receipt_path is not None else None,
            })

    return read(cleanup_receipt) if cleanup_receipt.is_file() else None


def release_completed_inspection_link(task):
    return release_completed_trial_inputs(task, kind='inspection', report_saved=True)


def prepare(name, payload):
    task = ROOT / 'tasks' / name / 'trial'
    receipt = task / 'SUBMISSION.json'
    job = task / 'solution/JOB.json'
    marker = ROOT / 'launches' / (name + '.json')
    cleanup_marker = task / 'TRIAL_INPUTS_CLEANUP.json'
    saved_receipt = saved_input_path(receipt)
    saved_job = saved_input_path(job)
    if saved_receipt is not None:
        if read_saved_input(saved_receipt) != payload:
            raise RuntimeError('Frozen job payload differs')
        if saved_job is None or (not saved_job.samefile(saved_receipt) and read_saved_input(saved_job) != payload):
            raise RuntimeError('Prepared native job differs from its original submission')
        if saved_receipt != receipt or saved_job != job:
            trials = list((ROOT / 'jobs' / name).glob('*/result.json'))
            if not marker.is_file() or len(trials) != 1 or not read(trials[0]).get('finished_at'):
                raise RuntimeError('Archived native inputs require a completed original job; explicit reconciliation required')
    elif cleanup_marker.is_file():
        cleanup = read(cleanup_marker)
        if cleanup.get('payload_sha256') != _storage_io.canonical_payload_digest(payload):
            raise RuntimeError('Frozen job payload differs')
        trials = list((ROOT / 'jobs' / name).glob('*/result.json'))
        if not cleanup.get('removed') or not marker.is_file() or len(trials) != 1 or not read(trials[0]).get('finished_at'):
            raise RuntimeError('Pruned native inputs require a completed original job; explicit reconciliation required')
        return
    else:
        if saved_job is not None or marker.exists() or (ROOT / 'jobs' / name).exists():
            raise RuntimeError('Original native submission is missing; explicit reconciliation required')
        for folder in ['solution', 'tests', 'environment']:
            (task / folder).mkdir(parents=True, exist_ok=True)
        if payload['kind'] == 'capture':
            shutil.copy2(ROOT / 'capture.py', task / 'solution/main.py')
            shutil.copy2(ROOT / 'readiness_probe.py', task / 'solution/readiness_probe.py')
            storage_src = ROOT / 'storage_io.py'
            if not storage_src.is_file():
                storage_src = ROOT.parent / 'storage_io.py'
            if storage_src.is_file():
                shutil.copy2(storage_src, task / 'solution/storage_io.py')
        elif payload['kind'] == 'score':
            if 'evidence_file' in payload:
                requested = Path(payload['evidence_file']['path'])
                asset = requested.resolve(strict=True)
                shared = asset.is_relative_to(ROOT.resolve() / 'score_evidence_assets')
                authorized = _storage_io.is_authorized_study_path(
                    asset,
                    extra_roots=(ROOT.resolve(),),
                    configured_roots=AUTHORIZED_STUDY_ROOTS,
                )
                if shared and (requested != asset or asset.stat().st_mode & 0o777 != 0o600):
                    raise ValueError('Shared score evidence must be canonical and private')
                if asset.name not in ('EVIDENCE.json', 'EVIDENCE.json.gz', 'EVIDENCE.json.zst') or not (authorized or shared):
                    raise ValueError('Evidence reference must be an existing protected construction input')
                info = asset.stat()
                if not _version_matches(info, payload['evidence_file']['version']):
                    raise ValueError('Referenced construction evidence changed')
                staged = task / 'solution/EVIDENCE.json'
                if staged.exists():
                    if staged.is_symlink() or not staged.samefile(asset):
                        raise ValueError('Existing native evidence conflicts with the original input')
                else:
                    _link_or_copy(asset, staged)
                linked = asset.stat()
                if not _version_matches(linked, payload['evidence_file']['version']):
                    staged.unlink(missing_ok=True)
                    raise ValueError('Referenced evidence changed during task preparation')
                _stage_referenced_cas_dir(asset, task / 'solution')
            for filename in SCORE_RUNTIME_FILES:
                src = ROOT / filename
                if filename == 'storage_io.py' and not src.is_file():
                    src = ROOT.parent / 'storage_io.py'
                if src.is_file():
                    shutil.copy2(src, task / 'solution' / filename)
            shutil.copy2(ROOT / 'score.py', task / 'solution/main.py')
        elif payload['kind'] == 'inspection':
            for filename in INSPECTION_RUNTIME_FILES:
                src = ROOT / filename
                if filename == 'storage_io.py' and not src.is_file():
                    src = ROOT.parent / 'storage_io.py'
                if src.is_file():
                    shutil.copy2(src, task / 'solution' / filename)
            shutil.copy2(ROOT / 'inspection.py', task / 'solution/main.py')
            asset = (ROOT / payload['evidence_asset']).resolve()
            if not asset.is_relative_to((ROOT / 'evidence_assets').resolve()) or not asset.is_file():
                raise ValueError('Inspection evidence asset must be an existing scoped file')
            stage_inspection_evidence(asset, task)
        else:
            raise ValueError('Unrecognized job kind')
        (task / 'instruction.md').write_text('Run the frozen verifier-pipeline stage in this isolated fixture.\n')
        (task / 'task.toml').write_text('version = "1.0"\n[environment]\ndocker_image = "execsafe-ci:py311"\ncpus = 1\nmemory_mb = MEMORY_MB\n[agent]\ntimeout_sec = 900\n[verifier]\ntimeout_sec = 30\n'.replace('MEMORY_MB', '32768' if payload['kind'] == 'score' else ('8192' if payload['kind'] == 'capture' else '2048')))
        (task / 'environment/docker-compose.yaml').write_text('services:\n  main:\n    network_mode: none\n    pull_policy: never\n    cap_drop: [ALL]\n    cap_add: [SETUID, SETGID, CHOWN, DAC_OVERRIDE, FOWNER, SYS_PTRACE, KILL]\n    security_opt: [no-new-privileges:true]\n')
        (task / 'solution/solve.sh').write_text('#!/bin/bash\nset -eu\npython /solution/main.py\n')
        (task / 'tests/test.sh').write_text('#!/bin/bash\nmkdir -p /logs/verifier\ntest -s /logs/agent/REPORT.json && echo 1 > /logs/verifier/reward.txt || echo 0 > /logs/verifier/reward.txt\n')
        for filename in ['solution/solve.sh', 'tests/test.sh']:
            (task / filename).chmod(0o755)
        # Both names retain the complete original JSON without a second multi-GB write.
        save(job, payload, compressed=(payload['kind'] == 'score'))
        os.link(task / 'solution/JOB.json', receipt)
    if marker.exists():
        return
    if (ROOT / 'jobs' / name).exists():
        raise RuntimeError('Job without launch receipt; explicit reconciliation required')
    marker.parent.mkdir(exist_ok=True)
    with marker.with_suffix('.log').open('w') as log:
        p = subprocess.Popen(['harbor', 'run', '-p', str(ROOT / 'tasks' / name), '-a', 'oracle', '-n', '1',
                              '--max-retries', '0', '--job-name', name, '--jobs-dir', str(ROOT / 'jobs')],
                             cwd=ROOT, env=ENV, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    save(marker, {'pid': p.pid})


def status(name, *, receipt_path=None, prune_report=False):
    trials = list((ROOT / 'jobs' / name).glob('*/result.json'))
    if len(trials) == 1 and read(trials[0]).get('finished_at'):
        trial_dir = trials[0].parent
        p = trial_dir / 'agent/REPORT.json'
        saved_report = saved_input_path(p)
        cleanup_file = trial_dir / 'RESULT_CLEANUP.json'
        if saved_report is None:
            if cleanup_file.is_file():
                cleanup_rec = read(cleanup_file)
                rp = cleanup_rec.get('receipt_path')
                if rp and Path(rp).is_file():
                    stored = read(rp)
                    if isinstance(stored, dict) and stored.get('done') is True and 'report' in stored:
                        return {'done': True, 'report': stored['report'], 'path': str(p)}
                return {'done': True, 'report_pruned': True, 'cleanup': cleanup_rec, 'path': str(p)}
            agent = trial_dir / 'agent'
            exit_path = agent / 'exit-code.txt'
            exit_code = exit_path.read_text().strip() if exit_path.exists() else None
            log_path = agent / 'oracle.txt'
            log_tail = log_path.read_text(errors='replace')[-5000:] if log_path.exists() else ''
            return {'done': True, 'infrastructure_error': 'Stage produced no report; agent exit code: ' + str(exit_code),
                    'error_stage': 'native_stage_execution', 'agent_exit_code': exit_code,
                    'agent_log_tail': log_tail, 'trial': read(trials[0])}

        report_data = read(saved_report)
        result = {'done': True, 'report': report_data, 'path': str(p)}
        if receipt_path is not None:
            rp = Path(receipt_path)
            if not rp.is_file():
                save(rp, result, compressed=False)
            elif read(rp).get('report') != report_data:
                raise RuntimeError('Existing receipt disagrees with completed report: ' + str(rp))
        release_completed_trial_inputs(
            ROOT / 'tasks' / name / 'trial',
            report_saved=True,
            job_dir=trial_dir,
            report_path=saved_report,
            receipt_path=receipt_path,
            prune_report=prune_report,
        )
        return result
    marker = ROOT / 'launches' / (name + '.json')
    p = Path('/proc') / str(read(marker)['pid']) / 'cmdline'
    live = p.exists() and b'harbor' in p.read_bytes()
    return {'done': False, 'running': live} if live else {'done': False, 'infrastructure_error': 'No live Harbor controller'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['prepare', 'status', 'release'])
    parser.add_argument('--name', required=True)
    parser.add_argument('--payload')
    parser.add_argument('--receipt')
    parser.add_argument('--prune-report', action='store_true')
    args = parser.parse_args()
    if not re.fullmatch('[a-z0-9_-]+', args.name):
        raise ValueError('Unsafe job identifier')
    with (ROOT / 'JOBS.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action == 'prepare':
            prepare(args.name, read(Path(args.payload)))
            result = status(args.name, receipt_path=args.receipt, prune_report=args.prune_report)
        elif args.action == 'release':
            trials = list((ROOT / 'jobs' / args.name).glob('*/result.json'))
            job_dir = trials[0].parent if len(trials) == 1 else None
            result = release_completed_trial_inputs(
                ROOT / 'tasks' / args.name / 'trial',
                report_saved=True,
                job_dir=job_dir,
                receipt_path=args.receipt,
                prune_report=True,
            ) or {'released': False}
        else:
            result = status(args.name, receipt_path=args.receipt, prune_report=args.prune_report)
    out = ROOT / 'transport' / (args.name + '.b64')
    out.parent.mkdir(exist_ok=True)
    out.write_text(base64.b64encode(gzip.compress(json.dumps(result, ensure_ascii=False).encode())).decode())
    print(json.dumps({'path': str(out), 'characters': out.stat().st_size}))
