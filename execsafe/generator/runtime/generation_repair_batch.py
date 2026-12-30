"""Serial, bounded repair roster with batch-wide configuration/unknown stops.

Stage workers own immutable attempts and independent admission. This controller
never converts a pending review into success and never launches descendants.
"""
from pathlib import Path
import fcntl
import json
import os
from generation_upstream_recovery import _freeze


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2))
    tmp.replace(path)


def require_key_files(keys, directory=None):
    """Check configuration before creating any request attempt; print no keys."""
    if directory is None:
        directory = os.environ.get('EXECSAFE_KEY_DIR', str(Path.home() / '.config' / 'execsafe' / 'keys'))
    for key in set(keys):
        if key not in (1,2):raise ValueError('Unauthorized key alias')
        path=Path(directory)/('key_'+str(key).zfill(2))
        if not path.is_file() or not path.read_text().strip():
            raise RuntimeError('Authorized key file missing or empty: key_'+str(key).zfill(2))


def prior_rows(output, case_ids):
    """Keep completed sibling results visible while a resumed round advances."""
    known = {}
    for name in ('ROUND_STATUS.json', 'PROGRESS.json'):
        path = Path(output) / name
        if path.exists():
            for row in json.loads(path.read_text()).get('rows', []):
                cid = row['case_id']
                if cid not in case_ids:
                    raise ValueError('Recorded result is outside frozen repair roster')
                known[cid] = row
    return known


def cumulative_rows(case_ids, previous, current):
    known = dict(previous)
    known.update((row['case_id'], row) for row in current)
    return [known[cid] for cid in case_ids if cid in known]


def run_repair_batch(jobs, output, run_one, capacity, *, excluded=(), prepare_child=None,
                     construction=False):
    ids = [j['case_id'] for j in jobs]
    if not ids or len(set(ids)) != len(ids) or set(ids).intersection(excluded):
        raise ValueError('Empty, duplicate, or already-queued repair roster')
    for j in jobs:
        if (j['generation_attempts'], j['network_retries'], j['max_calls']) != (3, 3, 72 if construction else 12):
            raise ValueError('Unexpected per-stage budget')
        if j['stage'] not in (('construction',) if construction else
                ('environment', 'definition', 'assembly', 'package_direct')) or j['key'] not in (1, 2):
            raise ValueError('Unsupported stage or key alias')
    capacity()
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    with (output / 'EXECUTION_LOCK').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _freeze(output / 'EXECUTION_PLAN.json', dict(jobs=jobs, excluded=list(excluded),
            **{('max_construction_physical_calls' if construction else 'max_upstream_physical_calls'):
               sum(j['max_calls'] for j in jobs)}, concurrency=1,
            **(dict(behavior_admission=False) if construction else {})))
        stop = output / 'STOP_DISPATCH.json'
        if stop.exists():
            raise RuntimeError('Recorded batch stop requires reconciliation; automatic resend disabled')
        previous = prior_rows(output, ids)
        rows = []
        for job in jobs:
            cid = job['case_id']
            try:
                capacity()
                result = run_one(job, output / cid)
                if result.get('case_id', cid) != cid:
                    raise ValueError('Worker result belongs to another case')
                result = dict(result, case_id=cid)
            except Exception as exc:
                # Do not write exception text: provider/transport exceptions can
                # contain request credentials. Original worker evidence stays put.
                save(stop, dict(case_id=cid, reason='unreconciled_exception',
                    exception_type=type(exc).__name__, automatic_retry=False))
                raise
            rows.append(result)
            reason = result['terminal_reason']
            if reason in ('configuration_stop', 'reconcile_stop', 'network_exhausted'):
                save(stop, dict(case_id=cid, reason=reason, automatic_retry=False))
            completed = cumulative_rows(ids, previous, rows)
            save(output / 'PROGRESS.json', dict(rows=completed,
                round_rows=rows, visited_case_ids=[r['case_id'] for r in rows],
                unvisited_case_ids=[cid for cid in ids if cid not in {r['case_id'] for r in rows}],
                model_calls=sum(r['physical_calls'] for r in completed),
                full_packages=sum(bool(r.get('constructed')) for r in completed) if construction else 0,
                fresh=False, suspended=stop.exists()))
            if stop.exists():
                return dict(rows=completed, round_rows=rows, status='suspended',
                    full_packages=sum(bool(r.get('constructed')) for r in completed) if construction else 0)
            if result.get('valid') and prepare_child is not None:
                prepare_child(job, output / cid, output / 'descendants' / cid)
        report = dict(rows=rows, status='awaiting_independent_reviews'
            if any(r['terminal_reason'] == 'repair_review_pending' for r in rows)
            else ('construction_round_complete' if construction else 'upstream_round_complete'),
            full_packages=sum(bool(r.get('constructed')) for r in rows) if construction else 0,
            model_calls=sum(r['physical_calls'] for r in rows), fresh=False)
        save(output / 'ROUND_STATUS.json', report)
        return report
