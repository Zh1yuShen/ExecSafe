"""Score archived SQLite evidence with the existing isolated batch scorer."""
from __future__ import annotations

import fcntl
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from common import ROOT, load, read, save

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io

RUNTIME = ROOT / 'archive_initialization_runtime'
WORKSPACE = Path(os.environ.get('EXECSAFE_WORKSPACE', str(Path.cwd())))
FORMAT = 'sqlite_trace_records_v1'


def archived(row):
    trace = row['evidence'].get('trace')
    return isinstance(trace, dict) and trace.get('storage') == FORMAT


def score(name, payload, rows, receipt, *, require_archive=True):
    if re.fullmatch(r'[a-zA-Z0-9_.-]+', name) is None or name in {'.', '..'}:
        raise ValueError('Invalid saved scoring job name')
    assert Path(receipt).absolute().is_relative_to(ROOT) or _storage_io.is_authorized_study_path(receipt, extra_roots=(ROOT,))
    assert payload['kind'] == 'score' and payload['derived_checks'] is False and set(payload['sources']) == {'reference'}
    request = {k: v for k, v in payload.items() if k not in ('evidence_file', 'row_ids', 'rows')}
    request['rows'] = rows
    native = load('batch04_archived_score_method', ROOT / 'method_snapshot/score_saved.py')
    job = RUNTIME / 'tasks' / name / 'trial/solution/JOB.json'
    output = RUNTIME / 'jobs' / name / 'REPORT.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    job.parent.mkdir(parents=True, exist_ok=True)
    with (output.parent / 'LOCK').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if output.is_file():
            if read(job) != request:
                raise ValueError('The saved archive score uses different input')
        else:
            with tempfile.TemporaryDirectory(prefix='batch04-saved-archive-', dir='/tmp') as directory:
                folder = Path(directory)
                for module in (*native.MODULES, 'storage_io.py'):
                    src = ROOT / 'native_runtime' / module
                    if module == 'storage_io.py' and not src.is_file():
                        src = ROOT.parent / 'storage_io.py'
                    if src.is_file():
                        shutil.copyfile(src, folder / module)
                path = folder / 'JOB.json'
                with path.open('w') as f:
                    json.dump(request, f, ensure_ascii=False, separators=(',', ':'))
                path.chmod(0o600)
                command = [native.DOCKER, 'run', '--rm', '--pull=never', '--network=none', '--cpus=1', '--memory=32g',
                           '--cap-drop=ALL', '--security-opt=no-new-privileges']
                for cap in ('SETUID', 'SETGID', 'CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'SYS_PTRACE', 'KILL'):
                    command += ['--cap-add', cap]
                mounted = set()
                for row in rows:
                    if not archived(row):
                        continue
                    trace = row['evidence']['trace']
                    raw_path = Path(trace['path'])
                    if not raw_path.is_file():
                        archive = _storage_io.saved_input_path(raw_path)
                        if archive is None:
                            raise FileNotFoundError('Missing archived SQLite trace: ' + str(raw_path))
                        original = archive.resolve(strict=True)
                        compressed = True
                    else:
                        original = raw_path.resolve(strict=True)
                        compressed = False
                    if (not (original.is_relative_to(WORKSPACE) or _storage_io.is_authorized_study_path(original, extra_roots=(ROOT,)))
                            or not original.is_file()
                            or trace.get('raw_payloads_preserved') is not True):
                        raise ValueError('The archive is outside the saved absolute evidence binding')
                    if raw_path in mounted:
                        continue
                    actual = original
                    info = original.stat()
                    if compressed or not info.st_mode & 0o004:
                        actual = folder / f'saved-{len(mounted):02}.sqlite'
                        if compressed:
                            with _storage_io.open_binary_any(original) as src, actual.open('wb') as dst:
                                shutil.copyfileobj(src, dst, length=4 * 1024**2)
                        else:
                            shutil.copyfile(original, actual)
                        actual.chmod(0o644)
                        after = original.stat()
                        if (info.st_ino, info.st_size, info.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
                            raise RuntimeError('The original trace changed during score setup')
                    command += ['--mount', 'type=bind,source=' + str(actual) + ',target=' + str(raw_path) + ',readonly']
                    mounted.add(raw_path)
                if require_archive and not mounted:
                    raise ValueError('No saved SQLite trace in requested archive score')
                command += ['--mount', 'type=bind,source=' + directory + ',target=/solution', '--tmpfs', '/logs',
                            native.IMAGE, '/bin/bash', '-ec', 'python /solution/score.py; cat /logs/agent/REPORT.json']
                with (folder / 'NATIVE_REPORT.json').open('wb') as out, (output.parent / 'SCORER.stderr').open('ab') as err:
                    subprocess.run(command, env=native.ENV, stdout=out, stderr=err, check=True, timeout=1800)
                report = read(folder / 'NATIVE_REPORT.json')
                if report.get('infrastructure_error') or [r['id'] for r in report['rows']] != [r['id'] for r in rows]:
                    raise RuntimeError('Archive scorer did not return exactly the requested rows')
                staged = job.with_suffix('.writing')
                with path.open('rb') as src, gzip.open(staged, 'wb', compresslevel=1) as dst:
                    shutil.copyfileobj(src, dst)
                staged.chmod(0o600)
                staged.replace(job)
                save(output, report)
        result = {'done': True, 'report': read(output), 'path': str(output)}
        save(receipt, result)
        return result


def load_archived_rows_from_payload(payload, *, authorized_roots=()):
    rows = payload.get('rows')
    if rows is not None:
        return rows
    source = payload['evidence_file']
    path = Path(source['path']).resolve(strict=True)
    info = path.stat()
    expected = source['version']
    version_ok = (
        [info.st_ino, info.st_size, info.st_mtime_ns] == expected
        or [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns] == expected
    )
    allowed = path.is_relative_to(ROOT) or _storage_io.is_authorized_study_path(path, extra_roots=authorized_roots)
    if not allowed or path.name not in ('EVIDENCE.json', 'EVIDENCE.json.zst', 'EVIDENCE.json.gz') or not version_ok:
        raise ValueError('Saved archive score evidence binding changed')
    wanted = list(payload['row_ids'])
    wanted_set = set(wanted)
    rows = [row for row in read(path) if row['id'] in wanted_set]
    if [row['id'] for row in rows] != wanted:
        raise ValueError('Archive score selected different records')
    return rows


def install(has_archive):
    if not has_archive:
        return
    from connection import Connection
    original = Connection.run

    def from_archive(self, name, payload, receipt):
        if (not self.resident or payload.get('kind') != 'score' or payload.get('derived_checks') is not False
                or set(payload.get('sources', {})) != {'reference'} or Path(receipt).exists()):
            return original(self, name, payload, receipt)
        rows = load_archived_rows_from_payload(payload)
        if not any(archived(row) for row in rows):
            return original(self, name, payload, receipt)
        return score(name, payload, rows, receipt)

    Connection.run = from_archive
