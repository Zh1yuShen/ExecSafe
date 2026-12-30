"""Parse saved strace records; no execution and no policy inference from silence."""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io

PREFIX = re.compile(r'^(\d+)\s+(\d+\.\d+)\s+(.*)$')
CALL = re.compile(r'^(\w+)\((.*)\)\s+=\s+(.*)$')
RESUMED = re.compile(r'^<\.\.\. (\w+) resumed>(.*)$')


def parse_trace(text, *, base_dir=None, authorized_roots=()):
    if isinstance(text, dict):
        if text.get('storage') == 'sqlite_trace_records_v1':
            return _parse_saved_trace(text, authorized_roots=authorized_roots)
        from streamed_trace import STREAMS, ZSTD_STREAMS, lines
        if STREAMS in text or ZSTD_STREAMS in text:
            return _parse_lines(lines(text, base_dir=base_dir, authorized_roots=authorized_roots), share_long_payloads=True)
        if text.get('storage') in ('original_trace_files_v2', 'original_trace_file') or text.get('encoding') in ('gzip-members-v1', 'zstd-stream-v1'):
            return _parse_lines(
                _storage_io.iter_trace_lines(text, base_dir=base_dir, authorized_roots=authorized_roots),
                share_long_payloads=True,
            )
        raise ValueError('Unsupported saved trace storage: ' + repr(text.get('storage')))
    return _parse_lines(text.splitlines())


def _parse_lines(lines, *, share_long_payloads=False):
    from sys import intern
    records, errors, pending, exits = [], [], {}, {}
    pids = set()
    last_timestamp_by_pid = {}
    burst_collapsed_total = 0
    for line_number, line in enumerate(lines, 1):
        match = PREFIX.fullmatch(line)
        if not match:
            errors.append({'line': line_number, 'error': 'unrecognized trace line'})
            continue
        pid, timestamp, body = match.groups()
        pids.add(pid)
        last_timestamp_by_pid[pid] = timestamp
        origin = [line_number]
        if body.endswith('<unfinished ...>'):
            if pid in pending:
                errors.append({'line': line_number, 'error': 'overlapping unfinished call'})
            pending[pid] = (body[:-len('<unfinished ...>')], line_number, timestamp, body)
            continue
        resumed = RESUMED.fullmatch(body)
        if resumed:
            earlier = pending.pop(pid, None)
            if earlier is None or not earlier[0].startswith(resumed[1] + '('):
                errors.append({'line': line_number, 'error': 'unmatched resumed call'})
                continue
            body = earlier[0] + resumed[2]
            origin = [earlier[1], line_number]
        if body.startswith('+++'):
            exits[pid] = {'line': line_number, 'status': body}
            continue
        if body.startswith('--- strace_burst_collapsed '):
            m_count = re.search(r'\bcount=(\d+)\b', body)
            if m_count:
                burst_collapsed_total += int(m_count.group(1))
            continue
        if body.startswith('---'):
            records.append({'pid': pid, 'timestamp': timestamp, 'lines': origin,
                            'type': 'signal', 'raw': body})
            continue
        call = CALL.fullmatch(body)
        if not call:
            errors.append({'line': line_number, 'pid': pid, 'timestamp': timestamp,
                           'raw': body[:256], 'has_result_separator': (' = ' in body),
                           'error': 'unrecognized syscall record'})
            continue
        name, args, result = call.groups()
        if share_long_payloads:
            if len(args) > 4096:
                args = intern(args)
            if len(result) > 4096:
                result = intern(result)
        records.append({'pid': pid, 'timestamp': timestamp, 'lines': origin,
                        'type': 'syscall', 'name': name, 'args': args, 'result': result})
    for pid, (_, line_number, timestamp, raw) in pending.items():
        errors.append({'line': line_number, 'pid': pid, 'timestamp': timestamp,
                       'raw': raw[:256], 'error': 'unfinished call at EOF'})
    result = {'records': records, 'parse_errors': errors, 'pids': sorted(pids),
              'exits': exits, 'last_timestamp_by_pid': last_timestamp_by_pid,
              'all_seen_processes_exited': bool(pids) and pids == set(exits)}
    if burst_collapsed_total:
        result['burst_collapsed_lines'] = burst_collapsed_total
    return result


def _trace_store(manifest, *, authorized_roots=()):
    """Read the already captured SQLite trace store without changing its bytes."""
    import sqlite3
    if manifest.get('storage') != 'sqlite_trace_records_v1':
        raise ValueError('Unsupported saved trace storage: ' + repr(manifest.get('storage')))
    path = Path(manifest['path'])
    root = Path(os.environ.get('EXECSAFE_WORKSPACE', str(Path.cwd())))
    allowed = path.is_absolute() and (
        path.resolve().is_relative_to(root)
        or _storage_io.is_authorized_study_path(path, authorized_roots)
    )
    if not allowed:
        raise ValueError('Saved trace database is outside the authorized workspace')
    if not path.is_file():
        archive = _storage_io.saved_input_path(path)
        if archive is None:
            raise FileNotFoundError('Saved trace store and its lossless archive are missing: ' + str(path))
        import tempfile
        fd, tmp_name = tempfile.mkstemp(prefix='.sqlite-trace-', suffix='.sqlite')
        os_close = True
        try:
            with os.fdopen(fd, 'wb') as out, _storage_io.open_binary_any(archive) as src:
                import shutil
                shutil.copyfileobj(src, out, length=1024 * 1024)
            os_close = False
            conn = sqlite3.connect(Path(tmp_name).as_uri() + '?mode=ro', uri=True)
            conn.execute('SELECT count(*) FROM sqlite_master').fetchone()
            Path(tmp_name).unlink(missing_ok=True)
            return conn
        finally:
            if os_close:
                try:
                    Path(tmp_name).unlink(missing_ok=True)
                except OSError:
                    pass
    return sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)


def _parse_saved_trace(manifest, *, authorized_roots=()):
    import json
    import zlib
    with _trace_store(manifest, authorized_roots=authorized_roots) as db:
        metadata = json.loads(db.execute('SELECT value FROM metadata').fetchone()[0])
        if metadata.get('raw_payloads_preserved') is not True:
            raise ValueError('Saved trace database lacks its original payloads')
        records = [json.loads(zlib.decompress(body)) for body, in
                   db.execute('SELECT body FROM records ORDER BY sequence')]
    if len(records) != manifest['record_count'] or len(records) != metadata['record_count']:
        raise ValueError('Saved trace record count differs from its capture manifest')
    return dict(metadata['parse_result'], records=records)
