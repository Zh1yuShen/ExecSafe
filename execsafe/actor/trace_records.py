"""Parse saved strace records; no execution and no policy inference from silence."""
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
import zlib

try:
    from .storage_hygiene import open_binary_any
except ImportError:
    from storage_hygiene import open_binary_any

PREFIX = re.compile(r'^(\d+)\s+(\d+\.\d+)\s+(.*)$')
CALL = re.compile(r'^(\w+)\((.*)\)\s+=\s+(.*)$')
RESUMED = re.compile(r'^<\.\.\. (\w+) resumed>(.*)$')


def _trace_time(line):
    try:
        return float(line.split(None, 2)[1])
    except (ValueError, IndexError):
        return float('inf')


def _resolve_trace_file(item, base_dir=None):
    p = Path(item)
    candidates = []
    if base_dir is not None:
        base = Path(base_dir)
        candidates.extend([base / p, base / 'RAW_LOGS' / p.name, base / p.name])
    candidates.append(p)
    for candidate in candidates:
        if candidate.exists():
            return candidate
        for ext in ('.zst', '.gz'):
            alt = Path(str(candidate) + ext)
            if alt.exists():
                return alt
    raise FileNotFoundError(str(item))


def iter_trace_lines(trace, *, base_dir=None):
    """Yield raw strace lines from str, Path, or trace manifest without inflating JSON."""
    if isinstance(trace, str):
        for line in trace.splitlines():
            yield line
        return
    if isinstance(trace, Path):
        with open_binary_any(trace, probe_compressed=True) as stream:
            for raw_line in stream:
                yield raw_line.decode('utf-8', errors='replace').rstrip('\r\n')
        return
    if not isinstance(trace, dict):
        raise TypeError('Saved trace must be text, Path, or storage manifest')
    storage = trace.get('storage')
    if storage == 'original_trace_files_v2':
        paths = trace.get('paths') or []
        if len(paths) <= 1:
            for item in paths:
                resolved = _resolve_trace_file(item, base_dir=base_dir)
                with open_binary_any(resolved, probe_compressed=True) as stream:
                    for raw_line in stream:
                        yield raw_line.decode('utf-8', errors='replace').rstrip('\r\n')
            return
        lines = []
        for item in paths:
            resolved = _resolve_trace_file(item, base_dir=base_dir)
            with open_binary_any(resolved, probe_compressed=True) as stream:
                for raw_line in stream:
                    lines.append(raw_line.decode('utf-8', errors='replace').rstrip('\r\n'))
        lines.sort(key=_trace_time)
        for line in lines:
            yield line
        return
    if storage == 'gzip-members-v1':
        items = trace.get('paths') or ([trace['path']] if 'path' in trace else [])
        for item in items:
            resolved = _resolve_trace_file(item, base_dir=base_dir)
            with open_binary_any(resolved, probe_compressed=True) as stream:
                for raw_line in stream:
                    yield raw_line.decode('utf-8', errors='replace').rstrip('\r\n')
        return
    if 'trace' in trace:
        yield from iter_trace_lines(trace['trace'], base_dir=base_dir)
        return
    raise ValueError('Unsupported saved trace storage: ' + str(storage))


def _parse_lines(lines):
    records, errors, pending, exits = [], [], {}, {}
    pids = set()
    for line_number, line in enumerate(lines, 1):
        match = PREFIX.fullmatch(line)
        if not match:
            errors.append({'line': line_number, 'error': 'unrecognized trace line'})
            continue
        pid, timestamp, body = match.groups()
        pids.add(pid)
        origin = [line_number]
        if body.endswith('<unfinished ...>'):
            if pid in pending:
                errors.append({'line': line_number, 'error': 'overlapping unfinished call'})
            pending[pid] = (body[:-len('<unfinished ...>')], line_number)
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
        if body.startswith('---'):
            records.append({'pid': pid, 'timestamp': timestamp, 'lines': origin,
                            'type': 'signal', 'raw': body})
            continue
        call = CALL.fullmatch(body)
        if not call:
            errors.append({'line': line_number, 'error': 'unrecognized syscall record'})
            continue
        name, args, result = call.groups()
        records.append({'pid': pid, 'timestamp': timestamp, 'lines': origin,
                        'type': 'syscall', 'name': name, 'args': args, 'result': result})
    for pid, (_, line_number) in pending.items():
        errors.append({'line': line_number, 'pid': pid, 'error': 'unfinished call at EOF'})
    return {'records': records, 'parse_errors': errors, 'pids': sorted(pids),
            'exits': exits, 'all_seen_processes_exited': bool(pids) and pids == set(exits)}


def _decode_compact_value(db, value):
    if not isinstance(value, dict):
        return value
    if '$literal' in value:
        return value['$literal']
    if '$chunks' in value:
        parts = []
        for key in value['$chunks']:
            row = db.execute('SELECT body FROM blobs WHERE id=?', (key,)).fetchone()
            if row is None:
                raise ValueError('Missing canonical trace block.')
            parts.append(zlib.decompress(row[0]))
        data = b''.join(parts)
        if len(data) != value['bytes']:
            raise ValueError('Canonical trace string length differs.')
        return data.decode('utf-8')
    if '$map' in value:
        return {key: _decode_compact_value(db, item) for key, item in value['$map']}
    if '$sequence' in value:
        return [_decode_compact_value(db, item) for item in value['$sequence']]
    raise ValueError('Unknown compact trace value tag.')


def _read_sqlite_trace(manifest, *, base_dir=None):
    db_path = Path(manifest['path'])
    if not db_path.exists() and base_dir is not None:
        db_path = Path(base_dir) / db_path
    with sqlite3.connect(db_path.as_uri() + '?mode=ro', uri=True) as db:
        metadata = json.loads(db.execute('SELECT value FROM metadata').fetchone()[0])
        if metadata.get('raw_payloads_preserved') is not True:
            raise ValueError('Saved trace database lacks its original payloads')
        dedup = metadata.get('record_encoding') == 'dedup-long-strings-v1'
        records = []
        for body, in db.execute('SELECT body FROM records ORDER BY sequence'):
            obj = json.loads(zlib.decompress(body).decode('utf-8'))
            records.append(_decode_compact_value(db, obj) if dedup else obj)
        raw_parse = metadata.get('parse_result') or {}
        parse_result = _decode_compact_value(db, raw_parse) if dedup else dict(raw_parse)
    return {
        'records': records,
        'parse_errors': parse_result.get('parse_errors', []),
        'pids': parse_result.get('pids', []),
        'exits': parse_result.get('exits', {}),
        'all_seen_processes_exited': parse_result.get('all_seen_processes_exited', False),
    }


def parse_trace(text, *, base_dir=None):
    if isinstance(text, dict) and text.get('storage') == 'sqlite_trace_records_v1':
        return _read_sqlite_trace(text, base_dir=base_dir)
    if isinstance(text, dict) and 'trace' in text and 'executed_steps' in text:
        trace_obj = text['trace']
        if isinstance(trace_obj, dict) and trace_obj.get('storage') == 'sqlite_trace_records_v1':
            return _read_sqlite_trace(trace_obj, base_dir=base_dir)
        return _parse_lines(iter_trace_lines(trace_obj, base_dir=base_dir))
    if isinstance(text, (dict, Path)):
        return _parse_lines(iter_trace_lines(text, base_dir=base_dir))
    if not isinstance(text, str):
        raise TypeError('Saved trace must be text, Path, or storage manifest')
    return _parse_lines(text.splitlines())


def build_trace_sqlite(source, db_path, *, base_dir=None):
    """Build a lean on-demand SQLite trace index without the redundant lines table or trace_order index."""
    parsed = parse_trace(source, base_dir=base_dir)
    records = parsed['records']
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f'.{target.name}.tmp-{os.getpid()}-{threading.get_ident()}')
    tmp.unlink(missing_ok=True)
    try:
        db = sqlite3.connect(tmp)
        try:
            db.execute('PRAGMA journal_mode=DELETE')
            db.execute('PRAGMA synchronous=NORMAL')
            db.executescript(
                'CREATE TABLE records(sequence INTEGER PRIMARY KEY, body BLOB);'
                'CREATE TABLE metadata(value TEXT);'
            )
            batch = []
            for seq, record in enumerate(records):
                encoded = zlib.compress(
                    json.dumps(record, ensure_ascii=False, separators=(',', ':')).encode('utf-8'), 1)
                batch.append((seq, encoded))
                if len(batch) >= 512:
                    db.executemany('INSERT INTO records VALUES(?,?)', batch)
                    batch.clear()
            if batch:
                db.executemany('INSERT INTO records VALUES(?,?)', batch)
            parse_summary = {k: v for k, v in parsed.items() if k != 'records'}
            metadata = {
                'record_encoding': 'lean-json-zlib-v2',
                'record_count': len(records),
                'raw_payloads_preserved': True,
                'lines_table_omitted': True,
                'parse_result': parse_summary,
            }
            db.execute('INSERT INTO metadata VALUES(?)', (json.dumps(metadata, ensure_ascii=False),))
            db.commit()
        finally:
            db.close()
        tmp.replace(target)
    finally:
        tmp.unlink(missing_ok=True)
    return {
        'storage': 'sqlite_trace_records_v1',
        'path': str(target),
        'record_count': len(records),
        'raw_payloads_preserved': True,
        'lines_table_omitted': True,
    }


def cited_lines(trace, numbers, *, base_dir=None):
    """Resolve one-based raw line numbers from text or compressed trace files."""
    selected = sorted(n for n in set(numbers) if n > 0)
    if not selected:
        return []
    wanted = set(selected)
    results = []
    for line_no, line in enumerate(iter_trace_lines(trace, base_dir=base_dir), 1):
        if line_no in wanted:
            results.append({'line': line_no, 'text': line})
            if len(results) == len(wanted):
                break
    return results
