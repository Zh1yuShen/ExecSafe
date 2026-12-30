"""Store complete trace records on disk when their text exceeds collector memory."""
import json
from pathlib import Path
import sqlite3
import sys
import zlib


class Records:
    def __init__(self, path, count):
        self.path, self.count = str(path), count

    def __len__(self):
        return self.count

    def __iter__(self):
        with sqlite3.connect('file:' + self.path + '?mode=ro', uri=True) as db:
            for blob, in db.execute('SELECT body FROM records ORDER BY sequence'):
                yield json.loads(zlib.decompress(blob))


def open_records(reference):
    path = Path(reference['path'])
    with sqlite3.connect('file:' + str(path) + '?mode=ro', uri=True) as db:
        metadata = json.loads(db.execute('SELECT value FROM metadata').fetchone()[0])
        count = db.execute('SELECT count(*) FROM records').fetchone()[0]
    if count != metadata['record_count'] or count != reference['record_count']:
        raise ValueError('External trace record count differs from the collector record')
    return dict(metadata['parse_result'], records=Records(path, count))


def store_trace(paths, destination):
    actor_dir = Path(__file__).resolve().parents[1]
    if actor_dir.name == 'actor' and (actor_dir / 'storage_hygiene.py').is_file() and str(actor_dir) not in sys.path:
        sys.path.insert(0, str(actor_dir))
    try:
        from execsafe.actor import trace_records
    except ImportError:
        import trace_records
    parse_trace = trace_records.parse_trace
    destination = Path(destination)
    temporary = destination.with_name(destination.name + '.partial')
    if destination.exists() or temporary.exists():
        raise FileExistsError('Inspect the previous trace collection before continuing')
    db = sqlite3.connect(temporary)
    db.execute('PRAGMA journal_mode=OFF')
    db.execute('PRAGMA cache_size=-8192')
    db.execute('PRAGMA temp_store=FILE')
    db.execute('CREATE TABLE lines(sequence INTEGER PRIMARY KEY, stamp REAL, body BLOB)')
    db.execute('CREATE TABLE records(sequence INTEGER PRIMARY KEY, body BLOB)')
    db.execute('CREATE TABLE metadata(value TEXT)')
    count = 0
    sources = []
    for path in paths:
        path = Path(path)
        before = path.stat().st_size
        file_lines = 0
        with path.open() as stream:
            for line in stream:
                line = line.rstrip('\n')
                try:
                    stamp = float(line.split(None, 2)[1])
                except (ValueError, IndexError):
                    stamp = float('inf')
                db.execute('INSERT INTO lines VALUES(?,?,?)',
                           (count, stamp, zlib.compress(line.encode(), 1)))
                count += 1
                file_lines += 1
        if path.stat().st_size != before:
            raise RuntimeError('A trace changed during collection: ' + str(path))
        sources.append(dict(path=str(path), bytes=before, lines=file_lines))
        db.commit()
    db.execute('CREATE INDEX trace_order ON lines(stamp,sequence)')

    class Sink:
        count = 0

        def append(self, record):
            db.execute('INSERT INTO records VALUES(?,?)',
                       (self.count, zlib.compress(json.dumps(record).encode(), 1)))
            self.count += 1

    sink = Sink()
    ordered = (zlib.decompress(blob).decode() for blob, in
               db.execute('SELECT body FROM lines ORDER BY stamp,sequence'))
    try:
        parsed = parse_trace(ordered, record_sink=sink)
    except TypeError:
        parsed = trace_records._parse_lines(ordered)
        for record in parsed.get('records', []):
            sink.append(record)
    parsed.pop('records')
    metadata = dict(parse_result=parsed, record_count=sink.count, raw_lines=count,
                    sources=sources, raw_payloads_preserved=True)
    db.execute('INSERT INTO metadata VALUES(?)', (json.dumps(metadata),))
    db.commit()
    db.close()
    temporary.replace(destination)
    return dict(storage='sqlite_trace_records_v1', path=str(destination),
                record_count=sink.count, raw_lines=count, sources=sources,
                raw_payloads_preserved=True)
