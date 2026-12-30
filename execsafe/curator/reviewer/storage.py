"""Lossless on-disk compression; logical JSON paths and API values stay unchanged."""
import gzip
import json
import os
from pathlib import Path
import shutil
import tempfile

MIN_BYTES = 64 * 1024
PLAIN_NAMES = {'FINISHED.json', 'SUMMARY.json', 'DELIVERY.json', 'READY.json',
               'STATE.json', 'CONFIG.json', 'CURRENT.json', 'REPORT.json'}


def physical(path):
    path = Path(path)
    if path.exists():
        return path
    packed = path.with_name(path.name + '.gz')
    if packed.is_file():
        return packed
    return path


def exists(path):
    return physical(path).exists()


def text(path):
    p = physical(path)
    if p.name.endswith('.gz'):
        with gzip.open(p, 'rt', encoding='utf-8') as f:
            return f.read()
    return p.read_text(encoding='utf-8')


def read(path):
    return json.loads(text(path))


def json_paths(root, pattern):
    plain = set(Path(root).rglob(pattern))
    packed = {p.with_name(p.name[:-3]) for p in Path(root).rglob(pattern + '.gz')}
    return sorted(plain | packed)


def freeze(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if exists(path):
        if read(path) != value:
            raise ValueError('Immutable input/policy mismatch: ' + str(path))
        return
    data = (json.dumps(value, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')
    packed = len(data) >= MIN_BYTES and path.name not in PLAIN_NAMES
    target = path.with_name(path.name + '.gz') if packed else path
    if packed:
        data = gzip.compress(data, compresslevel=3, mtime=0)
    else:
        data = (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.' + path.name + '.', delete=False) as f:
        tmp = Path(f.name)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    try:
        try:
            os.link(tmp, target)
        except FileExistsError:
            if read(path) != value:
                raise ValueError('Immutable input/policy mismatch: ' + str(path))
    finally:
        tmp.unlink(missing_ok=True)


def archive_file(path):
    """Verify all decompressed bytes before removing one cold expanded file."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError('Do not archive symlinks')
    before = path.stat()
    if before.st_nlink != 1:
        raise ValueError('Do not archive shared hard links')
    dest = path.with_name(path.name + '.gz')
    tmp = None
    try:
        if not dest.exists():
            fd, name = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name + '.', suffix='.gz.tmp')
            tmp = Path(name)
            with os.fdopen(fd, 'wb') as target:
                with gzip.GzipFile(filename='', mode='wb', fileobj=target, compresslevel=3, mtime=0) as zipped:
                    with path.open('rb') as source:
                        shutil.copyfileobj(source, zipped, 1024 * 1024)
                target.flush()
                os.fsync(target.fileno())
            checked = tmp
        else:
            checked = dest
        with path.open('rb') as source, gzip.open(checked, 'rb') as restored:
            while True:
                chunk = source.read(1024 * 1024)
                if restored.read(len(chunk) or 1) != chunk:
                    raise ValueError('Decompressed bytes differ: ' + str(path))
                if not chunk:
                    break
        after = path.stat()
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
            raise ValueError('Source changed while compressing: ' + str(path))
        if tmp is not None:
            os.chmod(tmp, before.st_mode & 0o777)
            os.utime(tmp, ns=(before.st_atime_ns, before.st_mtime_ns))
            os.link(tmp, dest)
        packed_stat = dest.stat()
        if packed_stat.st_blocks * 512 >= before.st_blocks * 512:
            if tmp is not None:
                dest.unlink()
            return dict(path=str(path), status='kept_no_saving', released=0)
        path.unlink()
        return dict(path=str(path), compressed_path=str(dest), status='compressed_verified',
                    original_bytes=before.st_size, compressed_bytes=packed_stat.st_size,
                    original_allocated=before.st_blocks * 512,
                    compressed_allocated=packed_stat.st_blocks * 512,
                    released=(before.st_blocks - packed_stat.st_blocks) * 512)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
