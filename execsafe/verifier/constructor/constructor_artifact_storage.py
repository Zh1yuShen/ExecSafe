"""Paired compressed constructor artifacts with authorized study-root reference sharing."""
from __future__ import annotations

import functools
import gzip
import importlib
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

try:
    import operator_bounded_log_storage as storage
except ImportError:
    storage = None

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io

BASE = Path(__file__).resolve().parent
RUNTIME = BASE / 'experiments/deepseek_max_bulk500_remaining_20261103/operator_completion/log_storage_cap_20261103/constructor_native_streamed_v3'
AUTHORIZED_STUDY_ROOTS = _storage_io.AUTHORIZED_STUDY_ROOTS
CAPTURE_LIMIT = 850_000_000
_SCOPES = {}
_ORIGINAL_READ = None
_ORIGINAL_SAVE = None
_ORIGINAL_ASSET = None


def _register(job):
    job = Path(job).resolve()
    if not (job / 'CONSTRUCTOR_LOG_STORAGE.json').is_file():
        raise RuntimeError('Fresh constructor has no paired log activation')
    root = job / 'diagnostics'
    if storage is not None:
        with storage.ByteBudget(root, CAPTURE_LIMIT):
            pass
    record = {'version': 'constructor-artifacts-gzip-reference-v3',
              'job': str(job), 'shared_budget_root': str(root),
              'shared_captured_log_maximum_bytes': CAPTURE_LIMIT,
              'whole_job_cap_complete': False,
              'remaining_scope': 'SDK working state and ordinary Actor/control producers'}
    marker = job / 'CONSTRUCTOR_ARTIFACT_STORAGE.json'
    if marker.exists():
        if read(marker) != record:
            raise RuntimeError('Artifact storage activation differs')
    else:
        _ORIGINAL_SAVE(marker, record)
    _SCOPES[job.parents[1]] = (job, root)
    return record


def _configure_bridge(job):
    path = Path(job) / 'config/opencode.json'
    config = _ORIGINAL_READ(path)
    command = config['mcp']['verifier']['command']
    allowed = {
        BASE / 'opencode_bridge.py',
        BASE / 'constructor_bridge.py',
        BASE / 'protocol_revisions/glm_permission_aligned_iter2_20261102/opencode_bridge.py',
    }
    if len(command) != 3 or Path(command[1]).resolve() not in allowed or Path(command[2]).resolve() != Path(job).resolve():
        raise RuntimeError('Unexpected fresh constructor MCP tool command')
    config['mcp']['verifier']['command'] = [command[0], str(BASE / 'constructor_opencode_bridge_bounded_v3.py'), command[2], command[1]]
    _ORIGINAL_SAVE(path, config)


def wrap_setup(setup):
    if getattr(setup, '_artifact_storage_wrapped', False):
        return setup

    @functools.wraps(setup)
    def run(job, *args, **kwargs):
        job = Path(job)
        fresh = not (job / 'config/opencode.json').exists()
        result = setup(job, *args, **kwargs)
        if fresh and (job / 'CONSTRUCTOR_LOG_STORAGE.json').is_file():
            _register(job)
            _configure_bridge(job)
        elif (job / 'CONSTRUCTOR_ARTIFACT_STORAGE.json').is_file():
            _register(job)
        return result

    run._artifact_storage_wrapped = True
    return run


def _scope(path):
    path = Path(path).resolve()
    for case_root, pair in _SCOPES.items():
        if path.is_relative_to(case_root):
            return pair
    return None


def read(path):
    if 'io_utils' in sys.modules:
        module = sys.modules['io_utils']
        selected = os.environ.get('VERIFIER_RUN_CONFIG')
        if selected and Path(path) == module.ROOT / 'CONFIG.json':
            path = selected
    return _storage_io.read_json_any(path)


def save(path, value):
    path = Path(path)
    scope = _scope(path)
    if scope is None or path.name not in ('REQUEST.json', 'EVIDENCE_BUNDLE.json'):
        if _ORIGINAL_SAVE is not None:
            return _ORIGINAL_SAVE(path, value)
        return _storage_io.write_json_zst(path, value, indent=2)
    if path.exists():
        if read(path) != value:
            raise RuntimeError('Existing constructor artifact differs: ' + str(path))
        return
    if storage is not None:
        with storage.ByteBudget(scope[1], CAPTURE_LIMIT) as budget:
            storage.save_json(path, value, budget, compressed=True, indent=2)
    else:
        _storage_io.write_json_zst(path, value, indent=2)


def ensure_evidence_asset(self, name, bundle, receipt):
    receipt = Path(receipt)
    if not self.resident or Path(self.config['remote_root']) != RUNTIME or _scope(receipt) is None:
        return _ORIGINAL_ASSET(self, name, bundle, receipt)
    location = 'evidence_assets/' + name + '.json'
    frozen = receipt.with_name('EVIDENCE_BUNDLE.json')
    if frozen.exists() and read(frozen) != bundle:
        raise RuntimeError('Frozen inspection evidence differs')
    if not frozen.exists():
        save(frozen, bundle)
    if receipt.exists():
        prior = read(receipt)
        if prior['remote_root'] != self.config['remote_root'] or prior['path'] != location:
            raise RuntimeError('Inspection asset binding differs')
    target = self.remote.checked(location)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        if target.read_bytes() != frozen.read_bytes():
            raise RuntimeError('Retained inspection asset bytes differ')
    else:
        os.link(frozen, target)
    if target.stat().st_ino != frozen.stat().st_ino or target.stat().st_dev != frozen.stat().st_dev:
        if target.read_bytes() != frozen.read_bytes():
            raise RuntimeError('Inspection asset bytes differ')
    _ORIGINAL_SAVE(receipt, {'remote_root': self.config['remote_root'], 'path': location})
    return location


def install():
    host_trace = importlib.import_module('trace_records_storage_v3')
    host_trace.install()
    global _ORIGINAL_READ, _ORIGINAL_SAVE, _ORIGINAL_ASSET
    io = importlib.import_module('io_utils')
    if _ORIGINAL_READ is None:
        _ORIGINAL_READ = io.read
        _ORIGINAL_SAVE = io.save
    io.read = read
    io.save = save
    connection = importlib.import_module('connection')
    connection.read = read
    connection.save = save
    if _ORIGINAL_ASSET is None:
        _ORIGINAL_ASSET = connection.Connection.ensure_evidence_asset
    connection.Connection.ensure_evidence_asset = ensure_evidence_asset
    sys.modules['library_replay'] = importlib.import_module('library_replay_bounded_v3')
    return {'version': 'constructor-artifacts-gzip-reference-v3',
            'fresh_jobs_only': True, 'whole_job_cap_complete': False}


def _file_version(path):
    info = path.stat()
    return [info.st_ino, info.st_size, info.st_mtime_ns]


def _encoded_evidence(value):
    for text in json.JSONEncoder(ensure_ascii=False, indent=2).iterencode(value):
        for pos in range(0, len(text), 65536):
            yield text[pos:pos + 65536].encode('utf-8')
    yield b'\n'


def _matches_evidence(path, value):
    with _storage_io.open_binary_any(path) as stream:
        return all(stream.read(len(chunk)) == chunk for chunk in _encoded_evidence(value)) and not stream.read(1)


def freeze_shared_evidence(path, value, config, legacy_frozen):
    """Compress one immutable evidence file as it is first written in a paired job."""
    job = path.parent
    marker = job / 'SHARED_CONSTRUCTOR_EVIDENCE.json'
    archive = path.with_suffix('.json.gz')
    if Path(config['remote_root']) != RUNTIME or ((job / 'config/opencode.json').exists()
                                                and not marker.is_file()):
        return legacy_frozen(path, value)
    if path.exists():
        if path.is_symlink() or not _matches_evidence(path, value):
            raise RuntimeError('Frozen constructor evidence changed: ' + str(path))
        if not marker.exists():
            with path.open('rb') as raw:
                magic = raw.read(4)
                if magic[:2] != _storage_io.GZIP_MAGIC and magic != _storage_io.ZSTD_MAGIC:
                    return
    else:
        if os.path.lexists(archive) or marker.exists():
            raise RuntimeError('Shared constructor evidence requires reconciliation')
        fd, name = tempfile.mkstemp(prefix='.evidence-', suffix='.tmp', dir=job)
        temp = Path(name)
        try:
            with os.fdopen(fd, 'wb') as out:
                with gzip.GzipFile(filename='', mode='wb', fileobj=out, compresslevel=4, mtime=0) as sink:
                    for chunk in _encoded_evidence(value):
                        sink.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            os.link(temp, path)
        finally:
            temp.unlink(missing_ok=True)
    if not os.path.lexists(archive):
        os.link(path, archive)
    if archive.is_symlink() or not path.samefile(archive):
        raise RuntimeError('Shared constructor evidence alias differs')
    info = {'format': 'shared-constructor-evidence-v1', 'version': _file_version(path)}
    if marker.exists():
        if read(marker) != info:
            raise RuntimeError('Shared constructor evidence version changed')
    else:
        with marker.open('x', encoding='utf-8') as receipt:
            json.dump(info, receipt)
            receipt.flush()
            os.fsync(receipt.fileno())


def shared_evidence_reference(
    job,
    runtime,
    rows,
    *,
    provider=None,
    provider_rows=None,
    source_version=None,
    authorized_roots=(),
):
    """Bind a request to the same frozen rows regardless of file size across authorized study roots."""
    job = Path(job).resolve()
    if not _storage_io.is_authorized_study_path(
        job,
        extra_roots=authorized_roots,
        configured_roots=AUTHORIZED_STUDY_ROOTS,
    ):
        return None
    path = _storage_io.saved_input_path(job / 'EVIDENCE.json')
    if path is None or path.is_symlink():
        return None
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        return None
    version = [info.st_ino, info.st_size, info.st_mtime_ns]

    marker = job / 'SHARED_CONSTRUCTOR_EVIDENCE.json'
    archive = path.with_suffix('.json.gz')
    has_shared_alias = False
    if marker.is_file():
        if (stat.S_IMODE(info.st_mode) != 0o600 or archive.is_symlink()
                or not archive.is_file() or not path.samefile(archive)
                or read(marker) != {'format': 'shared-constructor-evidence-v1', 'version': version}):
            raise RuntimeError('Shared constructor evidence changed: ' + str(path))
        has_shared_alias = True

    if source_version is None:
        try:
            saved_rows = read(path)
            saved_by_id = {r['id']: r for r in saved_rows}
            if not all(r['id'] in saved_by_id and saved_by_id[r['id']] == r for r in rows):
                return None
        except Exception:
            if not _matches_evidence(path, rows):
                return None
    else:
        if version != source_version:
            raise RuntimeError('Constructor evidence changed while rows were being selected')
        if provider is not None:
            bridge = getattr(provider, '__self__', None)
            code = getattr(getattr(provider, '__func__', None), '__code__', None)
            allowed_names = {'opencode_bridge.py', 'constructor_bridge.py'}
            if (code is None or code.co_name != 'evidence_rows' or Path(code.co_filename).name not in allowed_names
                    or getattr(bridge, 'job', None) != job
                    or getattr(bridge, '_evidence_rows', None) is not provider_rows
                    or getattr(bridge, '_evidence_version', None) != (info.st_ino, info.st_mtime_ns, info.st_size)):
                return None

    if _file_version(path) != version:
        raise RuntimeError('Constructor evidence changed before binding')
    if has_shared_alias and not path.samefile(archive):
        raise RuntimeError('Constructor evidence alias changed before binding')
    ref = {'path': str(path), 'version': version}
    if has_shared_alias:
        ref['archive_version'] = version
    return {'evidence_file': ref, 'row_ids': [row['id'] for row in rows]}


def freeze_constructor_evidence(path, value, legacy_frozen):
    """Store fresh evidence once compressed; retain existing session bytes."""
    path = Path(path)
    existing = _storage_io.saved_input_path(path)
    if existing is not None:
        if existing.is_symlink() or read(existing) != value:
            raise RuntimeError('Frozen constructor evidence changed: ' + str(path))
        if existing != path and not path.exists():
            os.link(existing, path)
        return
    if (path.parent / 'config/opencode.json').is_file():
        return legacy_frozen(path, value)
    _storage_io.write_json_zst(path, value, indent=2)
