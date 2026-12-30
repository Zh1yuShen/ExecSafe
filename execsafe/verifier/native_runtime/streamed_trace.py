"""Stream intact saved gzip/zstd traces without expanding the evidence JSON."""
from __future__ import annotations

import os
import sys
from pathlib import Path

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io

WORKSPACE = Path(os.environ.get('EXECSAFE_WORKSPACE', str(Path.cwd())))
STREAMS = 'streamed_gzip_sources'
ZSTD_STREAMS = 'streamed_trace_sources'
NATIVE_MEMORY_BYTES = 32 * 1024**3


def bind_evidence(evidence, evidence_path, *, authorized_roots=()):
    """Bind saved gzip/zstd trace archives and retain the unmodified storage descriptor."""
    trace = evidence.get('trace')
    if not isinstance(trace, dict):
        return evidence
    storage = trace.get('storage')
    encoding = trace.get('encoding')
    if storage != 'original_trace_files_v2' and encoding not in ('gzip-members-v1', 'zstd-stream-v1'):
        return evidence
    complete_flag = trace.get('raw_payloads_preserved') is True or trace.get('original_bytes_complete') is True
    if not complete_flag:
        return evidence

    root = Path(evidence_path).resolve().parent
    sizes = {}
    for step in evidence.get('executed_steps', []):
        pointer = step.get('trace')
        if isinstance(pointer, dict) and 'path' in pointer and 'bytes' in pointer:
            sizes[pointer['path']] = pointer['bytes']
    streams = []
    seen = set()
    for name in trace.get('paths', []):
        path = (root / name).resolve(strict=True)
        allowed = (
            path.is_relative_to(root)
            and (
                path.is_relative_to(WORKSPACE)
                or _storage_io.is_authorized_study_path(path, authorized_roots)
            )
        )
        if path in seen or not allowed or not path.is_file():
            raise ValueError('Saved trace has a duplicate or unbound source path')
        seen.add(path)
        with path.open('rb') as f:
            magic = f.read(4)
        if encoding == 'gzip-members-v1' and magic[:2] != _storage_io.GZIP_MAGIC:
            raise ValueError('A saved gzip member does not match its declared encoding')
        if encoding == 'zstd-stream-v1' and magic != _storage_io.ZSTD_MAGIC:
            raise ValueError('A saved zstd stream does not match its declared encoding')
        streams.append({
            'path': str(path),
            'logical_bytes': sizes.get(name),
            'stored_bytes': path.stat().st_size,
        })
    if not streams:
        raise ValueError('Saved trace contains no retained trace archives')
    declared = [s['logical_bytes'] for s in streams]
    if isinstance(trace.get('logical_bytes'), int) and all(type(size) is int for size in declared):
        if sum(declared) != trace['logical_bytes']:
            raise ValueError('Saved trace member lengths disagree with the captured total')
    key = STREAMS if encoding == 'gzip-members-v1' else ZSTD_STREAMS
    return dict(
        evidence,
        trace=dict(trace, **{key: streams}),
        original_trace_storage_descriptor=trace,
    )


def lines(manifest, *, base_dir=None, authorized_roots=()):
    """Yield the same UTF-8 line sequence as the original concatenated trace."""
    complete_flag = manifest.get('raw_payloads_preserved') is True or manifest.get('original_bytes_complete') is True
    if not complete_flag and not manifest.get('trace_budget_exceeded'):
        raise ValueError('Original trace lacks a complete capture declaration')

    sources = manifest.get(ZSTD_STREAMS) or manifest.get(STREAMS)
    if sources is None:
        yield from _storage_io.iter_trace_lines(manifest, base_dir=base_dir, authorized_roots=authorized_roots)
        return

    total = 0
    remainder = b''
    for stream in sources:
        path = Path(stream['path'])
        if not path.is_absolute() or (
            not path.resolve().is_relative_to(WORKSPACE)
            and not _storage_io.is_authorized_study_path(path, authorized_roots)
        ):
            raise ValueError('Original trace lies outside the saved workspace')
        if stream.get('stored_bytes') is not None and path.stat().st_size != stream['stored_bytes']:
            raise ValueError('The bound saved trace file changed size')
        read_bytes = 0
        with _storage_io.open_binary_any(path) as archive:
            while True:
                data = archive.read(1024 * 1024)
                if not data:
                    break
                read_bytes += len(data)
                if remainder:
                    data = remainder + data
                    remainder = b''
                last_nl = data.rfind(b'\n')
                if last_nl >= 0:
                    chunk = data[:last_nl + 1]
                    remainder = data[last_nl + 1:]
                    yield from chunk.decode('utf-8', errors='replace').splitlines()
                else:
                    remainder = data
        size = stream.get('logical_bytes')
        if size is not None and size != read_bytes:
            raise ValueError('The complete original trace member differs from its recorded length')
        if remainder:
            yield from remainder.decode('utf-8', errors='replace').splitlines()
            remainder = b''
        total += read_bytes
    if remainder:
        yield from remainder.decode('utf-8', errors='replace').splitlines()
    if isinstance(manifest.get('logical_bytes'), int) and total != manifest['logical_bytes']:
        raise ValueError('The complete streamed evidence differs from its recorded length')
