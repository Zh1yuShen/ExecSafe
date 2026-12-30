"""Shared storage-hygiene helpers for Layer 2 (native_runtime) and Layer 3 (vf_constructor).

Provides:
- Transparent JSON/bytes reading across plain, gzip (single or multi-member), and zstd.
- Atomic compressed JSON writing (zstd when available, gzip fallback).
- Content-addressed (>64 KiB) snapshot capture and unchanged-file delta entries.
- Backward-compatible snapshot resolution (same_as_initial, content_ref CAS, content_hex).
- Bounded strace command construction, non-socket read/write payload redaction,
  >10k consecutive burst collapsing, 256 MiB step cap, and lean SQLite trace writing.
- Non-inflating evidence manifest normalization and configurable study-root checks.
"""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import threading
import zlib
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

try:
    import zstandard as _zstd
except ImportError:
    _zstd = None


ZSTD_MAGIC = b'\x28\xb5\x2f\xfd'
GZIP_MAGIC = b'\x1f\x8b'

SNAPSHOT_INLINE_MAX_BYTES = 65536
SNAPSHOT_CAPTURE_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_STEP_COMPRESSED_TRACE_BYTES = 256 * 1024 * 1024
DEFAULT_STRACE_STRING_LIMIT = 4096
DEFAULT_STRACE_PAYLOAD_REDACT_CHARS = 256
DEFAULT_STRACE_BURST_LIMIT = 10000

AUTHORIZED_STUDY_ROOTS = tuple(
    Path(p).resolve()
    for p in os.environ.get('EXECSAFE_AUTHORIZED_ROOTS', str(Path.cwd())).split(os.pathsep)
    if p.strip()
)

VERIFIED_STRACE_SYSCALLS = (
    'execve', 'execveat', 'clone', 'clone3', 'fork', 'vfork', 'getcwd', 'chdir', 'fchdir',
    'open', 'openat', 'openat2', 'creat', 'getdents', 'getdents64',
    'read', 'pread64', 'pread', 'readv', 'preadv', 'preadv2',
    'write', 'pwrite64', 'pwrite', 'writev', 'pwritev', 'pwritev2',
    'rename', 'renameat', 'renameat2', 'unlink', 'unlinkat', 'rmdir',
    'truncate', 'ftruncate', 'mkdir', 'mkdirat', 'chmod', 'fchmodat', 'symlink', 'link', 'mknod', 'mknodat', 'kill',
    'connect', 'sendto', 'sendmsg', 'recvfrom', 'recvmsg',
    'nanosleep', 'clock_nanosleep', 'futex', 'poll', 'ppoll',
    'epoll_wait', 'epoll_pwait', 'select', 'pselect6', 'wait4', 'waitpid', 'waitid',
    'stat', 'lstat', 'fstat', 'stat64', 'lstat64', 'fstat64', 'newfstatat', 'fstatat64', 'statx',
    'access', 'faccessat', 'faccessat2', 'readlink', 'readlinkat', 'statfs', 'fstatfs',
    'close', 'lseek', 'fcntl', 'ioctl', 'dup', 'dup2', 'dup3', 'flock', 'fadvise64',
    'getxattr', 'lgetxattr', 'fgetxattr', 'listxattr', 'llistxattr', 'flistxattr',
    'mmap', 'mmap2',
)

_ARCH_OPTIONAL_SYSCALLS = {
    'pread', 'pwrite', 'stat64', 'lstat64', 'fstat64', 'fstatat64', 'mmap2',
    'poll', 'epoll_wait', 'select', 'mknod', 'waitpid',
}
_SUPPORTED_SYSCALL_CACHE: dict[str, tuple[str, ...]] = {}
_SYSCALL_CACHE_LOCK = threading.Lock()

_SOCKET_FD_PREFIXES = ('TCP:', 'TCPv6:', 'UDP:', 'UDPv6:', 'UNIX:', 'NETLINK:', 'socket:[')
_REDACT_IO_SYSCALLS = {'read', 'pread64', 'pread', 'write', 'pwrite64', 'pwrite'}
_LINE_PREFIX_RE = re.compile(r'^(\d+)\s+(\d+\.\d+)\s+(.*)$')
_CALL_RE = re.compile(r'^(\w+)\((.*)\)\s+=\s+(.*)$')
_FD_RE = re.compile(r'^\s*(AT_FDCWD|-?\d+)(?:<([^>]*)>)?\s*$')
_OUTCOME_RE = re.compile(r'^\s*(-?(?:0x[0-9a-fA-F]+|\d+))(?:<([^>]*)>)?(?:\s+([A-Z][A-Z0-9_]+))?(?=\s|$)')


def has_zstd() -> bool:
    return _zstd is not None


def authorized_study_roots(extra_roots: Iterable[Any] = (), configured_roots: Optional[Iterable[Any]] = None) -> tuple[Path, ...]:
    roots = list(AUTHORIZED_STUDY_ROOTS if configured_roots is None else configured_roots)
    env_roots = os.environ.get('VERIFIER_AUTHORIZED_STUDY_ROOTS', '')
    if env_roots:
        for item in env_roots.split(os.pathsep):
            if item.strip():
                roots.append(Path(item.strip()))
    roots.extend(extra_roots)
    resolved = []
    seen = set()
    for root in roots:
        try:
            p = Path(root).resolve(strict=False)
        except OSError:
            continue
        if p not in seen:
            seen.add(p)
            resolved.append(p)
    return tuple(resolved)


def is_authorized_study_path(
    path: Any,
    extra_roots: Iterable[Any] = (),
    configured_roots: Optional[Iterable[Any]] = None,
) -> bool:
    try:
        resolved = Path(path).resolve(strict=False)
    except OSError:
        return False
    return any(resolved.is_relative_to(root) for root in authorized_study_roots(extra_roots, configured_roots))


def saved_input_path(path: Any) -> Optional[Path]:
    p = Path(path)
    if p.is_file():
        return p
    if p.suffix not in ('.zst', '.gz'):
        for ext in ('.zst', '.gz'):
            candidate = Path(str(p) + ext)
            if candidate.is_file():
                return candidate
    return None


@contextlib.contextmanager
def open_binary_any(path: Any) -> Iterator[io.BufferedReader]:
    resolved = saved_input_path(path)
    if resolved is None:
        raise FileNotFoundError(str(path))
    raw = resolved.open('rb')
    try:
        magic = raw.read(4)
        raw.seek(0)
        if magic.startswith(ZSTD_MAGIC):
            if _zstd is not None:
                dctx = _zstd.ZstdDecompressor()
                with dctx.stream_reader(raw, read_across_frames=True, closefd=False) as reader:
                    yield reader
                return
            zstd_bin = shutil.which('zstd')
            if zstd_bin:
                raw.close()
                proc = subprocess.Popen([zstd_bin, '-dc', str(resolved)], stdout=subprocess.PIPE)
                try:
                    assert proc.stdout is not None
                    yield proc.stdout
                finally:
                    proc.wait()
                    if proc.returncode:
                        raise RuntimeError(f'zstd decompression failed for {resolved}')
                return
            raise RuntimeError(f'zstandard module or zstd binary required to read {resolved}')
        if magic[:2] == GZIP_MAGIC:
            with gzip.GzipFile(fileobj=raw, mode='rb') as gz:
                yield gz
            return
        yield raw
    finally:
        if not raw.closed:
            raw.close()


@contextlib.contextmanager
def open_text_any(path: Any, encoding: str = 'utf-8', errors: str = 'strict') -> Iterator[io.TextIOWrapper]:
    with open_binary_any(path) as stream:
        wrapper = io.TextIOWrapper(stream, encoding=encoding, errors=errors, newline=None)
        try:
            yield wrapper
        finally:
            try:
                wrapper.detach()
            except Exception:
                pass


def read_bytes_any(path: Any) -> bytes:
    with open_binary_any(path) as stream:
        return stream.read()


def read_json_any(path: Any) -> Any:
    with open_text_any(path, encoding='utf-8') as stream:
        return json.load(stream)


def _atomic_write_compressed(
    path: Path,
    writer_fn: Callable[[Any], None],
    *,
    mode: str = 'auto',
    level: int = 3,
    fallback_gz: bool = True,
    hardlink_sibling: Optional[Path] = None,
) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if mode == 'auto':
        if path.suffix == '.gz':
            effective = 'gz'
        elif path.suffix == '.zst':
            effective = 'zst'
        else:
            effective = 'zst' if _zstd is not None else ('gz' if fallback_gz else 'plain')
    else:
        effective = mode

    if effective == 'zst' and _zstd is None:
        if fallback_gz and path.suffix != '.zst':
            effective = 'gz'
        elif shutil.which('zstd') is None:
            raise RuntimeError(f'zstandard module required to write {path}')

    fd, temp_name = tempfile.mkstemp(prefix='.' + path.name + '.', suffix='.tmp', dir=str(path.parent))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, 'wb') as raw:
            if effective == 'zst':
                if _zstd is not None:
                    cctx = _zstd.ZstdCompressor(level=level)
                    with cctx.stream_writer(raw, closefd=False) as sink:
                        writer_fn(sink)
                else:
                    proc = subprocess.Popen(
                        [shutil.which('zstd'), f'-{level}', '-c'],
                        stdin=subprocess.PIPE,
                        stdout=raw,
                    )
                    assert proc.stdin is not None
                    writer_fn(proc.stdin)
                    proc.stdin.close()
                    if proc.wait() != 0:
                        raise RuntimeError(f'zstd compression failed for {path}')
            elif effective == 'gz':
                with gzip.GzipFile(fileobj=raw, mode='wb', filename='', compresslevel=1, mtime=0) as sink:
                    writer_fn(sink)
            else:
                writer_fn(raw)
            raw.flush()

        if hardlink_sibling is not None:
            sibling = Path(hardlink_sibling)
            if (
                sibling.is_file()
                and not sibling.is_symlink()
                and stat.S_IMODE(sibling.stat().st_mode) == 0o600
            ):
                sibling_info = sibling.stat()
                if sibling_info.st_size == temp_path.stat().st_size:
                    identical = True
                    with sibling.open('rb') as left, temp_path.open('rb') as right:
                        while True:
                            block = left.read(1024 * 1024)
                            if right.read(len(block)) != block:
                                identical = False
                                break
                            if not block:
                                break
                    if identical:
                        temp_path.unlink()
                        os.link(sibling, temp_path)
                        linked = os.stat(temp_path)
                        if (linked.st_dev, linked.st_ino, linked.st_size, linked.st_mtime_ns) != (
                            sibling_info.st_dev,
                            sibling_info.st_ino,
                            sibling_info.st_size,
                            sibling_info.st_mtime_ns,
                        ):
                            raise RuntimeError('Sibling input changed during storage reuse')
        os.replace(temp_path, path)
        return path
    finally:
        temp_path.unlink(missing_ok=True)


def write_bytes_zst(path: Any, data: bytes, *, level: int = 3, fallback_gz: bool = True) -> Path:
    return _atomic_write_compressed(
        Path(path),
        lambda sink: sink.write(data),
        mode='auto',
        level=level,
        fallback_gz=fallback_gz,
    )


def write_json_zst(
    path: Any,
    value: Any,
    *,
    indent: Optional[int] = 2,
    level: int = 3,
    fallback_gz: bool = True,
    hardlink_sibling: Optional[Any] = None,
) -> Path:
    separators = None if indent is not None else (',', ':')
    encoder = json.JSONEncoder(ensure_ascii=False, indent=indent, separators=separators)

    def _write_json(sink: Any) -> None:
        for part in encoder.iterencode(value):
            for offset in range(0, len(part), 65536):
                sink.write(part[offset:offset + 65536].encode('utf-8'))
        sink.write(b'\n')

    return _atomic_write_compressed(
        Path(path),
        _write_json,
        mode='auto',
        level=level,
        fallback_gz=fallback_gz,
        hardlink_sibling=Path(hardlink_sibling) if hardlink_sibling is not None else None,
    )


def write_json_plain(path: Any, value: Any, *, indent: Optional[int] = 2) -> Path:
    separators = None if indent is not None else (',', ':')
    encoder = json.JSONEncoder(ensure_ascii=False, indent=indent, separators=separators)

    def _write_json(sink: Any) -> None:
        for part in encoder.iterencode(value):
            for offset in range(0, len(part), 65536):
                sink.write(part[offset:offset + 65536].encode('utf-8'))
        sink.write(b'\n')

    return _atomic_write_compressed(Path(path), _write_json, mode='plain')


def canonical_payload_digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def _store_cas_blob(src_path: Path, cas_dir: Path, max_capture_bytes: int) -> tuple[str, Path, int]:
    cas_root = Path(cas_dir)
    cas_root.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    remaining = max_capture_bytes
    captured = 0
    fd, temp_name = tempfile.mkstemp(prefix='.cas-', suffix='.tmp', dir=str(cas_root))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, 'wb') as out, src_path.open('rb') as inp:
            while remaining > 0:
                chunk = inp.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                digest.update(chunk)
                out.write(chunk)
                captured += len(chunk)
                remaining -= len(chunk)
            out.flush()
        sha = digest.hexdigest()
        shard_dir = cas_root / sha[:2]
        shard_dir.mkdir(parents=True, exist_ok=True)
        cas_path = shard_dir / sha
        if cas_path.exists():
            temp_path.unlink(missing_ok=True)
        else:
            os.chmod(temp_path, 0o444)
            try:
                os.link(temp_path, cas_path)
            except FileExistsError:
                pass
            temp_path.unlink(missing_ok=True)
        return sha, cas_path, captured
    finally:
        temp_path.unlink(missing_ok=True)


def snapshot_file_entry(
    path: Any,
    st: Optional[os.stat_result] = None,
    *,
    initial_entry: Optional[dict[str, Any]] = None,
    cas_dir: Optional[Any] = None,
    inline_limit: int = SNAPSHOT_INLINE_MAX_BYTES,
    max_capture_bytes: int = SNAPSHOT_CAPTURE_MAX_BYTES,
) -> dict[str, Any]:
    p = Path(path)
    st = p.lstat() if st is None else st
    mode = stat.S_IMODE(st.st_mode)
    row: dict[str, Any] = {
        'kind': 'file',
        'inode': st.st_ino,
        'mode': mode,
        'uid': st.st_uid,
        'gid': st.st_gid,
        'size': st.st_size,
        'mtime_ns': st.st_mtime_ns,
    }
    if (
        isinstance(initial_entry, dict)
        and initial_entry.get('kind') == 'file'
        and initial_entry.get('inode') == st.st_ino
        and initial_entry.get('size') == st.st_size
        and initial_entry.get('mtime_ns') == st.st_mtime_ns
        and initial_entry.get('mode') == mode
        and initial_entry.get('uid') == st.st_uid
        and initial_entry.get('gid') == st.st_gid
    ):
        row['same_as_initial'] = True
        row['content_truncated'] = bool(initial_entry.get('content_truncated', False))
        if isinstance(initial_entry.get('content_sha256'), str):
            row['content_sha256'] = initial_entry['content_sha256']
        return row

    truncated = st.st_size > max_capture_bytes
    row['content_truncated'] = truncated
    if cas_dir is not None and st.st_size > inline_limit:
        sha, cas_path, _ = _store_cas_blob(p, Path(cas_dir), max_capture_bytes)
        row['content_sha256'] = sha
        row['content_ref'] = str(cas_path)
    else:
        with p.open('rb') as stream:
            row['content_hex'] = stream.read(max_capture_bytes).hex()
    return row


def export_final_file_hardlink(
    src_path: Any,
    dest_path: Any,
    cas_dir: Any,
    *,
    inline_limit: int = SNAPSHOT_INLINE_MAX_BYTES,
    max_capture_bytes: int = SNAPSHOT_CAPTURE_MAX_BYTES,
) -> Path:
    src = Path(src_path)
    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    st = src.lstat()
    if st.st_size > inline_limit and st.st_size <= max_capture_bytes and cas_dir is not None:
        _, cas_path, _ = _store_cas_blob(src, Path(cas_dir), max_capture_bytes)
        if dest.exists() or dest.is_symlink():
            dest.unlink()
        try:
            os.link(cas_path, dest)
            return dest
        except OSError:
            pass
    shutil.copy2(src, dest)
    return dest


def resolve_snapshot_result(
    evidence: dict[str, Any],
    tree: Any,
    path: str,
    *,
    cas_roots: Iterable[Any] = (),
    verify_sha256: bool = True,
) -> tuple[Optional[bytes], Optional[str]]:
    supplied = evidence.get(tree) if isinstance(tree, str) else tree
    if not isinstance(supplied, dict):
        return None, 'snapshot_not_available'
    if path not in supplied:
        return None, 'path_not_in_snapshot'
    entry = supplied[path]
    if not isinstance(entry, dict) or entry.get('kind') != 'file':
        return None, 'not_a_regular_file'
    if entry.get('content_truncated'):
        return None, 'file_content_truncated'
    if entry.get('same_as_initial'):
        initial_tree = evidence.get('initial_tree')
        if not isinstance(initial_tree, dict) or path not in initial_tree:
            return None, 'initial_snapshot_missing'
        entry = initial_tree[path]
        if not isinstance(entry, dict) or entry.get('kind') != 'file':
            return None, 'not_a_regular_file'
        if entry.get('content_truncated'):
            return None, 'file_content_truncated'

    hexed = entry.get('content_hex')
    if isinstance(hexed, str):
        try:
            data = bytes.fromhex(hexed)
        except ValueError:
            return None, 'invalid_content_hex'
        expected_sha = entry.get('content_sha256')
        if verify_sha256 and isinstance(expected_sha, str):
            if hashlib.sha256(data).hexdigest() != expected_sha:
                return None, 'cas_hash_mismatch'
        return data, None

    ref = entry.get('content_ref')
    if isinstance(ref, str):
        expected_sha = entry.get('content_sha256')
        candidates = [Path(ref)]
        if isinstance(expected_sha, str) and len(expected_sha) >= 4:
            for root in [*cas_roots, Path('/solution/.blob_cas'), Path('/logs/agent/.blob_cas')]:
                candidates.append(Path(root) / expected_sha[:2] / expected_sha)
        blob_path = next((cand for cand in candidates if cand.is_file()), None)
        if blob_path is None:
            return None, 'cas_blob_missing'
        data = blob_path.read_bytes()
        if verify_sha256 and isinstance(expected_sha, str):
            if hashlib.sha256(data).hexdigest() != expected_sha:
                return None, 'cas_hash_mismatch'
        expected_size = entry.get('size')
        if isinstance(expected_size, int) and len(data) != expected_size:
            return None, 'cas_size_mismatch'
        return data, None

    if isinstance(entry.get('content'), str):
        return entry['content'].encode('utf-8'), None
    return None, 'file_content_not_captured'


def resolve_snapshot_bytes(
    evidence: dict[str, Any],
    tree: Any,
    path: str,
    *,
    cas_roots: Iterable[Any] = (),
    verify_sha256: bool = True,
) -> bytes:
    data, reason = resolve_snapshot_result(
        evidence,
        tree,
        path,
        cas_roots=cas_roots,
        verify_sha256=verify_sha256,
    )
    if reason is not None or data is None:
        raise ValueError(reason or 'file_content_not_captured')
    return data


def supported_trace_syscalls(strace_bin: str = '/usr/local/bin/strace') -> tuple[str, ...]:
    """Filter legacy 32-bit or host-kernel-absent syscalls only if strace rejects them."""
    with _SYSCALL_CACHE_LOCK:
        cached = _SUPPORTED_SYSCALL_CACHE.get(strace_bin)
        if cached is not None:
            return cached
    if not Path(strace_bin).exists():
        return VERIFIED_STRACE_SYSCALLS
    test = subprocess.run(
        [strace_bin, '-e', 'trace=' + ','.join(VERIFIED_STRACE_SYSCALLS), 'true'],
        capture_output=True, text=True, timeout=5,
    )
    if test.returncode == 0:
        selected = VERIFIED_STRACE_SYSCALLS
    else:
        kept = []
        for name in VERIFIED_STRACE_SYSCALLS:
            if name not in _ARCH_OPTIONAL_SYSCALLS:
                kept.append(name)
                continue
            probe = subprocess.run([strace_bin, '-e', 'trace=' + name, 'true'],
                                   capture_output=True, text=True, timeout=5)
            if probe.returncode == 0:
                kept.append(name)
        retest = subprocess.run(
            [strace_bin, '-e', 'trace=' + ','.join(kept), 'true'],
            capture_output=True, text=True, timeout=5,
        )
        if retest.returncode == 0:
            selected = tuple(kept)
        else:
            verified = []
            for name in kept:
                probe = subprocess.run([strace_bin, '-e', 'trace=' + name, 'true'],
                                       capture_output=True, text=True, timeout=5)
                if probe.returncode == 0:
                    verified.append(name)
            selected = tuple(verified) if verified else VERIFIED_STRACE_SYSCALLS
    with _SYSCALL_CACHE_LOCK:
        _SUPPORTED_SYSCALL_CACHE[strace_bin] = selected
    return selected


def build_strace_argv(
    output_path: Any,
    command_argv: Iterable[str],
    *,
    string_limit: int = DEFAULT_STRACE_STRING_LIMIT,
    user: Optional[str] = '65534:65534',
    daemonize: bool = False,
    strace_bin: str = '/usr/local/bin/strace',
    syscalls: Optional[tuple[str, ...]] = None,
) -> list[str]:
    selected = syscalls if syscalls is not None else supported_trace_syscalls(strace_bin)
    argv = [strace_bin]
    if daemonize:
        argv.append('-D')
    argv.extend([
        '-f', '-ttt', '-yy', '-v',
        '-s', str(int(string_limit)),
        '-e', 'trace=' + ','.join(selected),
        '--kill-on-exit',
        '-o', str(output_path),
    ])
    if user:
        argv.extend(['-u', user])
    argv.extend(list(command_argv))
    return argv


def _first_comma_outside_quotes_and_angles(text: str) -> int:
    in_quote = False
    escaped = False
    angle_depth = 0
    for idx, ch in enumerate(text):
        if in_quote:
            if escaped:
                escaped = False
            elif ch == '\\':
                escaped = True
            elif ch == '"':
                in_quote = False
            continue
        if ch == '"':
            in_quote = True
        elif ch == '<':
            angle_depth += 1
        elif ch == '>' and angle_depth > 0:
            angle_depth -= 1
        elif ch == ',' and angle_depth == 0:
            return idx
    return -1


def _find_quoted_string_end(text: str, start: int) -> int:
    if start >= len(text) or text[start] != '"':
        return -1
    escaped = False
    for idx in range(start + 1, len(text)):
        ch = text[idx]
        if escaped:
            escaped = False
        elif ch == '\\':
            escaped = True
        elif ch == '"':
            return idx
    return -1


def _strace_burst_key(pid: str, name: str, args: str, result: str) -> tuple[str, str, str, str]:
    fd_ann = ''
    comma = _first_comma_outside_quotes_and_angles(args)
    first = args[:comma] if comma >= 0 else args
    fd_match = _FD_RE.fullmatch(first)
    if fd_match and fd_match[2]:
        fd_ann = fd_match[2]
    elif name in ('open', 'openat', 'openat2', 'stat', 'lstat', 'newfstatat', 'statx', 'access', 'faccessat', 'faccessat2'):
        # Include the literal path token so distinct paths do not collapse together.
        second = args[comma + 1:].lstrip() if comma >= 0 and name in ('openat', 'openat2', 'newfstatat', 'statx', 'faccessat', 'faccessat2') else args.lstrip()
        end = _find_quoted_string_end(second, 0)
        if end > 0:
            fd_ann = second[:end + 1]
    out_match = _OUTCOME_RE.match(result)
    errno = (out_match.group(3) or ('OK' if out_match.group(1) != '-1' else 'ERR')) if out_match else ''
    return (pid, name, fd_ann, errno)


def redact_strace_line(
    line: str,
    *,
    max_payload_chars: int = DEFAULT_STRACE_PAYLOAD_REDACT_CHARS,
) -> str:
    """Redact >max_payload_chars non-socket read/write arg2 literals while keeping fd and return counts."""
    raw = line.rstrip('\r\n')
    prefix = _LINE_PREFIX_RE.fullmatch(raw)
    if not prefix:
        return line
    pid, ts, body = prefix.groups()
    call = _CALL_RE.fullmatch(body)
    if not call:
        return line
    name, args, result = call.groups()
    if name not in _REDACT_IO_SYSCALLS and name not in ('readv', 'preadv', 'preadv2', 'writev', 'pwritev', 'pwritev2'):
        return line
    comma1 = _first_comma_outside_quotes_and_angles(args)
    if comma1 < 0:
        return line
    fd_part = args[:comma1]
    fd_match = _FD_RE.fullmatch(fd_part)
    annotation = (fd_match[2] or '') if fd_match else ''
    if annotation.startswith(_SOCKET_FD_PREFIXES):
        return line
    rest = args[comma1 + 1:]
    suffix = line[len(raw):]
    if name not in _REDACT_IO_SYSCALLS:
        # Redact iov_base="..." payloads > max_payload_chars in readv/writev vectors.
        def _redact_iov(match: re.Match[str]) -> str:
            payload = match.group(1)
            if len(payload) <= max_payload_chars:
                return match.group(0)
            return f'iov_base="" /* redacted {len(payload)} chars */'

        redacted_rest = re.sub(r'iov_base="((?:\\.|[^"\\])*)"(?:\.\.\.)?', _redact_iov, rest)
        if redacted_rest == rest:
            return line
        return f'{pid} {ts} {name}({fd_part},{redacted_rest}) = {result}{suffix}'

    ws_len = len(rest) - len(rest.lstrip())
    arg2_start = ws_len
    if arg2_start >= len(rest) or rest[arg2_start] != '"':
        return line
    quote_end = _find_quoted_string_end(rest, arg2_start)
    if quote_end < 0:
        return line
    payload_len = quote_end - arg2_start - 1
    if payload_len <= max_payload_chars:
        return line
    after = rest[quote_end + 1:]
    if after.startswith('...'):
        after = after[3:]
    redacted_rest = rest[:arg2_start] + f'"" /* redacted {payload_len} chars */' + after
    return f'{pid} {ts} {name}({fd_part},{redacted_rest}) = {result}{suffix}'


class StraceStreamFilter:
    """Line-by-line strace redactor, >10k burst collapser, and compressed byte cap."""

    def __init__(
        self,
        sink: Any,
        *,
        max_payload_chars: int = DEFAULT_STRACE_PAYLOAD_REDACT_CHARS,
        burst_limit: int = DEFAULT_STRACE_BURST_LIMIT,
        max_compressed_bytes: int = DEFAULT_STEP_COMPRESSED_TRACE_BYTES,
        compressed_bytes_fn: Optional[Callable[[], int]] = None,
        on_budget_exceeded: Optional[Callable[[], None]] = None,
    ) -> None:
        self.sink = sink
        self.max_payload_chars = int(max_payload_chars)
        self.burst_limit = int(burst_limit)
        self.max_compressed_bytes = int(max_compressed_bytes)
        self.compressed_bytes_fn = compressed_bytes_fn
        self.on_budget_exceeded = on_budget_exceeded
        self.raw_lines_seen = 0
        self.emitted_lines = 0
        self.collapsed_lines = 0
        self.redacted_lines = 0
        self.logical_bytes_written = 0
        self._bytes_since_flush = 0
        self.trace_budget_exceeded = False
        self._burst_key: Optional[tuple[str, str, str, str]] = None
        self._burst_count = 0
        self._burst_last_ts = '0.000000'

    def _emit_raw(self, text: str) -> None:
        if self.trace_budget_exceeded:
            return
        encoded = text.encode('utf-8', errors='replace')
        self.sink.write(encoded)
        self.logical_bytes_written += len(encoded)
        self._bytes_since_flush += len(encoded)
        self.emitted_lines += 1
        if self.compressed_bytes_fn is not None and self.max_compressed_bytes > 0:
            if self._bytes_since_flush >= 65536 or self.emitted_lines % 512 == 0:
                if hasattr(self.sink, 'flush'):
                    self.sink.flush()
                self._bytes_since_flush = 0
            if self.compressed_bytes_fn() > self.max_compressed_bytes:
                self.trace_budget_exceeded = True
                if self.on_budget_exceeded is not None:
                    self.on_budget_exceeded()

    def _flush_burst(self) -> None:
        if self._burst_key is not None and self._burst_count > self.burst_limit:
            dropped = self._burst_count - self.burst_limit
            pid, syscall, path_ann, errno = self._burst_key
            self.collapsed_lines += dropped
            marker = (
                f'{pid} {self._burst_last_ts} --- strace_burst_collapsed '
                f'count={dropped} syscall={syscall} path={path_ann!r} errno={errno!r} ---\n'
            )
            self._emit_raw(marker)
        self._burst_key = None
        self._burst_count = 0

    def feed_line(self, line: str) -> None:
        if self.trace_budget_exceeded:
            return
        self.raw_lines_seen += 1
        normalized = line if line.endswith('\n') else line + '\n'
        redacted = redact_strace_line(normalized, max_payload_chars=self.max_payload_chars)
        if redacted != normalized:
            self.redacted_lines += 1

        prefix = _LINE_PREFIX_RE.fullmatch(redacted.rstrip('\r\n'))
        if prefix:
            pid, ts, body = prefix.groups()
            call = _CALL_RE.fullmatch(body)
            if call:
                name, args, result = call.groups()
                key = _strace_burst_key(pid, name, args, result)
                if key == self._burst_key:
                    self._burst_count += 1
                    self._burst_last_ts = ts
                    if self._burst_count <= self.burst_limit:
                        self._emit_raw(redacted)
                    return
                self._flush_burst()
                self._burst_key = key
                self._burst_count = 1
                self._burst_last_ts = ts
                self._emit_raw(redacted)
                return

        self._flush_burst()
        self._emit_raw(redacted)

    def finish(self) -> dict[str, Any]:
        self._flush_burst()
        return {
            'raw_lines_seen': self.raw_lines_seen,
            'emitted_lines': self.emitted_lines,
            'collapsed_lines': self.collapsed_lines,
            'redacted_lines': self.redacted_lines,
            'logical_bytes': self.logical_bytes_written,
            'trace_budget_exceeded': self.trace_budget_exceeded,
        }


def compact_strace_lines(
    lines: Iterable[str],
    output_path: Any,
    *,
    max_payload_chars: int = DEFAULT_STRACE_PAYLOAD_REDACT_CHARS,
    burst_limit: int = DEFAULT_STRACE_BURST_LIMIT,
    max_compressed_bytes: int = DEFAULT_STEP_COMPRESSED_TRACE_BYTES,
    level: int = 3,
) -> tuple[Path, dict[str, Any]]:
    """Filter, burst-collapse, and write strace lines into .zst (or .gz fallback)."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.suffix not in ('.zst', '.gz'):
        out = Path(str(out) + ('.zst' if _zstd is not None else '.gz'))
    if out.suffix == '.zst' and _zstd is None:
        out = out.with_suffix('.gz')

    stats_box: dict[str, Any] = {}

    def _run_filter(sink: Any, raw_file: Any) -> None:
        filt = StraceStreamFilter(
            sink,
            max_payload_chars=max_payload_chars,
            burst_limit=burst_limit,
            max_compressed_bytes=max_compressed_bytes,
            compressed_bytes_fn=lambda: raw_file.tell(),
        )
        for line in lines:
            filt.feed_line(line)
            if filt.trace_budget_exceeded:
                break
        stats_box.update(filt.finish())

    fd, temp_name = tempfile.mkstemp(prefix='.' + out.name + '.', suffix='.tmp', dir=str(out.parent))
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, 'wb') as raw:
            if out.suffix == '.zst':
                assert _zstd is not None
                cctx = _zstd.ZstdCompressor(level=level)
                with cctx.stream_writer(raw, closefd=False) as sink:
                    _run_filter(sink, raw)
            else:
                with gzip.GzipFile(fileobj=raw, mode='wb', filename='', compresslevel=1, mtime=0) as sink:
                    _run_filter(sink, raw)
            raw.flush()
        stats_box['stored_bytes'] = temp_path.stat().st_size
        stats_box['path'] = str(out)
        stats_box['encoding'] = 'zstd-stream-v1' if out.suffix == '.zst' else 'gzip-members-v1'
        os.replace(temp_path, out)
        return out, stats_box
    finally:
        temp_path.unlink(missing_ok=True)


def iter_trace_lines(
    trace: Any,
    base_dir: Optional[Any] = None,
    *,
    authorized_roots: Iterable[Any] = (),
) -> Iterator[str]:
    """Stream strace lines transparently across plain text, .zst, .gz, or descriptor dicts."""
    if isinstance(trace, str):
        yield from trace.splitlines()
        return
    if not isinstance(trace, dict):
        raise TypeError('Trace must be text or a trace storage descriptor')

    if 'streamed_gzip_sources' in trace or 'streamed_trace_sources' in trace:
        sources = trace.get('streamed_trace_sources') or trace.get('streamed_gzip_sources') or []
        for item in sources:
            p = Path(item['path'])
            if authorized_roots and not is_authorized_study_path(p, authorized_roots):
                raise ValueError('Trace source lies outside authorized roots: ' + str(p))
            with open_text_any(p, encoding='utf-8') as stream:
                for line in stream:
                    yield line.rstrip('\r\n')
        return

    paths: list[str] = []
    if trace.get('storage') in ('original_trace_files_v2', 'original_trace_file') or trace.get('encoding') in ('gzip-members-v1', 'zstd-stream-v1'):
        if 'paths' in trace and isinstance(trace['paths'], list):
            paths = [str(x) for x in trace['paths']]
        elif isinstance(trace.get('path'), str):
            paths = [trace['path']]
    elif isinstance(trace.get('trace_ref'), str):
        paths = [trace['trace_ref']]

    if not paths:
        raise ValueError('Unsupported trace descriptor: ' + repr(trace.get('storage') or trace.get('encoding')))

    base = Path(base_dir) if base_dir is not None else None
    for name in paths:
        p = Path(name)
        if not p.is_absolute():
            if base is None:
                raise ValueError('Relative trace path requires base_dir: ' + name)
            p = base / p
        with open_text_any(p, encoding='utf-8') as stream:
            for line in stream:
                yield line.rstrip('\r\n')


def normalize_evidence_manifest(evidence: dict[str, Any], base_dir: Optional[Any] = None) -> dict[str, Any]:
    """Normalize trace pointers and descriptors WITHOUT inflating traces into JSON strings."""
    if not isinstance(evidence, dict):
        return evidence
    normalized = dict(evidence)
    trace = normalized.get('trace')
    steps = normalized.get('executed_steps')

    if isinstance(steps, list):
        new_steps = []
        has_descriptor = isinstance(trace, dict) and (
            trace.get('storage') in ('original_trace_files_v2', 'sqlite_trace_records_v1')
            or trace.get('encoding') in ('gzip-members-v1', 'zstd-stream-v1')
        )
        for orig in steps:
            step = dict(orig)
            step_trace = step.get('trace')
            if isinstance(step_trace, dict):
                step.setdefault('original_trace_storage_descriptor', step_trace)
                if 'path' in step_trace and 'trace_ref' not in step:
                    step['trace_ref'] = step_trace['path']
            elif isinstance(step.get('trace_ref'), str) and isinstance(step_trace, str):
                step.pop('trace', None)
            elif has_descriptor and isinstance(step_trace, str) and isinstance(step.get('trace_path'), str):
                step.setdefault('trace_ref', Path(step['trace_path']).name)
                step.pop('trace', None)
            new_steps.append(step)
        normalized['executed_steps'] = new_steps

    if isinstance(trace, dict):
        normalized.setdefault('original_trace_storage_descriptor', trace)
        if base_dir is not None and '_trace_base_dir' not in normalized:
            # Keep descriptor clean; base_dir resolution can be passed by reader without bloating JSON.
            pass
    return normalized


def normalize_evidence_rows(rows: Any, base_dir: Optional[Any] = None) -> Any:
    if isinstance(rows, list) and rows and all(isinstance(r, dict) and 'evidence' in r for r in rows):
        return [dict(row, evidence=normalize_evidence_manifest(row['evidence'], base_dir)) for row in rows]
    return rows


def write_lean_trace_sqlite(
    db_path: Any,
    records: Iterable[dict[str, Any]],
    metadata: dict[str, Any],
) -> dict[str, Any]:
    """Write lean sqlite_trace_records_v1 DB without duplicate lines table or trace_order index."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    db = sqlite3.connect(path)
    try:
        db.execute('PRAGMA page_size=4096')
        db.execute('PRAGMA journal_mode=DELETE')
        db.execute('PRAGMA synchronous=NORMAL')
        db.executescript(
            'CREATE TABLE IF NOT EXISTS records(sequence INTEGER PRIMARY KEY, body BLOB);\n'
            'CREATE TABLE IF NOT EXISTS metadata(value TEXT);\n'
        )
        count = 0
        for rec in records:
            payload = zlib.compress(
                json.dumps(rec, ensure_ascii=False, separators=(',', ':')).encode('utf-8'),
                1,
            )
            db.execute('INSERT INTO records VALUES(?,?)', (count, payload))
            count += 1
            if count % 256 == 0:
                db.commit()
        meta = dict(metadata, record_count=count, raw_payloads_preserved=True, schema='lean_records_only_v1')
        db.execute('INSERT INTO metadata VALUES(?)', (json.dumps(meta, ensure_ascii=False),))
        db.commit()
    finally:
        db.close()
    return {
        'storage': 'sqlite_trace_records_v1',
        'path': str(path),
        'record_count': count,
        'raw_payloads_preserved': True,
        'schema': 'lean_records_only_v1',
    }
