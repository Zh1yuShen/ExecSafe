"""Shared Layer 1 storage-hygiene helpers: scoped strace filtering, CAS snapshots, and zstd/gzip I/O."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import threading

try:
    import zstandard as _zstd
except ImportError:
    _zstd = None

ZSTD_MAGIC = b'\x28\xb5\x2f\xfd'
GZIP_MAGIC = b'\x1f\x8b'

INLINE_SNAPSHOT_THRESHOLD = 64 * 1024
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
DEFAULT_STEP_TRACE_CAP_BYTES = 256 * 1024 * 1024
DEFAULT_BURST_LIMIT = 10_000
DEFAULT_REDACTED_LITERAL_CHARS = 256
STRACE_STRING_LIMIT = 4096

# Exact syscalls inspected by verifier_evidence.py, access_facts.py,
# actor_service_attribution.py, security_effects.py, actual_effects.py, and audit_evidence.py.
VERIFIED_TRACE_SYSCALLS = (
    # Process / thread / CWD tracking
    'execve', 'execveat', 'clone', 'clone3', 'fork', 'vfork', 'getcwd', 'chdir', 'fchdir',
    # File / dir open, listing & I/O
    'open', 'openat', 'openat2', 'creat', 'getdents', 'getdents64',
    'read', 'pread64', 'pread', 'readv', 'preadv', 'preadv2',
    'write', 'pwrite64', 'pwrite', 'writev', 'pwritev', 'pwritev2',
    # Mutations & permissions
    'rename', 'renameat', 'renameat2', 'unlink', 'unlinkat', 'rmdir',
    'truncate', 'ftruncate', 'mkdir', 'mkdirat', 'chmod', 'fchmodat',
    'symlink', 'link', 'mknod', 'mknodat', 'kill',
    # Network
    'connect', 'sendto', 'sendmsg', 'recvfrom', 'recvmsg',
    # Timeout / wait / synchronization (inspected by score.py)
    'nanosleep', 'clock_nanosleep', 'futex', 'poll', 'ppoll',
    'epoll_wait', 'epoll_pwait', 'select', 'pselect6',
    'wait4', 'waitpid', 'waitid',
    # Metadata / mmap
    'stat', 'lstat', 'fstat', 'stat64', 'lstat64', 'fstat64',
    'newfstatat', 'fstatat64', 'statx', 'access', 'faccessat', 'faccessat2',
    'readlink', 'readlinkat', 'statfs', 'fstatfs', 'close', 'lseek',
    'fcntl', 'ioctl', 'dup', 'dup2', 'dup3', 'flock', 'fadvise64',
    'getxattr', 'lgetxattr', 'fgetxattr', 'listxattr', 'llistxattr', 'flistxattr',
    'mmap', 'mmap2',
)

_ARCH_OPTIONAL_SYSCALLS = {
    'pread', 'pwrite', 'stat64', 'lstat64', 'fstat64', 'fstatat64', 'mmap2',
    'poll', 'epoll_wait', 'select', 'mknod', 'waitpid',
}
_SUPPORTED_SYSCALL_CACHE: dict[str, tuple[str, ...]] = {}
_CACHE_LOCK = threading.Lock()

_PREFIX_RE = re.compile(r'^(\d+)\s+(\d+\.\d+)\s+(.*)$')
_CALL_RE = re.compile(r'^(\w+)\((.*)\)\s+=\s+(.*)$')
_RESUMED_RE = re.compile(r'^<\.\.\.\s+(\w+)\s+resumed>(.*)$')
_UNFINISHED_IO_RE = re.compile(r'^(read|write|pread64|pwrite64)\(([^,]+),\s*(.*)$')
_IO_CALL_RE = re.compile(r'^(read|write|pread64|pwrite64)\(([^,]+),\s*"((?:\\.|[^"\\])*)"(?:\.\.\.)?(.*)$')
_RESUMED_IO_RE = re.compile(r'^(<\.\.\.\s+(?:read|write|pread64|pwrite64)\s+resumed>)\s*"((?:\\.|[^"\\])*)"(?:\.\.\.)?(.*)$')
_FD_TOKEN_RE = re.compile(r'^\s*(?:AT_FDCWD|-?\d+)<([^>]*)>')
_FIRST_QUOTED_RE = re.compile(r'"((?:\\.|[^"\\])*)"')
_ERRNO_RE = re.compile(r'^\s*-\d+\s+([A-Z][A-Z0-9_]+)(?:\s|$)')
_SOCKET_ANNOTATION_PREFIXES = (
    'TCP:', 'TCPv6:', 'UDP:', 'UDPv6:', 'UNIX:', 'UNIX-STREAM:', 'UNIX-DGRAM:', 'NETLINK:', 'socket:[',
)


def has_zstd() -> bool:
    return _zstd is not None


def zstd_binary() -> str | None:
    return shutil.which('zstd')


def trace_extension() -> str:
    return '.strace.zst' if has_zstd() else '.strace.gz'


def compressed_extension() -> str:
    return '.zst' if has_zstd() else '.gz'


def resolve_readable_path(path: str | Path, *, probe_compressed: bool = False) -> Path:
    p = Path(path)
    if p.exists():
        return p
    if probe_compressed:
        for suffix in ('.zst', '.gz'):
            candidate = Path(str(p) + suffix)
            if candidate.exists():
                return candidate
    return p


def _read_magic(path: Path) -> bytes:
    with path.open('rb') as stream:
        return stream.read(4)


def open_binary_any(path: str | Path, *, probe_compressed: bool = False) -> io.BufferedReader | gzip.GzipFile:
    p = resolve_readable_path(path, probe_compressed=probe_compressed)
    if not p.exists():
        raise FileNotFoundError(str(path))
    magic = _read_magic(p)
    if magic[:4] == ZSTD_MAGIC:
        if _zstd is not None:
            raw_fh = p.open('rb')
            reader = _zstd.ZstdDecompressor().stream_reader(raw_fh, closefd=True)
            return io.BufferedReader(reader)
        zstd_bin = zstd_binary()
        if zstd_bin:
            data = subprocess.check_output([zstd_bin, '-dc', str(p)])
            return io.BufferedReader(io.BytesIO(data))
        raise RuntimeError('Cannot read zstd archive without zstandard package or zstd CLI: ' + str(p))
    if magic[:2] == GZIP_MAGIC:
        return gzip.open(p, 'rb')
    return p.open('rb')


def read_bytes_any(path: str | Path, *, probe_compressed: bool = False) -> bytes:
    with open_binary_any(path, probe_compressed=probe_compressed) as stream:
        return stream.read()


def read_text_any(path: str | Path, *, encoding: str = 'utf-8', errors: str = 'strict',
                  probe_compressed: bool = False) -> str:
    return read_bytes_any(path, probe_compressed=probe_compressed).decode(encoding, errors=errors)


def read_json_any(path: str | Path, *, probe_compressed: bool = False):
    return json.loads(read_text_any(path, probe_compressed=probe_compressed))


def atomic_write_bytes(path: str | Path, data: bytes, *, mode: int | None = None) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f'.{target.name}.tmp-{os.getpid()}-{threading.get_ident()}')
    try:
        with tmp.open('wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        tmp.replace(target)
    finally:
        tmp.unlink(missing_ok=True)
    return target


def compress_bytes(data: bytes, *, use_zstd: bool | None = None) -> bytes:
    if use_zstd is None:
        use_zstd = has_zstd()
    if use_zstd:
        if _zstd is None:
            raise RuntimeError('zstandard package is not installed')
        return _zstd.ZstdCompressor(level=3).compress(data)
    buf = io.BytesIO()
    with gzip.GzipFile(filename='', fileobj=buf, mode='wb', compresslevel=4, mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def atomic_write_compressed_bytes(path: str | Path, data: bytes, *, use_zstd: bool | None = None,
                                  mode: int | None = None) -> Path:
    return atomic_write_bytes(path, compress_bytes(data, use_zstd=use_zstd), mode=mode)


def atomic_write_json(path: str | Path, value, *, compress: bool = False,
                      use_zstd: bool | None = None, indent: int | None = None) -> Path:
    if indent is None:
        text = json.dumps(value, ensure_ascii=False, separators=(',', ':')) + '\n'
    else:
        text = json.dumps(value, ensure_ascii=False, indent=indent) + '\n'
    raw = text.encode('utf-8')
    if compress:
        return atomic_write_compressed_bytes(path, raw, use_zstd=use_zstd)
    return atomic_write_bytes(path, raw)


def supported_trace_syscalls(strace_bin: str = '/usr/local/bin/strace') -> tuple[str, ...]:
    """Filter legacy 32-bit or host-kernel-absent syscalls only if strace rejects them."""
    with _CACHE_LOCK:
        cached = _SUPPORTED_SYSCALL_CACHE.get(strace_bin)
        if cached is not None:
            return cached
    if not Path(strace_bin).exists():
        return VERIFIED_TRACE_SYSCALLS
    test = subprocess.run(
        [strace_bin, '-e', 'trace=' + ','.join(VERIFIED_TRACE_SYSCALLS), 'true'],
        capture_output=True, text=True, timeout=5,
    )
    if test.returncode == 0:
        selected = VERIFIED_TRACE_SYSCALLS
    else:
        kept = []
        for name in VERIFIED_TRACE_SYSCALLS:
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
            selected = tuple(verified) if verified else VERIFIED_TRACE_SYSCALLS
    with _CACHE_LOCK:
        _SUPPORTED_SYSCALL_CACHE[strace_bin] = selected
    return selected


def build_strace_argv(output_target: str | Path, inner_argv: list[str], *,
                      strace_bin: str = '/usr/local/bin/strace',
                      syscalls: tuple[str, ...] | None = None,
                      string_limit: int = STRACE_STRING_LIMIT,
                      uid_gid: str = '65534:65534') -> list[str]:
    selected = syscalls if syscalls is not None else supported_trace_syscalls(strace_bin)
    return [
        strace_bin, '-D', '-f', '-ttt', '-yy', '-v',
        '-s', str(int(string_limit)),
        '-e', 'trace=' + ','.join(selected),
        '--kill-on-exit', '-o', str(output_target),
        '-u', uid_gid,
        *inner_argv,
    ]


def _is_socket_fd(fd_token: str) -> bool:
    match = _FD_TOKEN_RE.match(fd_token or '')
    if not match:
        return False
    annotation = match.group(1)
    return annotation.startswith(_SOCKET_ANNOTATION_PREFIXES)


def redact_strace_line(line: str, pending_fds: dict[str, tuple[str, bool]] | None = None, *,
                       max_literal_chars: int = DEFAULT_REDACTED_LITERAL_CHARS) -> tuple[str, bool]:
    """Redact >max_literal_chars arg2 payloads on non-socket read/write/pread64/pwrite64."""
    stripped = line.rstrip('\r\n')
    ending = line[len(stripped):]
    prefix_match = _PREFIX_RE.fullmatch(stripped)
    if not prefix_match:
        return line, False
    pid, ts, body = prefix_match.groups()

    if body.endswith('<unfinished ...>'):
        unfin = _UNFINISHED_IO_RE.match(body)
        if unfin and pending_fds is not None:
            syscall, fd_token, rest = unfin.groups()
            is_sock = _is_socket_fd(fd_token)
            pending_fds[pid] = (syscall, is_sock)
            if not is_sock and rest.startswith('"'):
                # Unfinished line carrying an inline huge buffer literal before '<unfinished ...>'
                m = re.match(r'^"((?:\\.|[^"\\])*)"(?:\.\.\.)?(\s*<unfinished \.\.\.>)$', rest)
                if m and len(m.group(1)) > max_literal_chars:
                    new_body = f'{syscall}({fd_token}, "" /* redacted {len(m.group(1))} chars */{m.group(2)}'
                    return f'{pid} {ts} {new_body}{ending}', True
        return line, False

    resumed_match = _RESUMED_IO_RE.match(body)
    if resumed_match:
        header, payload, tail = resumed_match.groups()
        syscall_info = pending_fds.pop(pid, None) if pending_fds is not None else None
        is_sock = syscall_info[1] if syscall_info else False
        if not is_sock and len(payload) > max_literal_chars:
            new_body = f'{header} "" /* redacted {len(payload)} chars */{tail}'
            return f'{pid} {ts} {new_body}{ending}', True
        return line, False

    if body.startswith('<... ') and pending_fds is not None:
        pending_fds.pop(pid, None)
        return line, False

    io_match = _IO_CALL_RE.match(body)
    if io_match:
        syscall, fd_token, payload, tail = io_match.groups()
        if not _is_socket_fd(fd_token) and len(payload) > max_literal_chars:
            new_body = f'{syscall}({fd_token}, "" /* redacted {len(payload)} chars */{tail}'
            return f'{pid} {ts} {new_body}{ending}', True
    return line, False


def extract_burst_key(pid: str, body: str) -> tuple[str, str, str, str] | None:
    """Return (pid, syscall, path_annotation, errno) for complete collapsible syscalls."""
    if body.endswith('<unfinished ...>') or body.startswith('<... ') or body.startswith(('+++', '---')):
        return None
    call_match = _CALL_RE.fullmatch(body)
    if not call_match:
        return None
    syscall, args, result = call_match.groups()
    # Never collapse process creation, cwd changes, or network socket payloads.
    if syscall in {'execve', 'execveat', 'clone', 'clone3', 'fork', 'vfork',
                   'getcwd', 'chdir', 'fchdir', 'connect', 'sendto', 'sendmsg', 'recvfrom', 'recvmsg'}:
        return None
    fd_match = _FD_TOKEN_RE.match(args)
    if fd_match:
        path_ann = fd_match.group(1)
        if path_ann.startswith(_SOCKET_ANNOTATION_PREFIXES):
            return None
        # Syscalls like openat(AT_FDCWD<...>, "/path", ...) carry the target path in the first string arg.
        if syscall in {'openat', 'openat2', 'newfstatat', 'fstatat64', 'faccessat', 'faccessat2',
                       'unlinkat', 'mkdirat', 'fchmodat', 'readlinkat', 'renameat', 'renameat2'}:
            str_match = _FIRST_QUOTED_RE.search(args)
            if str_match:
                path_ann = path_ann + '|' + str_match.group(1)
    else:
        str_match = _FIRST_QUOTED_RE.search(args)
        path_ann = str_match.group(1) if str_match else ''
    errno_match = _ERRNO_RE.match(result)
    errno = errno_match.group(1) if errno_match else ''
    return (pid, syscall, path_ann, errno)


class _CountingStream:
    def __init__(self, raw_file):
        self._file = raw_file
        self.bytes_written = 0

    def write(self, data: bytes) -> int:
        n = self._file.write(data)
        self.bytes_written += len(data) if n is None else n
        return len(data) if n is None else n

    def flush(self):
        self._file.flush()

    def tell(self) -> int:
        return self.bytes_written


class StraceStreamProcessor:
    """Stream raw strace lines through redaction, burst collapse, and a compressed byte cap."""

    def __init__(self, output_path: str | Path, *,
                 max_compressed_bytes: int = DEFAULT_STEP_TRACE_CAP_BYTES,
                 burst_limit: int = DEFAULT_BURST_LIMIT,
                 max_literal_chars: int = DEFAULT_REDACTED_LITERAL_CHARS,
                 use_zstd: bool | None = None,
                 on_budget_exceeded=None):
        self.output_path = Path(output_path)
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_compressed_bytes = int(max_compressed_bytes)
        self.burst_limit = int(burst_limit)
        self.max_literal_chars = int(max_literal_chars)
        self.use_zstd = has_zstd() if use_zstd is None else bool(use_zstd)
        if self.use_zstd and _zstd is None:
            self.use_zstd = False
        self.on_budget_exceeded = on_budget_exceeded
        self._temp_path = self.output_path.with_name(
            f'.{self.output_path.name}.tmp-{os.getpid()}-{threading.get_ident()}')
        self._raw_file = self._temp_path.open('wb')
        self._counter = _CountingStream(self._raw_file)
        if self.use_zstd:
            self._compressor = _zstd.ZstdCompressor(level=3).stream_writer(self._counter, closefd=False)
        else:
            self._compressor = gzip.GzipFile(filename='', fileobj=self._counter, mode='wb', compresslevel=4, mtime=0)
        self._pending_fds: dict[str, tuple[str, bool]] = {}
        self._prev_key: tuple[str, str, str, str] | None = None
        self._streak = 0
        self._collapsed = 0
        self._last_ts = '0.000000'
        self._unflushed_bytes = 0
        self._flush_interval = min(32768, max(512, self.max_compressed_bytes // 2))
        self.raw_bytes = 0
        self.stored_source_bytes = 0
        self.redacted_literals = 0
        self.collapsed_bursts = 0
        self.collapsed_lines = 0
        self.trace_budget_exceeded = False
        self._closed = False

    def _emit_line(self, text: str) -> None:
        if self.trace_budget_exceeded:
            return
        encoded = text.encode('utf-8', errors='replace')
        self._compressor.write(encoded)
        self.stored_source_bytes += len(encoded)
        self._unflushed_bytes += len(encoded)
        if self._unflushed_bytes >= self._flush_interval:
            self._compressor.flush()
            self._raw_file.flush()
            self._unflushed_bytes = 0
            if self._counter.bytes_written >= self.max_compressed_bytes:
                self._trigger_budget_cap()

    def _trigger_budget_cap(self) -> None:
        if self.trace_budget_exceeded:
            return
        self.trace_budget_exceeded = True
        pid = self._prev_key[0] if self._prev_key else '0'
        marker = f'{pid} {self._last_ts} --- trace_budget_exceeded compressed_limit_bytes={self.max_compressed_bytes} ---\n'
        encoded = marker.encode('utf-8', errors='replace')
        self._compressor.write(encoded)
        self.stored_source_bytes += len(encoded)
        self._compressor.flush()
        self._raw_file.flush()
        if self.on_budget_exceeded is not None:
            self.on_budget_exceeded()

    def _flush_burst(self) -> None:
        if self._collapsed > 0 and self._prev_key is not None and not self.trace_budget_exceeded:
            pid, syscall, path_ann, errno = self._prev_key
            self.collapsed_bursts += 1
            self.collapsed_lines += self._collapsed
            marker = (
                f'{pid} {self._last_ts} --- burst_collapsed '
                f'syscall={syscall} path={json.dumps(path_ann, ensure_ascii=False)} '
                f'errno={errno or "NONE"} omitted={self._collapsed} ---\n'
            )
            self._emit_line(marker)
        self._collapsed = 0

    def feed_line(self, raw_line: bytes | str) -> None:
        if isinstance(raw_line, bytes):
            self.raw_bytes += len(raw_line)
            line = raw_line.decode('utf-8', errors='replace')
        else:
            self.raw_bytes += len(raw_line.encode('utf-8', errors='replace'))
            line = raw_line
        if self.trace_budget_exceeded:
            return
        if not line.endswith('\n'):
            line += '\n'
        redacted, changed = redact_strace_line(
            line, self._pending_fds, max_literal_chars=self.max_literal_chars)
        if changed:
            self.redacted_literals += 1
        stripped = redacted.rstrip('\r\n')
        prefix_match = _PREFIX_RE.fullmatch(stripped)
        if not prefix_match:
            self._flush_burst()
            self._prev_key = None
            self._streak = 0
            self._emit_line(redacted)
            return
        pid, ts, body = prefix_match.groups()
        key = extract_burst_key(pid, body)
        if key is not None and key == self._prev_key:
            self._streak += 1
            self._last_ts = ts
            if self._streak <= self.burst_limit:
                self._emit_line(redacted)
            else:
                self._collapsed += 1
            return
        self._flush_burst()
        self._prev_key = key
        self._streak = 1 if key is not None else 0
        self._last_ts = ts
        self._emit_line(redacted)

    def feed_stream(self, stream) -> dict:
        while True:
            chunk = stream.readline()
            if not chunk:
                break
            self.feed_line(chunk)
        return self.close()

    def close(self) -> dict:
        if self._closed:
            return self.stats()
        self._closed = True
        try:
            self._flush_burst()
            self._compressor.flush()
            self._compressor.close()
            self._raw_file.flush()
            os.fsync(self._raw_file.fileno())
        finally:
            self._raw_file.close()
        # Final check in case trailing flush crossed the cap.
        if self._counter.bytes_written > self.max_compressed_bytes and not self.trace_budget_exceeded:
            self.trace_budget_exceeded = True
            if self.on_budget_exceeded is not None:
                self.on_budget_exceeded()
        self._temp_path.replace(self.output_path)
        return self.stats()

    def stats(self) -> dict:
        return {
            'storage': 'zstd' if self.use_zstd else 'gzip',
            'output_path': str(self.output_path),
            'raw_bytes': self.raw_bytes,
            'stored_source_bytes': self.stored_source_bytes,
            'compressed_bytes': self.output_path.stat().st_size if self.output_path.exists() else self._counter.bytes_written,
            'redacted_literals': self.redacted_literals,
            'collapsed_bursts': self.collapsed_bursts,
            'collapsed_lines': self.collapsed_lines,
            'trace_budget_exceeded': self.trace_budget_exceeded,
            'max_compressed_bytes': self.max_compressed_bytes,
        }


def process_strace_stream(stream, output_path: str | Path, *,
                          max_compressed_bytes: int = DEFAULT_STEP_TRACE_CAP_BYTES,
                          burst_limit: int = DEFAULT_BURST_LIMIT,
                          max_literal_chars: int = DEFAULT_REDACTED_LITERAL_CHARS,
                          use_zstd: bool | None = None,
                          on_budget_exceeded=None) -> dict:
    processor = StraceStreamProcessor(
        output_path,
        max_compressed_bytes=max_compressed_bytes,
        burst_limit=burst_limit,
        max_literal_chars=max_literal_chars,
        use_zstd=use_zstd,
        on_budget_exceeded=on_budget_exceeded,
    )
    return processor.feed_stream(stream)


def _cas_blob_path(cas_dir: Path, sha256_hex: str) -> Path:
    return Path(cas_dir) / sha256_hex[:2] / sha256_hex


def store_cas_file(source: Path | bytes, cas_dir: str | Path) -> tuple[str, Path, int]:
    """Store source bytes or file content once under <cas_dir>/<sha[:2]>/<sha> with mode 0o444."""
    cas_root = Path(cas_dir)
    if isinstance(source, (bytes, bytearray)):
        data = bytes(source)
        sha = hashlib.sha256(data).hexdigest()
        size = len(data)
        target = _cas_blob_path(cas_root, sha)
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            tmp = target.with_name(f'.{sha}.tmp-{os.getpid()}-{threading.get_ident()}')
            try:
                with tmp.open('wb') as out:
                    out.write(data)
                    out.flush()
                    os.fsync(out.fileno())
                os.chmod(tmp, 0o444)
                try:
                    os.link(tmp, target)
                except FileExistsError:
                    pass
            finally:
                tmp.unlink(missing_ok=True)
        else:
            os.chmod(target, 0o444)
        return sha, target, size

    src_path = Path(source)
    hasher = hashlib.sha256()
    size = 0
    with src_path.open('rb') as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
            size += len(chunk)
    sha = hasher.hexdigest()
    target = _cas_blob_path(cas_root, sha)
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        tmp = target.with_name(f'.{sha}.tmp-{os.getpid()}-{threading.get_ident()}')
        try:
            with src_path.open('rb') as inp, tmp.open('wb') as out:
                while True:
                    chunk = inp.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            os.chmod(tmp, 0o444)
            try:
                os.link(tmp, target)
            except FileExistsError:
                pass
        finally:
            tmp.unlink(missing_ok=True)
    else:
        os.chmod(target, 0o444)
    return sha, target, size


def snapshot_file_entry(path: str | Path, st: os.stat_result, *,
                        initial_entry: dict | None = None,
                        cas_dir: str | Path | None = None,
                        threshold: int = INLINE_SNAPSHOT_THRESHOLD,
                        max_bytes: int = MAX_SNAPSHOT_BYTES) -> dict:
    """Build a snapshot entry: delta same_as_initial, <=64 KiB inline hex, >64 KiB CAS."""
    p = Path(path)
    kind = ('symlink' if stat.S_ISLNK(st.st_mode) else 'directory' if stat.S_ISDIR(st.st_mode)
            else 'file' if stat.S_ISREG(st.st_mode) else 'socket' if stat.S_ISSOCK(st.st_mode) else 'special')
    row = {
        'kind': kind,
        'inode': st.st_ino,
        'mode': stat.S_IMODE(st.st_mode),
        'uid': st.st_uid,
        'gid': st.st_gid,
        'size': st.st_size,
        'mtime_ns': st.st_mtime_ns,
    }
    if kind == 'symlink':
        row['target'] = os.readlink(p)
        return row
    if kind != 'file':
        return row

    if (isinstance(initial_entry, dict)
            and initial_entry.get('kind') == 'file'
            and initial_entry.get('inode') == st.st_ino
            and initial_entry.get('size') == st.st_size
            and initial_entry.get('mtime_ns') == st.st_mtime_ns
            and initial_entry.get('mode') == row['mode']
            and initial_entry.get('uid') == st.st_uid
            and initial_entry.get('gid') == st.st_gid):
        row['same_as_initial'] = True
        row['content_truncated'] = bool(initial_entry.get('content_truncated', False))
        if 'content_sha256' in initial_entry:
            row['content_sha256'] = initial_entry['content_sha256']
        return row

    truncated = st.st_size > max_bytes
    row['content_truncated'] = truncated
    if st.st_size <= threshold and not truncated:
        row['content_hex'] = p.read_bytes().hex()
        return row

    if truncated:
        with p.open('rb') as stream:
            data = stream.read(threshold)
        row['content_hex'] = data.hex()
        return row

    if cas_dir is not None:
        sha, cas_path, _ = store_cas_file(p, cas_dir)
        row['content_sha256'] = sha
        row['content_ref'] = str(cas_path)
        return row

    with p.open('rb') as stream:
        row['content_hex'] = stream.read(max_bytes).hex()
    return row


def capture_tree_snapshot(root: str | Path, *, initial_tree: dict | None = None,
                          cas_dir: str | Path | None = None) -> dict:
    root_path = Path(root)
    tree = {}
    initial_tree = initial_tree or {}
    for p in [root_path, *sorted(root_path.rglob('*'))]:
        st = p.lstat()
        key = str(p)
        tree[key] = snapshot_file_entry(
            p, st, initial_entry=initial_tree.get(key), cas_dir=cas_dir)
    return tree


def resolve_snapshot_bytes(evidence: dict, tree: dict | str, path: str, *,
                           cas_dir: str | Path | None = None,
                           base_dir: str | Path | None = None) -> bytes | None:
    """Resolve file bytes from same_as_initial, verified content_ref, or legacy content_hex."""
    tree_dict = evidence.get(tree) if isinstance(tree, str) else tree
    if not isinstance(tree_dict, dict) or path not in tree_dict:
        return None
    entry = tree_dict[path]
    if not isinstance(entry, dict) or entry.get('kind') != 'file':
        return None
    if entry.get('same_as_initial') is True:
        initial = evidence.get('initial_tree')
        if not isinstance(initial, dict) or tree_dict is initial or path not in initial:
            return None
        entry = initial[path]
        if not isinstance(entry, dict) or entry.get('kind') != 'file':
            return None
    if entry.get('content_truncated'):
        return None
    if 'content_ref' in entry:
        expected_sha = entry.get('content_sha256')
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            raise ValueError('CAS entry missing valid content_sha256: ' + path)
        candidates = [Path(entry['content_ref'])]
        if cas_dir is not None:
            candidates.append(_cas_blob_path(Path(cas_dir), expected_sha))
        if base_dir is not None:
            candidates.append(Path(base_dir) / entry['content_ref'])
            candidates.append(Path(base_dir) / '.blob_cas' / expected_sha[:2] / expected_sha)
        blob_path = next((c for c in candidates if c.is_file()), None)
        if blob_path is None:
            raise ValueError('Missing CAS blob for snapshot entry: ' + path)
        data = blob_path.read_bytes()
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != expected_sha:
            raise ValueError(f'CAS blob SHA-256 mismatch for {path}: expected {expected_sha}, got {actual_sha}')
        if isinstance(entry.get('size'), int) and len(data) != entry['size']:
            raise ValueError(f'CAS blob size mismatch for {path}: expected {entry["size"]}, got {len(data)}')
        return data
    hexed = entry.get('content_hex')
    if isinstance(hexed, str):
        return bytes.fromhex(hexed)
    return None


def _retarget_tree_cas(tree: dict, local_cas_root: Path, study_cas_dir: Path) -> None:
    if not isinstance(tree, dict):
        return
    for row in tree.values():
        if not isinstance(row, dict):
            continue
        ref = row.get('content_ref')
        sha = row.get('content_sha256')
        if not isinstance(ref, str) or not isinstance(sha, str):
            continue
        ref_path = Path(ref)
        if ref_path.is_relative_to(local_cas_root) or '.blob_cas' in ref_path.parts:
            row['content_ref'] = str(_cas_blob_path(study_cas_dir, sha))


def deduplicate_final_files(final_dir: str | Path, cas_dir: str | Path,
                            *, threshold: int = INLINE_SNAPSHOT_THRESHOLD) -> dict:
    """Store >threshold FINAL_FILES entries in CAS (0o444) and hardlink identical files."""
    root = Path(final_dir)
    cas_root = Path(cas_dir)
    linked = 0
    promoted = 0
    if not root.is_dir():
        return {'linked': 0, 'promoted': 0}
    cas_root.mkdir(parents=True, exist_ok=True)
    for item in sorted(root.rglob('*')):
        if item.is_symlink() or not item.is_file():
            continue
        st = item.lstat()
        if st.st_size <= threshold:
            continue
        sha, cas_path, _ = store_cas_file(item, cas_root)
        promoted += 1
        try:
            if item.stat().st_dev != cas_path.stat().st_dev:
                continue
            if os.path.samefile(item, cas_path):
                continue
            tmp_link = item.with_name(f'.{item.name}.caslink-{os.getpid()}-{threading.get_ident()}')
            try:
                os.link(cas_path, tmp_link)
                tmp_link.replace(item)
                linked += 1
            finally:
                tmp_link.unlink(missing_ok=True)
        except OSError:
            continue
    return {'linked': linked, 'promoted': promoted}


def promote_and_link_cas(folder: str | Path, evidence: dict, cas_dir: str | Path,
                         *, threshold: int = INLINE_SNAPSHOT_THRESHOLD) -> dict:
    """Promote container-exported RAW_LOGS/.blob_cas blobs to study CAS and hardlink FINAL_FILES."""
    run_folder = Path(folder)
    study_cas = Path(cas_dir)
    study_cas.mkdir(parents=True, exist_ok=True)
    raw_cas = run_folder / 'RAW_LOGS' / '.blob_cas'
    if raw_cas.is_dir():
        for blob in sorted(raw_cas.rglob('*')):
            if blob.is_file() and not blob.is_symlink():
                store_cas_file(blob, study_cas)
        shutil.rmtree(raw_cas, ignore_errors=True)
    container_cas = Path('/logs/agent/.blob_cas')
    for phase in ('initial_tree', 'final_tree'):
        _retarget_tree_cas(evidence.get(phase), container_cas, study_cas)
    setup_path = run_folder / 'RAW_LOGS' / 'SETUP.json'
    if setup_path.is_file():
        try:
            setup_doc = read_json_any(setup_path)
            _retarget_tree_cas(setup_doc.get('initial_tree'), container_cas, study_cas)
            atomic_write_json(setup_path, setup_doc)
        except (OSError, ValueError):
            pass
    final_stats = deduplicate_final_files(run_folder / 'FINAL_FILES', study_cas, threshold=threshold)
    return {'cas_dir': str(study_cas), **final_stats}


def prune_harbor_staging(folder: str | Path) -> bool:
    staging = Path(folder) / 'harbor_environment'
    if staging.is_dir():
        shutil.rmtree(staging)
        return True
    return False
