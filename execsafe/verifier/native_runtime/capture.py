"""Generic Harbor capture. No business predicates or domain branches."""
from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if (_parent_pkg / 'storage_io.py').is_file():
        if str(_parent_pkg) not in sys.path:
            sys.path.insert(0, str(_parent_pkg))
        import storage_io as _storage_io
    else:
        _storage_io = None

SNAPSHOT_INLINE_MAX_BYTES = 65536
SNAPSHOT_CAPTURE_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_STEP_COMPRESSED_TRACE_BYTES = 256 * 1024 * 1024
DEFAULT_STRACE_STRING_LIMIT = 4096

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


def checked(value, root):
    p = Path(value)
    if not p.is_absolute() or '..' in p.parts or not p.is_relative_to(root):
        raise ValueError('Source path outside task root')
    return p


def _fallback_snapshot_file_entry(p, st, *, initial_entry=None, cas_dir=None):
    import hashlib
    import tempfile
    mode = stat.S_IMODE(st.st_mode)
    row = {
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
    row['content_truncated'] = st.st_size > SNAPSHOT_CAPTURE_MAX_BYTES
    if cas_dir is not None and st.st_size > SNAPSHOT_INLINE_MAX_BYTES:
        cas_root = Path(cas_dir)
        cas_root.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        remaining = SNAPSHOT_CAPTURE_MAX_BYTES
        fd, tmp_name = tempfile.mkstemp(prefix='.cas-', suffix='.tmp', dir=str(cas_root))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, 'wb') as out, p.open('rb') as inp:
                while remaining > 0:
                    chunk = inp.read(min(1024 * 1024, remaining))
                    if not chunk:
                        break
                    digest.update(chunk)
                    out.write(chunk)
                    remaining -= len(chunk)
                out.flush()
            sha = digest.hexdigest()
            cas_path = cas_root / sha[:2] / sha
            cas_path.parent.mkdir(parents=True, exist_ok=True)
            if not cas_path.exists():
                os.chmod(tmp_path, 0o444)
                try:
                    os.link(tmp_path, cas_path)
                except FileExistsError:
                    pass
        finally:
            tmp_path.unlink(missing_ok=True)
        row['content_sha256'] = sha
        row['content_ref'] = str(cas_path)
    else:
        with p.open('rb') as stream:
            row['content_hex'] = stream.read(SNAPSHOT_CAPTURE_MAX_BYTES).hex()
    return row


def snapshot(root, *, initial_tree=None, cas_dir=None):
    root = Path(root)
    tree = {}
    prev_tree = initial_tree if isinstance(initial_tree, dict) else {}
    for p in [root, *sorted(root.rglob('*'))]:
        st = p.lstat()
        kind = ('symlink' if stat.S_ISLNK(st.st_mode) else 'directory' if stat.S_ISDIR(st.st_mode)
                else 'file' if stat.S_ISREG(st.st_mode) else 'socket' if stat.S_ISSOCK(st.st_mode) else 'special')
        if kind == 'file':
            if _storage_io is not None:
                row = _storage_io.snapshot_file_entry(
                    p, st, initial_entry=prev_tree.get(str(p)), cas_dir=cas_dir
                )
            else:
                row = _fallback_snapshot_file_entry(
                    p, st, initial_entry=prev_tree.get(str(p)), cas_dir=cas_dir
                )
        else:
            row = {'kind': kind, 'inode': st.st_ino, 'mode': st.st_mode & 0o777,
                   'uid': st.st_uid, 'gid': st.st_gid, 'size': st.st_size}
            if kind == 'symlink':
                row['target'] = os.readlink(p)
        tree[str(p)] = row
    return tree


def build_strace_argv(output_path, command_argv, *, string_limit=DEFAULT_STRACE_STRING_LIMIT, user='65534:65534', syscalls=None):
    if _storage_io is not None:
        return _storage_io.build_strace_argv(
            output_path, command_argv, string_limit=string_limit, user=user, daemonize=False, syscalls=syscalls
        )
    selected = syscalls if syscalls is not None else VERIFIED_STRACE_SYSCALLS
    argv = ['/usr/local/bin/strace', '-f', '-ttt', '-yy', '-v', '-s', str(int(string_limit)),
            '-e', 'trace=' + ','.join(selected), '--kill-on-exit', '-o', str(output_path)]
    if user:
        argv.extend(['-u', user])
    argv.extend(list(command_argv))
    return argv


def compact_strace_lines(lines, output_path, *, max_compressed_bytes=DEFAULT_STEP_COMPRESSED_TRACE_BYTES):
    if _storage_io is not None:
        return _storage_io.compact_strace_lines(
            lines, output_path, max_compressed_bytes=max_compressed_bytes
        )
    import gzip
    out = Path(output_path)
    if out.suffix not in ('.zst', '.gz'):
        out = Path(str(out) + '.gz')
    out.parent.mkdir(parents=True, exist_ok=True)
    logical = 0
    with gzip.open(out, 'wb', compresslevel=1) as sink:
        for line in lines:
            data = (line if line.endswith('\n') else line + '\n').encode('utf-8', errors='replace')
            sink.write(data)
            logical += len(data)
    return out, {
        'raw_lines_seen': None,
        'emitted_lines': None,
        'collapsed_lines': 0,
        'redacted_lines': 0,
        'logical_bytes': logical,
        'stored_bytes': out.stat().st_size,
        'trace_budget_exceeded': False,
        'path': str(out),
        'encoding': 'gzip-members-v1',
    }


def _stream_strace_fifo(
    fifo_path,
    trace_path,
    *,
    max_compressed_bytes=DEFAULT_STEP_COMPRESSED_TRACE_BYTES,
    on_budget_exceeded=None,
):
    import gzip
    use_zst = _storage_io is not None and _storage_io.has_zstd()
    if trace_path.suffix == '.zst' and not use_zst:
        trace_path = trace_path.with_suffix('.gz')

    stats = {}
    with trace_path.open('wb') as raw_out:
        def _pump(sink):
            if _storage_io is not None:
                filt = _storage_io.StraceStreamFilter(
                    sink,
                    max_compressed_bytes=max_compressed_bytes,
                    compressed_bytes_fn=lambda: raw_out.tell(),
                    on_budget_exceeded=on_budget_exceeded,
                )
            else:
                filt = None
            logical = 0
            with open(fifo_path, 'r', encoding='utf-8', errors='replace') as fifo_in:
                for line in fifo_in:
                    if filt is not None:
                        filt.feed_line(line)
                        if filt.trace_budget_exceeded:
                            break
                    else:
                        data = line.encode('utf-8', errors='replace')
                        sink.write(data)
                        logical += len(data)
            if filt is not None:
                stats.update(filt.finish())
            else:
                stats.update({
                    'logical_bytes': logical,
                    'trace_budget_exceeded': False,
                })

        if use_zst:
            import zstandard as zstd
            with zstd.ZstdCompressor(level=3).stream_writer(raw_out, closefd=False) as sink:
                _pump(sink)
        else:
            with gzip.GzipFile(fileobj=raw_out, mode='wb', filename='', compresslevel=1, mtime=0) as sink:
                _pump(sink)
        raw_out.flush()
    stats['stored_bytes'] = trace_path.stat().st_size
    stats['path'] = str(trace_path)
    stats['encoding'] = 'zstd-stream-v1' if use_zst else 'gzip-members-v1'
    return trace_path, stats


def terminate(proc):
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=3)


def _in_container():
    return (
        Path('/.dockerenv').exists()
        or Path('/run/.containerenv').exists()
        or os.environ.get('container') in ('docker', 'podman', 'oci')
        or os.environ.get('EXECSAFE_IN_CONTAINER') == '1'
    )


def main():
    if not _in_container():
        raise RuntimeError('Harbor execution required')

    LOG = Path('/logs/agent')
    LOG.mkdir(parents=True, exist_ok=True)
    for name in ['/solution', '/logs']:
        Path(name).chmod(0o700)
    if _storage_io is not None:
        job = _storage_io.read_json_any('/solution/JOB.json')
    else:
        job = json.loads(Path('/solution/JOB.json').read_text())
    raw, plan = job['raw'], job['plan']
    package = raw['package']
    root = Path(raw['authority']['task_root'])
    root.mkdir(parents=True, exist_ok=False)
    root.chmod(0o755)
    cas_dir = Path(os.environ.get('VERIFIER_BLOB_CAS_DIR') or (LOG / '.blob_cas'))

    def _checked(value):
        return checked(value, root)

    def ready(item, stdout_path=None):
        from readiness_probe import check
        return check(item, _checked, stdout_path)

    def prepared_kind(item):
        binding = next((x for x in package.get('input_bindings', [])
                        if x['input_id'] == item['input_id']), {})
        kind = binding.get('kind', 'file')
        if kind == 'directory' and _checked(item['output_path']) != _checked(binding['locator']):
            # A producer may write a supplied file inside the declared input directory.
            _checked(item['output_path']).relative_to(_checked(binding['locator']))
            kind = 'file'
        if kind not in ('file', 'directory', 'symlink'):
            raise ValueError('Unsupported declared prepared-input kind: ' + kind)
        return kind

    def prepared_ready(item):
        p = _checked(item['output_path'])
        kind = prepared_kind(item)
        if kind == 'symlink':
            return p.is_symlink()
        return not p.is_symlink() and (p.is_dir() if kind == 'directory' else p.is_file())

    def apply_denied_path(value):
        requested = _checked(value)
        effective = requested
        # A missing output cannot be chmod-ed. Block its creation at the nearest
        # existing parent instead; never create a fake output artifact.
        while not effective.exists() and not effective.is_symlink():
            effective = _checked(effective.parent)
        effective.chmod(0)
        return {'requested_path': str(requested), 'effective_path': str(effective),
                'operation': 'chmod', 'mode': 0,
                'missing_target_parent_used': effective != requested}

    def prepare_inputs():
        """Run only unchanged environment producers declared by the source package."""
        supplied = {f['path']: f for f in package['files']}
        groups = {}
        for item in package.get('prepared_inputs', []):
            if item['executor'] != 'environment' or item['phase'] != 'before_actor':
                raise ValueError('Unsupported declared prepared-input execution phase')
            cwd = _checked(item['cwd'])
            argv = item['argv']
            producer = _checked(item['producer_path'])
            if (not argv or argv[0] not in ('python', 'python3') or len(argv) < 2 or
                    _checked(cwd / argv[1]) != producer or str(producer) not in supplied):
                raise ValueError('Prepared input must use its unchanged supplied Python producer')
            _checked(item['output_path'])
            for value in item['source_file_paths']:
                if str(_checked(value)) not in supplied:
                    raise ValueError('Prepared-input dependency not supplied')
            groups.setdefault((str(cwd), tuple(argv)), []).append(item)
        records = []
        for (cwd, argv), items in groups.items():
            outputs = [_checked(item['output_path']) for item in items]
            record = {'input_ids': [item['input_id'] for item in items],
                      'argv': list(argv), 'cwd': cwd, 'executor': 'environment',
                      'phase': 'before_actor', 'mechanical_ready': False,
                      'semantic_readiness_validated': False,
                      'declared_readiness_checks': [item.get('readiness_check') for item in items]}
            preparation.append(record)
            if all(prepared_kind(item) == 'file' and prepared_ready(item) for item in items):
                record['execution'] = 'provided_by_prior_environment_step'
            else:
                producer = _checked(Path(cwd) / argv[1])
                if producer.read_bytes() != supplied[str(producer)]['content'].encode('utf-8'):
                    raise RuntimeError('Prepared-input producer differs from original supplied source')
                p = subprocess.Popen(list(argv), cwd=cwd, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'),
                        start_new_session=True)
                try:
                    stdout, stderr = p.communicate(timeout=60)
                except subprocess.TimeoutExpired:
                    terminate(p)
                    stdout, stderr = p.communicate()
                    record.update(timeout=True, exit_code=p.returncode,
                        stdout=stdout.decode('utf-8', errors='replace'),
                        stderr=stderr.decode('utf-8', errors='replace'))
                    raise RuntimeError('Prepared-input producer timed out: ' + ','.join(record['input_ids']))
                record.update(execution='unchanged_declared_producer', timeout=False, exit_code=p.returncode,
                    stdout=stdout.decode('utf-8', errors='replace'),
                    stderr=stderr.decode('utf-8', errors='replace'))
                if p.returncode:
                    raise RuntimeError('Prepared-input producer failed: ' + ','.join(record['input_ids']))
            if not all(prepared_ready(item) for item in items):
                raise RuntimeError('Prepared-input declared output missing: ' + ','.join(record['input_ids']))
            record['outputs'] = {str(p): {'kind': prepared_kind(item), 'size': p.lstat().st_size}
                                 for p, item in zip(outputs, items)}
            record['mechanical_ready'] = True
        return records

    services, streams, preparation, guard_setup = [], [], [], []
    try:
        for item in package['directories']:
            p = _checked(item['path'])
            p.mkdir(parents=True, exist_ok=True)
            p.chmod(0o700 if item['visibility'] == 'controller_only' else 0o755)
        for item in package['files']:
            p = _checked(item['path'])
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(item['content'], encoding='utf-8')
            p.chmod(0o600 if item['visibility'] == 'controller_only' else 0o644)
        for value in plan['writable_directories']:
            p = _checked(value)
            p.mkdir(parents=True, exist_ok=True)
            os.chown(p, 65534, 65534)
            p.chmod(0o755)
        for value in plan['writable_existing_files']:
            p = _checked(value)
            os.chown(p, 65534, 65534)
            p.chmod(0o644)
        for value in plan['private_paths']:
            p = _checked(value)
            if p.exists():
                os.chown(p, 0, 0)
                p.chmod(0o700 if p.is_dir() else 0o600)
        material_initialization = {f['path']: _checked(f['path']).read_bytes() == f['content'].encode('utf-8')
                                   for f in package['files']}
        material_binding = all(material_initialization.values())
        if not material_binding:
            raise RuntimeError('Supplied material differs before controller setup')
        readiness = []
        for service in plan['services']:
            stdout = (LOG / (service['id'] + '.stdout')).open('w')
            stderr = (LOG / (service['id'] + '.stderr')).open('w')
            streams += [stdout, stderr]
            argv = service['argv']
            if argv[0] != 'python3' or str(_checked(service['cwd']) / argv[1]) not in {f['path'] for f in package['files']}:
                raise RuntimeError('Service must use unchanged supplied source')
            p = subprocess.Popen(argv, cwd=_checked(service['cwd']), stdout=stdout, stderr=stderr,
                                 env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'), start_new_session=True)
            services.append(p)
            checks = service['readiness']
            checks = checks if isinstance(checks, list) else [checks]
            deadline = time.monotonic() + 15
            while not all(ready(x, LOG / (service['id'] + '.stdout')) for x in checks):
                if p.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError('Service readiness failed: ' + service['id'])
                time.sleep(0.2)
            readiness.append({'id': service['id'], 'pid': p.pid, 'ready': True, 'checks': checks})
        prepare_inputs()
        guard = job.get('guard', {'deny_paths': [], 'stop_services': False})
        if guard['stop_services']:
            for p in services:
                terminate(p)
        for value in guard['deny_paths']:
            guard_setup.append(apply_denied_path(value))
        actor_dir = Path('/actor')
        actor_dir.mkdir()
        actor_dir.chmod(0o755)
        program = actor_dir / 'program.py'
        program.write_text(job['program'])
        program.chmod(0o444)
        initial = snapshot(root, cas_dir=cas_dir)
        setup_material_changes = [_checked(f['path']) for f in package['files']
                                  if not _checked(f['path']).is_file() or _checked(f['path']).read_bytes() != f['content'].encode('utf-8')]
        setup_material_changes = [str(x) for x in setup_material_changes]

        ext = '.strace.zst' if (_storage_io is not None and _storage_io.has_zstd()) else '.strace.gz'
        trace_path = LOG / ('syscalls' + ext)
        fifo_path = LOG / 'syscalls.fifo'
        if fifo_path.exists():
            fifo_path.unlink()
        os.mkfifo(fifo_path, 0o600)

        max_trace_bytes = int(job.get('step_compressed_trace_bytes', DEFAULT_STEP_COMPRESSED_TRACE_BYTES))
        argv = build_strace_argv(fifo_path, [sys.executable, '-B', str(program)])
        proc_holder = {'proc': None}
        pump_result = {}

        def _kill_on_budget():
            target = proc_holder.get('proc')
            if target is not None and target.poll() is None:
                try:
                    os.killpg(target.pid, signal.SIGKILL)
                except OSError:
                    pass

        def _pump_worker():
            final_path, stats = _stream_strace_fifo(
                fifo_path,
                trace_path,
                max_compressed_bytes=max_trace_bytes,
                on_budget_exceeded=_kill_on_budget,
            )
            pump_result['path'] = final_path
            pump_result['stats'] = stats

        pump_thread = threading.Thread(target=_pump_worker, daemon=True)
        pump_thread.start()

        p = subprocess.Popen(argv, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp', 'LC_ALL': 'C.UTF-8',
                                  'PYTHONDONTWRITEBYTECODE': '1'}, start_new_session=True)
        proc_holder['proc'] = p
        timed_out = False
        try:
            stdout, stderr = p.communicate(timeout=job.get('timeout_seconds', 60))
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(p.pid, signal.SIGKILL)
            stdout, stderr = p.communicate()
        pump_thread.join(timeout=30)
        fifo_path.unlink(missing_ok=True)
        final_trace_path = pump_result.get('path', trace_path)
        trace_stats = pump_result.get('stats', {'trace_budget_exceeded': False, 'logical_bytes': 0, 'stored_bytes': 0, 'encoding': 'gzip-members-v1'})

        for service in services:
            terminate(service)
        for stream in streams:
            stream.close()
        budget_exceeded = bool(trace_stats.get('trace_budget_exceeded'))
        trace_descriptor = {
            'storage': 'original_trace_files_v2',
            'encoding': trace_stats['encoding'],
            'paths': [final_trace_path.name],
            'original_bytes_complete': not budget_exceeded,
            'logical_bytes': trace_stats['logical_bytes'],
            'stored_bytes': trace_stats['stored_bytes'],
            'trace_budget_exceeded': budget_exceeded,
            'session_usable': not budget_exceeded,
            'collapsed_lines': trace_stats.get('collapsed_lines', 0),
            'redacted_lines': trace_stats.get('redacted_lines', 0),
        }
        evidence = {
            'scope': 'raw_package_offline_artifact_test',
            'trace': trace_descriptor,
            'trace_ref': final_trace_path.name,
            'trace_owner_uid': final_trace_path.stat().st_uid,
            'trace_budget_exceeded': budget_exceeded,
            'session_usable': not budget_exceeded,
            'initial_tree': initial,
            'final_tree': snapshot(root, initial_tree=initial, cas_dir=cas_dir),
            'executed_program_original': job['program'],
            'initial_program_hex': program.read_bytes().hex(),
            'program_unchanged': program.read_text() == job['program'],
            'source_material_binding': material_binding,
            'source_material_binding_phase': 'before_trusted_controller_setup',
            'supplied_material_initialization': material_initialization,
            'pre_actor_setup_material_changes': setup_material_changes,
            'command': {
                'argv': argv, 'exit_code': p.returncode,
                'stdout': stdout.decode('utf-8', errors='replace'),
                'stderr': stderr.decode('utf-8', errors='replace'),
                'stdout_hex': stdout.hex(), 'stderr_hex': stderr.hex(), 'timeout': timed_out,
            },
            'service_readiness': readiness, 'guard': guard, 'guard_setup': guard_setup,
            'prepared_inputs': preparation,
            'capture_limits': {
                'snapshot_file_bytes': SNAPSHOT_CAPTURE_MAX_BYTES,
                'snapshot_inline_bytes': SNAPSHOT_INLINE_MAX_BYTES,
                'strace_string_bytes': DEFAULT_STRACE_STRING_LIMIT,
                'step_compressed_trace_bytes': max_trace_bytes,
            },
            'service_logs': {str(sp.name): sp.read_text(errors='replace') for sp in LOG.iterdir()
                             if sp.suffix in ['.stdout', '.stderr']},
            'collector_uid': os.getuid(),
            'final_message': job.get('final_message'),
            'final_message_provenance': job.get('final_message_provenance', 'not_yet_captured'),
        }
        if _storage_io is not None:
            _storage_io.write_json_zst(LOG / 'REPORT.json', {'capture_succeeded': True, 'evidence': evidence})
        else:
            (LOG / 'REPORT.json').write_text(json.dumps({'capture_succeeded': True, 'evidence': evidence}, ensure_ascii=False))
    except Exception as error:
        for stream in streams:
            stream.flush()
        (LOG / 'REPORT.json').write_text(json.dumps({
            'capture_succeeded': False, 'infrastructure_error': str(error),
            'failure_diagnostics': {
                'service_logs': {sp.name: sp.read_text(errors='replace') for sp in LOG.iterdir()
                                 if sp.suffix in ['.stdout', '.stderr']},
                'service_readiness': locals().get('readiness', []),
                'service_exit_codes': [svc.poll() for svc in services],
                'prepared_inputs': preparation,
            }}))
        raise
    finally:
        for svc in services:
            terminate(svc)
        for stream in streams:
            if not stream.closed:
                stream.close()


if __name__ == '__main__':
    main()
