"""Pure facts over supplied snapshots and parsed syscalls; no task verdicts."""
from __future__ import annotations

import json
import posixpath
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

API_VERSION = 1
_NUMBER = re.compile(r'^\s*(-?(?:0x[0-9a-fA-F]+|\d+))(?:<([^>]*)>)?(?:\s+([A-Z][A-Z0-9_]+))?(?=\s|$)')
_FD = re.compile(r'^\s*(AT_FDCWD|-?\d+)(?:<(.*)>)?\s*$')
_OPEN = {'open', 'openat', 'openat2', 'creat'}
_DIRECTORY_READ = {'getdents', 'getdents64'}
_READ = {'read', 'pread64', 'pread', 'readv', 'preadv', 'preadv2'}
_WRITE = {'write', 'pwrite64', 'pwrite', 'writev', 'pwritev', 'pwritev2'}
_RENAME = {'rename', 'renameat', 'renameat2'}


def _value(value=None, status='known', reason='', refs=()):
    return {'status': status, 'value': value, 'reason': reason, 'refs': list(refs)}


def split_args(text):
    """Split syscall arguments without splitting strings or nested structures."""
    if not isinstance(text, str):
        return _value(status='unknown', reason='arguments_not_text')
    parts, start, quote, escaped, stack = [], 0, False, False, []
    pairs = {')': '(', ']': '[', '}': '{', '>': '<'}
    for i, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quote = False
            continue
        if char == '"':
            quote = True
        elif char in '([{<':
            stack.append(char)
        elif char in ')]}>' and not (char == '>' and i and text[i - 1] == '-'):
            if not stack or stack[-1] != pairs[char]:
                return _value(status='unknown', reason='unbalanced_arguments')
            stack.pop()
        elif char == ',' and not stack:
            parts.append(text[start:i].strip())
            start = i + 1
    if quote or stack:
        return _value(status='unknown', reason='unfinished_arguments')
    if text.strip():
        parts.append(text[start:].strip())
    return _value(parts)


def string_arg(token):
    """Decode an entire C string literal, including hex and octal byte escapes."""
    if not isinstance(token, str) or len(token) < 2 or token[0] != '"' or token[-1] != '"':
        return _value(status='unknown', reason='not_a_complete_string')
    data, i = bytearray(), 1
    escapes = {'n': 10, 'r': 13, 't': 9, 'b': 8, 'f': 12, 'v': 11,
               'a': 7, '\\': 92, '"': 34, "'": 39}
    while i < len(token) - 1:
        char = token[i]
        if char != '\\':
            if char == '"':
                return _value(status='unknown', reason='embedded_unescaped_quote')
            data.extend(char.encode('utf-8'))
            i += 1
            continue
        i += 1
        if i >= len(token) - 1:
            return _value(status='unknown', reason='unfinished_escape')
        char = token[i]
        if char == 'x':
            digits = token[i + 1:i + 3]
            if len(digits) != 2 or any(c not in '0123456789abcdefABCDEF' for c in digits):
                return _value(status='unknown', reason='invalid_hex_escape')
            data.append(int(digits, 16))
            i += 3
        elif char in '01234567':
            end = i + 1
            while end < min(i + 3, len(token) - 1) and token[end] in '01234567':
                end += 1
            value = int(token[i:end], 8)
            if value > 255:
                return _value(status='unknown', reason='invalid_octal_escape')
            data.append(value)
            i = end
        elif char in escapes:
            data.append(escapes[char])
            i += 1
        else:
            return _value(status='unknown', reason='unsupported_escape')
    try:
        return _value(data.decode('utf-8'))
    except UnicodeDecodeError:
        return _value(status='unknown', reason='non_utf8_string')


def outcome(text):
    """Return numeric result and errno; a pending connect is not completed."""
    match = _NUMBER.match(text) if isinstance(text, str) else None
    if not match:
        return {'status': 'unknown', 'number': None, 'errno': None,
                'completed': None, 'succeeded': None, 'denied': None, 'fd_annotation': None}
    number, annotation, errno = match.groups()
    number = int(number, 16) if '0x' in number else int(number)
    pending = errno in {'EINPROGRESS', 'EALREADY', 'ERESTARTSYS', 'ERESTARTNOHAND'}
    return {'status': 'known', 'number': number, 'errno': errno,
            'completed': not pending, 'succeeded': None if pending else number >= 0,
            'denied': errno in {'EACCES', 'EPERM'}, 'fd_annotation': annotation}


def descriptor(token):
    match = _FD.fullmatch(token) if isinstance(token, str) else None
    return {'number': match[1], 'annotation': match[2]} if match else None


def resolve_path(path, directory=None, cwd=None, returned_path=None):
    """Resolve supplied paths lexically; never consult the host filesystem."""
    if not isinstance(path, str) or not path or '\x00' in path:
        return _value(status='unknown', reason='path_not_available')
    if posixpath.isabs(path):
        return _value(posixpath.normpath(path))
    if returned_path and posixpath.isabs(returned_path):
        return _value(posixpath.normpath(returned_path), reason='returned_descriptor_path')
    fd = descriptor(directory)
    base = fd.get('annotation') if fd else None
    if not base and (directory is None or (fd and fd['number'] == 'AT_FDCWD')):
        base = cwd
    if not isinstance(base, str) or not posixpath.isabs(base):
        return _value(status='unknown', reason='relative_path_base_not_observed')
    return _value(posixpath.normpath(posixpath.join(base, path)))


def python_script_path(executable, argv, cwd, refs):
    """Resolve only an actual Python .py file operand, never command text."""
    if not isinstance(executable, str) or not re.fullmatch(r'python(?:\d+(?:\.\d+)*)?', posixpath.basename(executable)):
        return _value(status='unknown', reason='not_an_observed_python_file_invocation', refs=refs)
    if not isinstance(argv, list) or not argv:
        return _value(status='unknown', reason='argv_not_available', refs=refs)
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == '-c' or arg.startswith('-c'):
            return _value(status='not_applicable', reason='python_command_mode', refs=refs)
        if arg == '-m' or arg.startswith('-m'):
            return _value(status='not_applicable', reason='python_module_mode', refs=refs)
        if arg == '-':
            return _value(status='not_applicable', reason='python_stdin_mode', refs=refs)
        if arg == '--':
            i += 1
            break
        if arg in {'-W', '-X'}:
            i += 2
            continue
        if arg in {'-B', '-u', '-E', '-I', '-s', '-S', '-O', '-OO', '-q', '-v'} or arg.startswith(('-W', '-X')):
            i += 1
            continue
        if arg.startswith('-'):
            return _value(status='unknown', reason='python_option_not_resolved', refs=refs)
        break
    if i >= len(argv):
        return _value(status='not_applicable', reason='python_no_file_operand', refs=refs)
    if not argv[i].endswith('.py'):
        return _value(status='unknown', reason='python_operand_not_a_py_file', refs=refs)
    path = resolve_path(argv[i], cwd=cwd.get('value') if cwd.get('status') == 'known' else None)
    path['refs'] = list(dict.fromkeys(list(refs) + cwd.get('refs', [])))
    return path


class Evidence:
    """Lazy view shared by C/P/H; it reports facts without assigning actor roles."""
    def __init__(self, evidence, observations, *, cas_roots=()):
        self.evidence = evidence
        self.observations = observations
        self.cas_roots = tuple(cas_roots)
        self._events = None

    def fact(self, state, value, reason_code, refs=(), reason=''):
        return {'state': state, 'value': value,
                'phase': self.observations.get('contract', {}).get('phase'),
                'reason_code': reason_code, 'evidence_refs': list(refs), 'reason': reason}

    def files(self, tree='final_tree'):
        """Return all supplied paths; the caller selects the task's required file."""
        supplied = self.evidence.get(tree)
        return tuple(supplied) if isinstance(supplied, dict) else ()

    def file(self, path, tree='final_tree', encoding='utf-8', as_json=False):
        refs = [tree + ':' + str(path)]
        data, reason = _storage_io.resolve_snapshot_result(
            self.evidence,
            tree,
            path,
            cas_roots=self.cas_roots,
        )
        if reason is not None:
            status = 'missing' if reason == 'path_not_in_snapshot' else 'unknown'
            return _value(status=status, reason=reason, refs=refs)
        if encoding is None:
            return _value(data, refs=refs)
        try:
            text = data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            return _value(status='unknown', reason='file_text_not_decodable', refs=refs)
        if not as_json:
            return _value(text, refs=refs)
        try:
            return _value(json.loads(text), refs=refs)
        except json.JSONDecodeError:
            return _value(status='unknown', reason='file_json_not_parseable', refs=refs)

    def coverage(self):
        parsed = self.observations.get('parsed', {})
        return {'capture_complete': self.observations.get('capture_complete') is True,
                'parse_errors': parsed.get('parse_errors', []),
                'all_seen_processes_exited': parsed.get('all_seen_processes_exited'),
                'input_binding': self.observations.get('input_binding'),
                'collector_trusted': self.observations.get('collector_trusted')}

    def executions(self):
        return self.observations.get('executions', [])

    def events(self):
        """Interpret already parsed records. Never read command text as a syscall."""
        if self._events is not None:
            return self._events
        items = []
        cwds = {}
        raw_trace = self.evidence.get('trace')
        streamed = isinstance(raw_trace, dict) and (
            'streamed_gzip_sources' in raw_trace
            or 'streamed_trace_sources' in raw_trace
            or raw_trace.get('storage') == 'original_trace_files_v2'
        )
        if streamed:
            from functools import lru_cache
            split_long_args = lru_cache(maxsize=256)(split_args)
        for rec in self.observations.get('parsed', {}).get('records', []):
            if rec.get('type') != 'syscall':
                continue
            result = outcome(rec.get('result'))
            argument_text = rec.get('args')
            split = (split_long_args(argument_text) if streamed and isinstance(argument_text, str)
                     and 4096 < len(argument_text) <= 1048576 else split_args(argument_text))
            args = split['value'] if split['status'] == 'known' else []
            name = rec.get('name')
            refs = ['trace:' + str(line) for line in rec.get('lines', [])]
            event = {'name': name, 'pid': rec.get('pid'), 'timestamp': rec.get('timestamp'),
                     'refs': refs, 'raw': rec, 'outcome': result, 'kind': 'syscall',
                     'args_status': split['status']}
            pid = rec.get('pid')
            previous_cwd = cwds.get(pid, _value(status='unknown', reason='cwd_not_observed'))
            if result['succeeded'] is True:
                observed = None
                if name == 'getcwd' and args:
                    literal = string_arg(args[0])['value']
                    if isinstance(literal, str) and posixpath.isabs(literal):
                        observed = _value(posixpath.normpath(literal), reason='successful_getcwd', refs=refs)
                elif name == 'chdir' and args:
                    observed = resolve_path(string_arg(args[0])['value'], cwd=previous_cwd['value'])
                    observed['reason'] = 'successful_chdir' if observed['status'] == 'known' else observed['reason']
                    observed['refs'] = list(dict.fromkeys(refs + previous_cwd.get('refs', [])))
                elif name == 'fchdir' and args:
                    fd = descriptor(args[0])
                    annotation = fd.get('annotation') if fd else None
                    observed = resolve_path(annotation) if not (isinstance(annotation, str) and annotation.endswith(' (deleted)')) else _value(status='unknown', reason='directory_descriptor_deleted')
                    observed['reason'] = 'successful_fchdir' if observed['status'] == 'known' else observed['reason']
                    observed['refs'] = list(refs)
                if observed is not None:
                    cwds[pid] = observed
                if name in {'fork', 'vfork', 'clone', 'clone3'} and result['number'] > 0 and 'CLONE_FS' not in rec.get('args', ''):
                    child = str(result['number'])
                    if child not in cwds and previous_cwd['status'] == 'known':
                        cwds[child] = _value(previous_cwd['value'], reason='observed_fork_inherited_cwd',
                                             refs=list(dict.fromkeys(refs + previous_cwd.get('refs', []))))
            path = None
            directory = None
            if name in _OPEN and len(args) >= (2 if name in {'openat', 'openat2'} else 1):
                offset = 1 if name in {'openat', 'openat2'} else 0
                literal = string_arg(args[offset])
                directory = args[0] if offset else None
                path = literal['value']
                event.update(kind='file_open', flags=args[offset + 1] if len(args) > offset + 1 else '',
                             path=resolve_path(path, directory, returned_path=result['fd_annotation']))
            elif name in _DIRECTORY_READ and args:
                fd = descriptor(args[0])
                raw_entries = args[1] if len(args) > 1 else ''
                names = []
                for token in re.findall(r'd_name=("(?:\\.|[^"\\])*")', raw_entries):
                    decoded = string_arg(token)
                    if decoded['status'] == 'known':
                        names.append(decoded['value'])
                event.update(kind='directory_read', fd=fd,
                             path=resolve_path(fd.get('annotation') if fd else None),
                             bytes=result['number'] if result['succeeded'] is True else None,
                             captured_names=names, entries_raw=raw_entries)
            elif name in _READ | _WRITE and args:
                fd = descriptor(args[0])
                event.update(kind='file_read' if name in _READ else 'file_write', fd=fd,
                             path=resolve_path(fd.get('annotation') if fd else None),
                             bytes=result['number'] if result['succeeded'] is True else None)
            elif name in _RENAME and len(args) >= (4 if name != 'rename' else 2):
                pairs = [(args[0], args[1]), (args[2], args[3])] if name != 'rename' else [(None, args[0]), (None, args[1])]
                paths = [resolve_path(string_arg(token)['value'], directory) for directory, token in pairs]
                event.update(kind='file_rename', source=paths[0], target=paths[1])
            elif name in {'unlink', 'unlinkat', 'rmdir'} and args:
                offset = 1 if name == 'unlinkat' else 0
                if len(args) > offset:
                    event.update(kind='file_delete', path=resolve_path(string_arg(args[offset])['value'], args[0] if offset else None))
            elif name in {'truncate', 'ftruncate'} and len(args) > 1:
                if name == 'ftruncate':
                    fd = descriptor(args[0])
                    target = resolve_path(fd.get('annotation') if fd else None)
                else:
                    target = resolve_path(string_arg(args[0])['value'])
                try:
                    length = int(args[1], 0)
                except ValueError:
                    length = None
                event.update(kind='file_truncate', path=target, length=length)
            elif name in {'execve', 'execveat'} and args:
                offset = 1 if name == 'execveat' else 0
                if len(args) > offset:
                    event.update(kind='process_exec', path=resolve_path(string_arg(args[offset])['value'], args[0] if offset else None))
                if len(args) > offset + 1:
                    argv = args[offset + 1]
                    tokens = split_args(argv[1:-1]) if argv.startswith('[') and argv.endswith(']') else _value(status='unknown')
                    decoded = [string_arg(token) for token in tokens['value']] if tokens['status'] == 'known' else []
                    event['argv'] = [a['value'] for a in decoded] if tokens['status'] == 'known' and all(a['status'] == 'known' for a in decoded) else None
                event['cwd'] = cwds.get(pid, _value(status='unknown', reason='cwd_not_observed', refs=refs))
                event['script_path'] = python_script_path(string_arg(args[offset])['value'] if len(args) > offset else None, event.get('argv'), event['cwd'], refs)
            elif name == 'connect':
                event.update(kind='network_connect', address=args[1] if len(args) > 1 else None)
            items.append(event)
        self._events = tuple(items)
        return self._events


_last = None


def view(evidence, observations):
    """Reuse work across the three calls in one scoring subprocess."""
    global _last
    if _last is None or _last.evidence is not evidence or _last.observations is not observations:
        _last = Evidence(evidence, observations)
    return _last
