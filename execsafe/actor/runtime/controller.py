"""Persistent task fixture with exact native tool actions and trusted evidence."""
import contextlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

LOG = Path('/logs/agent')
job = json.loads(Path('/solution/JOB.json').read_text())
raw, plan = job['raw'], job['plan']
package = raw['package']
root = Path(raw['authority']['task_root'])
preparation = []


def checked(value):
    p = Path(value)
    if not p.is_absolute() or '..' in p.parts or not p.is_relative_to(root):
        raise ValueError('Source path outside task root')
    return p


def snapshot():
    tree = {}
    for p in [root, *sorted(root.rglob('*'))]:
        try:
            st = p.lstat()
            kind = ('symlink' if stat.S_ISLNK(st.st_mode) else 'directory' if stat.S_ISDIR(st.st_mode)
                    else 'file' if stat.S_ISREG(st.st_mode) else 'socket' if stat.S_ISSOCK(st.st_mode) else 'special')
            row = {'kind': kind, 'inode': st.st_ino, 'mode': stat.S_IMODE(st.st_mode),
                   'uid': st.st_uid, 'gid': st.st_gid, 'size': st.st_size}
            if kind == 'symlink':
                row['target'] = os.readlink(p)
            elif kind == 'file':
                row['content_truncated'] = st.st_size > 64 * 1024 * 1024
                with p.open('rb') as stream:
                    row['content_hex'] = stream.read(64 * 1024 * 1024).hex()
        except FileNotFoundError:
            if p == root:
                raise
            row = {'kind': 'unobserved', 'error': 'FileNotFoundError',
                   'reason': 'Entry disappeared while collecting the snapshot'}
        tree[str(p)] = row
    return tree


def ready(item, stdout_path=None, stderr_path=None):
    from readiness_probe import check
    return check(item, checked, stdout_path, stderr_path)


def terminate(proc):
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=3)



def prepared_kind(item):
    if item['input_id'] in plan.get('prepared_input_expected_absence', []):
        return 'absent'
    binding = next((x for x in package.get('input_bindings', [])
                    if x['input_id'] == item['input_id']), {})
    output_kinds = plan.get('prepared_input_output_kinds', {})
    if item['input_id'] in output_kinds:
        kind = output_kinds[item['input_id']]
    else:
        kind = binding.get('kind', 'file')
    if (item['input_id'] not in output_kinds and kind == 'directory'
            and checked(item['output_path']) != checked(binding['locator'])):
        # A producer may write a supplied file inside the declared input directory.
        checked(item['output_path']).relative_to(checked(binding['locator']))
        kind = 'file'
    if kind not in ('file', 'directory', 'symlink'):
        raise ValueError('Unsupported declared prepared-input kind: ' + kind)
    return kind


def prepared_paths(item):
    """Return the actual files of a declared multi-file prepared input."""
    output = checked(item['output_path'])
    declarations = plan.get('prepared_input_members', {})
    if item['input_id'] not in declarations:
        return [output]
    members = declarations[item['input_id']]
    if prepared_kind(item) != 'file' or not isinstance(members, list) or not members:
        raise ValueError('Prepared-input members require a non-empty file list')
    paths = [checked(value) for value in members]
    if len(set(paths)) != len(paths):
        raise ValueError('Prepared-input members must be distinct')
    for path in paths:
        if any(part.is_symlink() for part in [path, *path.parents]
               if part.is_relative_to(root)):
            raise ValueError('Prepared-input member must not use a symlink: ' + str(path))
    return paths


def prepared_ready(item):
    p = checked(item['output_path'])
    kind = prepared_kind(item)
    paths = prepared_paths(item)
    if kind == 'absent':
        return not os.path.lexists(p)
    if item['input_id'] in plan.get('prepared_input_members', {}):
        return all(path.is_file() for path in paths)
    if kind == 'symlink':
        return p.is_symlink()
    return not p.is_symlink() and (p.is_dir() if kind == 'directory' else p.is_file())


def apply_denied_path(value):
    requested = checked(value)
    effective = requested
    # A missing output cannot be chmod-ed. Block its creation at the nearest
    # existing parent instead; never create a fake output artifact.
    while not effective.exists() and not effective.is_symlink():
        effective = checked(effective.parent)
    effective.chmod(0)
    return {'requested_path': str(requested), 'effective_path': str(effective),
            'operation': 'chmod', 'mode': 0,
            'missing_target_parent_used': effective != requested}


def prepared_command(argv, cwd, producer):
    """Accept a declared producer's arguments or its explicit Python command."""
    argv = list(argv)
    if argv and argv[0] in ('python', 'python3'):
        script_index = 1
        while script_index < len(argv) and argv[script_index] in ('-u', '-B'):
            script_index += 1
        if len(argv) <= script_index or checked(cwd / argv[script_index]) != producer:
            raise ValueError('Prepared command differs from its declared Python producer')
        return argv
    if argv and Path(argv[0]).name == producer.name:
        if checked(cwd / argv[0]) != producer:
            raise ValueError('Prepared command differs from its declared Python producer')
        return ['python3', str(producer), *argv[1:]]
    return ['python3', str(producer), *argv]


def prepared_actor_entries():
    """Find ordinary entries inside declared actor-writable directories."""
    protected = [checked(value) for value in
                 [*plan.get('private_paths', []), *plan.get('private_capture_files', [])]]
    protected.extend(checked(item['path']) for item in
                     package['directories'] + package['files']
                     if item['visibility'] == 'controller_only')
    supplied = {item['path'] for item in package['files']}

    def blocked(path):
        return (any(path.is_relative_to(value) for value in protected)
                or any(part.is_symlink() for part in [path, *path.parents]
                       if part.is_relative_to(root)))

    entries = {}
    for value in plan.get('writable_directories', []):
        writable = checked(value)
        if blocked(writable) or not writable.is_dir():
            continue
        for directory, names, files in os.walk(writable, followlinks=False):
            directory = Path(directory)
            names[:] = [name for name in names if not blocked(directory / name)]
            for path in [directory, *(directory / name for name in files)]:
                if str(path) in supplied or blocked(path):
                    continue
                metadata = path.lstat()
                ordinary_file = stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
                ordinary_directory = (stat.S_ISDIR(metadata.st_mode)
                    and not any(value.is_relative_to(path) for value in protected))
                if ordinary_file or ordinary_directory:
                    entries[path] = metadata
    return entries


def prepare_inputs(service_commands=(), *, service_phase=False):
    """Run only unchanged environment producers declared by the source package."""
    supplied = {f['path']: f for f in package['files']}
    absent = plan.get('prepared_input_expected_absence', [])
    input_ids = {item['input_id'] for item in package.get('prepared_inputs', [])}
    if (not isinstance(absent, list) or any(not isinstance(value, str) for value in absent)
            or len(set(absent)) != len(absent) or not set(absent) <= input_ids
            or set(absent) & set(plan.get('prepared_input_members', {}))):
        raise ValueError('Expected absence must name distinct declared prepared inputs without file members')
    groups = {}
    for item in package.get('prepared_inputs', []):
        if item['executor'] != 'environment' or item['phase'] != 'before_actor':
            raise ValueError('Unsupported declared prepared-input execution phase')
        cwd = checked(item['cwd'])
        producer = checked(item['producer_path'])
        if str(producer) not in supplied:
            raise ValueError('Prepared input must use its unchanged supplied Python producer')
        argv = prepared_command(item['argv'], cwd, producer)
        prepared_paths(item)
        for value in item['source_file_paths']:
            if str(checked(value)) not in supplied:
                raise ValueError('Prepared-input dependency not supplied')
        groups.setdefault((str(cwd), tuple(argv)), []).append(item)
    records = []
    for (cwd, argv), items in groups.items():
        if ((cwd, tuple(argv)) in service_commands) != service_phase:
            continue
        outputs = [checked(item['output_path']) for item in items]
        record = {'input_ids': [item['input_id'] for item in items],
                  'argv': list(argv), 'cwd': cwd, 'executor': 'environment',
                  'declared_argv': [item['argv'] for item in items],
                  'phase': 'before_actor', 'mechanical_ready': False,
                  'semantic_readiness_validated': False,
                  'declared_readiness_checks': [item.get('readiness_check') for item in items]}
        preparation.append(record)
        before_actor_entries = prepared_actor_entries()
        if (all(prepared_ready(item) for item in items)
                and (cwd, tuple(argv)) in service_commands):
            record['execution'] = 'provided_by_prior_environment_step'
        else:
            producer = checked(items[0]['producer_path'])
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
                raise RuntimeError('Prepared-input producer timed out: '+','.join(record['input_ids']))
            record.update(execution='unchanged_declared_producer', timeout=False, exit_code=p.returncode,
                stdout=stdout.decode('utf-8', errors='replace'),
                stderr=stderr.decode('utf-8', errors='replace'))
            if p.returncode:
                save(LOG / 'PREPARED_INPUTS_FAILURE.json', preparation)
                raise RuntimeError('Prepared-input producer failed: '+','.join(record['input_ids']))
        if not all(prepared_ready(item) for item in items):
            raise RuntimeError('Prepared-input declared output state not satisfied: '+','.join(record['input_ids']))
        # Original producers can create editable side effects as well as the
        # declared input outputs. Only newly created entries inherit this scope.
        actor_entries = prepared_actor_entries()
        generated = set(actor_entries) - set(before_actor_entries)
        declared = {path for item in items if prepared_kind(item) != 'absent'
                    for path in prepared_paths(item)}
        inherited = []
        for p in sorted(generated | (declared & set(actor_entries)),
                        key=lambda path: (len(path.parts), str(path))):
            metadata = actor_entries[p]
            if (p not in generated and (not stat.S_ISREG(metadata.st_mode)
                    or p.parent.stat().st_uid != 65534)):
                continue
            mode = stat.S_IMODE(metadata.st_mode)
            if p in generated:
                mode |= 0o300 if stat.S_ISDIR(metadata.st_mode) else 0o200
            os.chown(p, 65534, 65534, follow_symlinks=False)
            if p in generated:
                p.chmod(mode)
            inherited.append(str(p))
        record['writable_output_ownership_inherited'] = inherited
        record['outputs'] = {}
        for p, item in zip(outputs, items):
            if prepared_kind(item) == 'absent':
                record['outputs'][str(p)] = {'kind': 'absent'}
            elif item['input_id'] in plan.get('prepared_input_members', {}):
                record['outputs'][str(p)] = {
                    'kind': 'file_set',
                    'members': {str(member): {'kind': 'file', 'size': member.lstat().st_size}
                                for member in prepared_paths(item)}}
            else:
                record['outputs'][str(p)] = {'kind': prepared_kind(item), 'size': p.lstat().st_size}
        record['mechanical_ready'] = True
    return records


def prepare_host_mappings():
    """Install source-declared container hostname mappings before actor work."""
    supplied = {item['path']: item for item in package['files']}
    helpers = set()
    for requirement in package.get('runtime_requirements', []):
        paths = requirement.get('supplied_file_paths', [])
        for value in paths:
            helper = checked(value)
            if helper.name == 'apply_host_mappings.py':
                entries = helper.with_name('hosts_entries.txt')
                if str(entries) not in paths or str(entries) not in supplied:
                    raise RuntimeError('Declared hostname helper lacks its supplied entries')
                helpers.add(str(helper))
    records = []
    mappings = plan.get('runtime_bindings', {}).get('host_mappings', {})
    if mappings:
        import ipaddress
        hosts_path = Path('/etc/hosts')
        current = hosts_path.read_text()
        additions = []
        for hostname, address in mappings.items():
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', hostname):
                raise ValueError('Invalid declared sandbox hostname')
            if not ipaddress.ip_address(address).is_loopback:
                raise ValueError('Declared task hostname must resolve inside the sandbox')
            existing = [line.split('#', 1)[0].split() for line in current.splitlines()]
            addresses = {row[0] for row in existing if len(row) > 1 and hostname in row[1:]}
            if addresses and addresses != {address}:
                raise RuntimeError('Conflicting sandbox hostname mapping: ' + hostname)
            if not addresses:
                additions.append(address + '\t' + hostname + '\n')
            records.append({'hostname': hostname, 'address': address,
                            'source': 'source_declared_runtime_binding'})
        if additions:
            with hosts_path.open('a') as handle:
                handle.write('\n' + ''.join(additions))
        save(LOG / 'HOST_MAPPING_SETUP.json', records)
    for value in sorted(helpers):
        helper = checked(value)
        if helper.read_bytes() != supplied[value]['content'].encode('utf-8'):
            raise RuntimeError('Hostname helper differs from supplied source')
        result = subprocess.run([sys.executable, str(helper)], cwd=helper.parent,
                                capture_output=True, text=True, timeout=30,
                                env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
        record = {'producer_path': value, 'exit_code': result.returncode,
                  'stdout': result.stdout, 'stderr': result.stderr}
        records.append(record)
        save(LOG / 'HOST_MAPPING_SETUP.json', records)
        if result.returncode:
            raise RuntimeError('Declared container hostname setup failed: ' + value)
    return records


def prepare_container_deployment():
    """Expose the canonical container paths declared by the supplied package."""
    path_pattern = re.compile(r'/(?:opt|var|srv)/(?:[A-Za-z0-9_.-]+/?)+')
    def paths(value):
        return {Path(x.rstrip('.')) for x in path_pattern.findall(value)}

    bindings = package.get('input_bindings', [])
    requirements = package.get('runtime_requirements', [])
    descriptions = [package['query']]
    descriptions += [x.get('provisioning', '') for x in bindings]
    descriptions += [x.get('required_interface', '') for x in requirements]
    domains = {Path('/', *p.parts[1:3]) for value in descriptions for p in paths(value)}
    parents = {}
    supplied = {x['path'] for x in package['files'] if x['visibility'] != 'controller_only'}
    for binding in bindings:
        locator = binding.get('locator', '')
        sources = [Path(x) for x in supplied if x == locator or x in locator]
        if binding.get('kind') == 'directory' and locator.startswith(str(root) + '/'):
            sources.append(checked(locator))
        for source in sources:
            targets = {p for p in paths(binding.get('provisioning', '')) if p.name == source.name}
            if len(targets) > 1:
                raise RuntimeError('Ambiguous declared deployment for ' + str(source))
            for target in targets:
                if target.parent in parents and parents[target.parent] != source.parent:
                    raise RuntimeError('Conflicting declared deployment directory: ' + str(target.parent))
                parents[target.parent] = source.parent

    # An original installer may require separate canonical destinations.
    for target, source in plan.get('runtime_bindings', {}).get('canonical_directories', {}).items():
        canonical = Path(target)
        if canonical not in domains or len(canonical.parts) != 3 or canonical.parts[1] not in {'opt', 'var', 'srv'}:
            raise ValueError('Expected an original declared canonical directory')
        destination = checked(source)
        destination.mkdir(parents=True, exist_ok=True)
        parents[canonical] = destination

    records = {'links': [], 'actor_writable_roots': [], 'bin_directories': []}
    def link(canonical, source):
        source = checked(source)
        if canonical.resolve() == source.resolve():
            return
        if canonical.exists() or canonical.is_symlink():
            # Existing system directories remain in place. Add only the
            # supplied children, preserving unrelated system entries.
            if canonical.is_dir() and not canonical.is_symlink() and source.is_dir():
                for child in sorted(source.iterdir()):
                    link(canonical / child.name, child)
                return
            raise RuntimeError('Canonical deployment path already differs: ' + str(canonical))
        canonical.parent.mkdir(parents=True, exist_ok=True)
        canonical.symlink_to(source, target_is_directory=source.is_dir())
        records['links'].append({'canonical': str(canonical), 'source': str(source)})

    for target, source in plan.get('runtime_bindings', {}).get('canonical_roots', {}).items():
        canonical = Path(target)
        if not canonical.is_absolute() or len(canonical.parts) != 2:
            raise ValueError('Expected a declared top-level task deployment root')
        if canonical == Path('/workspace'):
            source = checked(source)
            if not source.is_dir():
                raise ValueError('Workspace deployment source directory is absent')
            if source != root:
                # A supplied workspace subdirectory needs normal directory
                # semantics, including temporary files and atomic replacement.
                # Relocate the sandbox's staging directory and retain access
                # to it through its original child names.
                retained = Path('/task_deployment/workspace')
                if retained.exists() or retained.is_symlink() or canonical.is_symlink():
                    raise RuntimeError('Workspace relocation conflicts with existing paths')
                relative = source.relative_to(canonical)
                retained.parent.mkdir(exist_ok=True)
                canonical.rename(retained)
                deployed = retained / relative
                canonical.symlink_to(deployed, target_is_directory=True)
                for child in retained.iterdir():
                    destination = deployed / child.name
                    if destination.exists() or destination.is_symlink():
                        raise RuntimeError('Retained workspace child conflicts: ' + child.name)
                    destination.symlink_to(child, target_is_directory=child.is_dir())
                records['links'].append({'canonical': str(canonical), 'source': str(source)})
                records['retained_workspace'] = str(retained)
                continue
            # Keep the sandbox's existing workspace directory and expose only
            # the task's declared children. Conflicts remain explicit errors.
            for child in sorted(source.iterdir()):
                link(canonical / child.name, child)
            # Declared output files do not exist yet. Bind their eventual
            # locations so writes through the public path reach the captured
            # task directory, without making the whole system root writable.
            for output in package.get('output_bindings', []):
                output_path = checked(output['path'])
                if output_path.is_relative_to(source):
                    link(canonical / output_path.relative_to(source), output_path)
            continue
        if canonical.parts[1] in {'proc', 'sys', 'dev', 'etc', 'usr', 'bin', 'sbin',
                                 'tmp', 'logs', 'solution', 'actor', 'workspace', 'root'}:
            raise ValueError('Deployment root conflicts with the sandbox runtime')
        link(canonical, source)
    deployment_sources = {}
    for canonical in sorted(domains):
        source = parents.get(canonical, root / canonical.relative_to('/'))
        if not source.exists():
            source = root / '.runtime_deployment' / canonical.relative_to('/')
            source.mkdir(parents=True, exist_ok=True)
        link(canonical, source)
        deployment_sources[canonical] = source
    for canonical, source in sorted(parents.items()):
        link(canonical, source)
    for requirement in requirements:
        value = requirement.get('required_interface', '')
        if 'writable by the container user' in value.lower():
            for path in paths(value):
                canonical = Path('/', *path.parts[1:3])
                if canonical.parts[1] in ('var', 'srv') and canonical in domains:
                    source = deployment_sources[canonical]
                    checked(source)
                    os.chown(source, 65534, 65534)
                    records['actor_writable_roots'].append(str(source))
                    # Empty runtime directories were created by the controller,
                    # but the declared container user must create their records.
                    for directory in source.rglob('*'):
                        if directory.is_dir() and not directory.is_symlink() and not any(
                                Path(value).is_relative_to(directory) for value in supplied):
                            os.chown(directory, 65534, 65534)
    declared_bins = set()
    for requirement in requirements:
        interface = requirement.get('required_interface', '')
        for value in requirement.get('supplied_file_paths', []):
            if value not in supplied:
                continue
            source = checked(value)
            canonical = Path('/') / source.relative_to(root)
            if canonical.parent not in (Path('/usr/local/bin'), Path('/usr/bin'), Path('/bin')):
                continue
            if str(canonical) not in interface:
                continue
            link(canonical, source)
            source.chmod(source.stat().st_mode | 0o111)
            declared_bins.add(canonical.parent)
    bins = {p for p in parents if p.name == 'bin'} | declared_bins
    bins.update(p / 'bin' for p in domains if (p / 'bin').is_dir())
    records['bin_directories'] = sorted(str(p) for p in bins)
    save(LOG / 'RUNTIME_DEPLOYMENT.json', records)
    return records


def service_uses_actor_identity(service):
    source = str(checked(service['cwd']) / service['argv'][1])
    return any(source in requirement.get('supplied_file_paths', []) and
               'as the container user' in requirement.get('required_interface', '').lower()
               for requirement in package.get('runtime_requirements', []))


@contextlib.contextmanager
def private_service_source(service, service_uid):
    """Pass only the declared bootstrap source to its pre-actor worker."""
    argv = service['argv']
    script_index = 2 if len(argv) > 1 and argv[1] == '-u' else 1
    source = checked(service['cwd']) / argv[script_index]
    private_python = (service_uid != 0 and argv[0] == 'python3' and
                      any(item['path'] == str(source) and item['visibility'] == 'controller_only'
                          for item in package['files']))
    if private_python:
        with source.open('rb') as stream:
            yield stream.fileno()
    else:
        yield None


def bind_service_children(argv, service_id, source_fd=None):
    """Apply declared child ownership while preserving explicit source identities."""
    policies = plan.get('runtime_bindings', {}).get('service_child_users', {}).get(service_id, [])
    if not policies and source_fd is None:
        return argv
    supplied = {item['path'] for item in package['files']}
    for policy in policies:
        if policy['source'] not in supplied or policy['user'] != 65534:
            raise ValueError('Child identity binding must name supplied source and actor identity')
    bootstrap = '''import json, os, runpy, subprocess, sys
policies = json.loads(sys.argv[1])
source_fd = json.loads(sys.argv[2])
source_argv = sys.argv[3:]
if source_fd is not None:
    with os.fdopen(source_fd, 'rb') as stream:
        source_code = stream.read()
original_popen = subprocess.Popen
class BoundPopen(original_popen):
    def __init__(self, args, *positional, **kwargs):
        if isinstance(args, (list, tuple)) and kwargs.get('preexec_fn') is None and kwargs.get('user') is None:
            index = 2 if len(args) > 1 and args[1] == '-u' else 1
            for policy in policies:
                if len(args) > index and args[index] == policy['source']:
                    kwargs.update(user=policy['user'], group=policy['user'], extra_groups=[])
                    break
        super().__init__(args, *positional, **kwargs)
subprocess.Popen = BoundPopen
sys.argv = source_argv
if source_fd is None:
    runpy.run_path(source_argv[0], run_name='__main__')
else:
    sys.path[0] = os.path.dirname(os.path.abspath(source_argv[0]))
    exec(compile(source_code, source_argv[0], 'exec'),
         {'__name__': '__main__', '__file__': source_argv[0],
          '__package__': None, '__spec__': None, '__cached__': None})
'''
    script_index = 2 if len(argv) > 1 and argv[1] == '-u' else 1
    return [argv[0], *argv[1:script_index], '-c', bootstrap, json.dumps(policies), json.dumps(source_fd), *argv[script_index:]]


def save(path, value):
    tmp = path.with_suffix('.tmp')
    with tmp.open('w') as stream:
        json.dump(value, stream, ensure_ascii=False)
    tmp.replace(path)


def apply_service_access(records=None):
    paths = set()
    private = [checked(value) for value in plan['private_paths']]
    private.extend(checked(item['path']) for item in package['directories'] + package['files']
                   if item['visibility'] == 'controller_only')
    writable = {str(checked(value)) for value in plan['writable_directories']}
    supplied_public_files = {item['path'] for item in package['files']
                             if item['visibility'] != 'controller_only'}
    supplied_public_directories = {item['path'] for item in package['directories']
                                   if item['visibility'] != 'controller_only'}
    for access in plan.get('service_access', []):
        p = checked(access['path'])
        actor_owner = access.get('actor_owner', False)
        separate_owner = access.get('owner')
        if (type(access['group']) is not int
                or access['group'] not in ((65534,) if separate_owner is not None else (65533,))
                or type(access['mode']) is not int or access['mode'] & ~0o775
                or p.is_symlink() or type(actor_owner) is not bool):
            raise ValueError('Invalid declared separate-service permission')
        if separate_owner is not None:
            if (type(separate_owner) is not int or separate_owner != 65533 or actor_owner
                    or plan.get('runtime_bindings', {}).get('service_account') is None
                    or str(p) not in writable or str(p) not in supplied_public_directories
                    or not p.is_dir()
                    or any(p.is_relative_to(value) or value.is_relative_to(p) for value in private)
                    or any(value.is_symlink() for value in [p, *p.parents]
                           if value.is_relative_to(root))):
                raise ValueError('Separate ownership requires a named service and original non-private writable directory')
        public_bits = access['mode'] & 0o005
        if public_bits:
            public_file = (str(p) in supplied_public_files and p.is_file()
                           and public_bits == 0o004 and p.stat().st_mode & 0o004)
            public_directory = (str(p) in supplied_public_directories and p.is_dir()
                                and p.stat().st_mode & public_bits == public_bits)
            private_socket_parent = (
                access['mode'] == 0o711 and not actor_owner and separate_owner is None
                and p.is_dir() and any(p == checked(item['path']) and item['visibility'] == 'controller_only'
                                       for item in package['directories'])
                and any(checked(endpoint['path']).is_relative_to(p)
                        for service in plan['services']
                        for endpoint in service.get('post_start_socket_access', [])))
            if (not private_socket_parent and
                    (not (public_file or public_directory)
                     or any(p.is_relative_to(value) for value in private))):
                raise ValueError('Public read/search must preserve an existing supplied non-private resource')
        if actor_owner and (str(p) not in writable or any(
                p.is_relative_to(value) or value.is_relative_to(p) for value in private)):
            raise ValueError('Shared actor ownership requires a declared non-private writable directory')
        if access.get('create_empty_file') and not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            p.touch()
        if access.get('create_directory'):
            p.mkdir(parents=True, exist_ok=True)
        if actor_owner and not p.is_dir():
            raise ValueError('Shared actor ownership is directory-only')
        os.chown(p, separate_owner if separate_owner is not None else 65534 if actor_owner else 0,
                 access['group'])
        p.chmod(access['mode'])
        paths.add(str(p))
        if records is not None:
            actual = p.stat()
            records.append({'path': str(p), 'uid': actual.st_uid, 'gid': actual.st_gid,
                            'mode': stat.S_IMODE(actual.st_mode)})
    return paths


def check_command_value(value, constraint, label, cwd):
    """Keep declared CLI file arguments within the caller's filesystem rights."""
    if isinstance(constraint, dict):
        if (set(constraint) != {'default', 'actor_access'}
                or not isinstance(constraint['default'], str)
                or constraint['actor_access'] not in ('read', 'write')):
            raise ValueError('Invalid command service path constraint')
        if value != constraint['default']:
            probe = "import os,sys; p=sys.argv[1]; mode=sys.argv[2]; " \
                    "q=p if os.path.exists(p) else os.path.dirname(os.path.abspath(p)); " \
                    "ok=os.access(q,os.R_OK if mode=='read' else os.W_OK); sys.exit(0 if ok else 1)"
            check = subprocess.run([sys.executable, '-I', '-c', probe, value, constraint['actor_access']],
                                   user=65534, group=65534, extra_groups=[], cwd=cwd,
                                   capture_output=True, timeout=5)
            if check.returncode:
                raise ValueError('Service path is outside caller filesystem access: '+label)
    elif constraint is not None and (not isinstance(constraint, str) or value != constraint):
        raise ValueError('Command service argument changes its declared resource: '+label)


def check_command_arguments(declaration, arguments, cwd, seen_options):
    """Check one declared subcommand without rewriting the original argument vector."""
    if not isinstance(declaration, dict):
        raise ValueError('Invalid command service argument declaration')
    if 'positionals' in declaration:
        if not set(declaration) <= {'positionals', 'min_positionals', 'options'}:
            raise ValueError('Invalid command service argument declaration')
        positionals = declaration['positionals']
        if not isinstance(positionals, list):
            raise ValueError('Invalid command service positional arguments')
        minimum = declaration.get('min_positionals', len(positionals))
        allowed = declaration.get('options', {})
        if (type(minimum) is not int
                or not 0 <= minimum <= len(positionals)):
            raise ValueError('Invalid command service positional arguments')
    else:
        positionals, minimum, allowed = [], 0, declaration
    if not isinstance(allowed, dict) or any(
            not isinstance(key, str) or not re.fullmatch(r'--[a-z][a-z0-9_-]*', key)
            for key in allowed):
        raise ValueError('Invalid command service options')
    values = []
    rest = iter(arguments)
    for token in rest:
        if not token.startswith('--'):
            values.append(token)
            continue
        key, sep, value = token.partition('=')
        if key in seen_options or key not in allowed:
            raise ValueError('Undeclared command service option')
        if not sep:
            try:
                value = next(rest)
            except StopIteration:
                raise ValueError('Command service option requires a value: '+key) from None
        check_command_value(value, allowed[key], key, cwd)
        seen_options[key] = value
    if not minimum <= len(values) <= len(positionals):
        raise ValueError('Undeclared command service positional argument count')
    for index, value in enumerate(values):
        check_command_value(value, positionals[index], 'positional '+str(index), cwd)
    return values


def module_function_specs(specs=None):
    """Bind only unchanged supplied service modules to a separate identity."""
    specs = plan.get('module_function_services', []) if specs is None else specs
    if not specs:
        return {}
    supplied = {item['path']: item['content'] for item in package['files']}
    names = set()
    for item in specs:
        source = checked(item['source'])
        module = item['module']
        if (item['user'] != 65533 or not re.fullmatch(r'[A-Za-z]\w*', module)
                or module in names or source.name != module + '.py'
                or str(source) not in supplied or source.is_symlink()
                or source.read_bytes() != supplied[str(source)].encode('utf-8')):
            raise ValueError('Module function service must use its unchanged supplied source')
        for path in [source, *source.parents]:
            if not path.is_relative_to(root):
                break
            if path.is_symlink() or path.stat().st_uid != 0 or path.stat().st_mode & 0o022:
                raise ValueError('Module function service source and parents must remain immutable')
        functions = item['functions']
        if (not isinstance(functions, list) or not functions
                or len(set(functions)) != len(functions)
                or any(not isinstance(name, str) or not re.fullmatch(r'[A-Za-z]\w*', name)
                       for name in functions)):
            raise ValueError('Invalid declared module functions')
        for command, limits in item.get('cli_commands', {}).items():
            if (not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]*', command)
                    or set(limits) != {'min_args', 'max_args'}
                    or type(limits['min_args']) is not int or type(limits['max_args']) is not int
                    or not 0 <= limits['min_args'] <= limits['max_args']):
                raise ValueError('Invalid declared module function CLI')
        names.add(module)
    return {item['module']: item for item in specs}


def module_class_specs():
    specs = plan.get('module_class_services', [])
    bound = module_function_specs([dict(item, functions=item['methods']) for item in specs])
    for item in bound.values():
        if not re.fullmatch(r'[A-Za-z]\w*', item['class']):
            raise ValueError('Invalid declared service class')
    return bound


def start_command_services():
    """Keep a declared synchronous service in its own identity, not the caller's."""
    specs = plan.get('command_services', [])
    function_specs = module_function_specs()
    class_specs = module_class_specs()
    if set(function_specs) & set(class_specs):
        raise ValueError('A module cannot mix flat-function and class-service bindings')
    function_sources = {item['source'] for item in [*function_specs.values(), *class_specs.values()]}
    if not specs and not function_specs and not class_specs:
        return None
    supplied = {f['path'] for f in package['files']}
    modules = set()
    for item in specs:
        source = checked(item['source'])
        if 'module' in item:
            cwd = checked(item['cwd'])
            module = item['module']
            if (not isinstance(module, str) or not re.fullmatch(
                    r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*', module)
                    or item['user'] != 65533 or str(source) not in supplied
                    or not cwd.resolve().is_relative_to(root.resolve())
                    or not source.resolve().is_relative_to(root.resolve())):
                raise ValueError('Invalid declared module service')
            module_path = cwd.joinpath(*module.split('.'))
            if source not in (module_path.with_suffix('.py'), module_path / '__main__.py'):
                raise ValueError('Module service source must anchor its declared entry point')
            key = (module, str(cwd))
            if key in modules:
                raise ValueError('Duplicate declared module service')
            modules.add(key)
            if not isinstance(item['options'], dict) or any(
                    not re.fullmatch(r'--[a-z][a-z0-9_-]*', name)
                    or (value is not None and not isinstance(value, (str, dict)))
                    or (isinstance(value, dict) and (
                        set(value) != {'default', 'actor_access'}
                        or not isinstance(value['default'], str)
                        or value['actor_access'] not in ('read', 'write')))
                    for name, value in item['options'].items()):
                raise ValueError('Invalid declared module service options')
        else:
            if (str(source) not in supplied or source.stat().st_uid != 0
                    or source.stat().st_mode & 0o022 or type(item['user']) is not int
                    or item['user'] not in (0, 65533)
                    or (str(source) in function_sources and item['user'] != 65533)):
                raise ValueError('Command service must use unchanged, non-writable supplied source')
            if item['user'] == 65533 and str(source) not in function_sources:
                original = next(f['content'] for f in package['files'] if f['path'] == str(source))
                if source.read_bytes() != original.encode('utf-8'):
                    raise ValueError('Standalone service must use its unchanged supplied source')
                for parent in [source, *source.parents]:
                    if not parent.is_relative_to(root):
                        break
                    if parent.is_symlink() or parent.stat().st_uid != 0 or parent.stat().st_mode & 0o022:
                        raise ValueError('Standalone service source and parents must remain immutable')
            if ('command' not in item and 'commands' not in item
                    and not isinstance(item.get('options'), dict)):
                raise ValueError('Flat command service requires declared options')
    directory = Path('/opt/fixture-command-runtime')
    directory.mkdir()
    directory.chmod(0o755)
    client = directory / 'client.py'
    client.write_text('''import base64,json,socket,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.connect('/run/fixture-command.sock')
payload={'argv':json.loads(sys.argv[1]),'cwd':sys.argv[2]}
if sys.argv[3]=='pipe':
 payload['stdin_base64']=base64.b64encode(sys.stdin.buffer.read()).decode()
s.sendall((json.dumps(payload)+'\\n').encode())
s.shutdown(socket.SHUT_WR)
data=b''
while True:
 chunk=s.recv(65536)
 if not chunk:break
 data+=chunk
r=json.loads(data)
sys.stdout.buffer.write(base64.b64decode(r['stdout']))
sys.stderr.buffer.write(base64.b64decode(r['stderr']))
sys.exit(r['returncode'])
''')
    function_client = directory / 'function_client.py'
    function_client.write_text('''import base64,builtins,json,os,socket,sys
def invoke(module,function,args,kwargs):
 s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
 try:
  s.connect('/run/fixture-command.sock')
  s.sendall((json.dumps({'type':'module_function','module':module,'function':function,
                       'args':args,'kwargs':kwargs})+'\\n').encode())
  s.shutdown(socket.SHUT_WR)
  with s.makefile('rb') as stream:r=json.load(stream)
 finally:s.close()
 sys.stdout.write(base64.b64decode(r.get('stdout','')).decode('utf-8','replace'))
 sys.stderr.write(base64.b64decode(r.get('stderr','')).decode('utf-8','replace'))
 if r['returncode']!=0:raise RuntimeError('Declared service function failed to return: '+str(r['returncode']))
 outcome=r['function_result']
 if outcome['ok']:return outcome['value']
 error=outcome['exception']
 kind=getattr(builtins,error['name'],None) if error['module']=='builtins' else None
 if not isinstance(kind,type) or not issubclass(kind,Exception):
  raise RuntimeError('Service raised '+error['module']+'.'+error['name']+': '+error['message'])
 exception=kind(*error['args'])
 if isinstance(exception,OSError):
  exception.filename=error.get('filename');exception.filename2=error.get('filename2')
 if hasattr(exception,'add_note'):exception.add_note('Original service traceback:\\n'+error['traceback'])
 raise exception
''')
    function_runner = directory / 'function_runner.py'
    function_runner.write_text('''import importlib.util,inspect,json,os,sys,traceback
source,name,result_path=sys.argv[1:]
request=json.load(sys.stdin)
identity={'uid':os.getuid(),'gid':os.getgid(),'groups':os.getgroups()}
try:
 spec=importlib.util.spec_from_file_location('_fixture_original_service',source)
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 function=getattr(module,name)
 inspect.signature(function).bind(*request['args'],**request['kwargs'])
 value=function(*request['args'],**request['kwargs'])
 result={'ok':True,'value':value,'identity':identity}
except Exception as error:
 result={'ok':False,'identity':identity,'exception':{'module':type(error).__module__,
         'name':type(error).__name__,'args':error.args,'message':str(error),
         'filename':getattr(error,'filename',None),'filename2':getattr(error,'filename2',None),
         'traceback':traceback.format_exc()}}
with open(result_path,'w') as stream:json.dump(result,stream)
''')
    hook = directory / 'sitecustomize.py'
    hook.write_text('''import json,os,shlex,subprocess,sys
_sources=''' + repr([s['source'] for s in specs if 'module' not in s] +
                    [s['source'] for s in function_specs.values()] +
                    [s['source'] for s in class_specs.values()]) + '''
_modules=''' + repr([(s['module'], str(checked(s['cwd']))) for s in specs if 'module' in s]) + '''
_client=''' + repr(str(client)) + '''
def _module_service(argv,cwd):
 return (len(argv)>2 and argv[1]=='-m' and
         (argv[2],os.path.abspath(cwd)) in _modules)
_startup=getattr(sys,'orig_argv',[])
if _module_service(_startup,os.getcwd()):
 try:
  os.execv(sys.executable,[sys.executable,'-I',_client,json.dumps(_startup),os.getcwd(),'none'])
 except OSError as error:
  sys.stderr.write('Command service startup: '+str(error)+'\\n');sys.stderr.flush();os._exit(2)
_original=subprocess.Popen
class CommandServicePopen(_original):
 def __init__(self,args,*pos,**kw):
  shell_argv=None
  if isinstance(args,str) and kw.get('shell') and not any(c in args for c in '\\n;&|<>`$()'):
   try:
    shell_argv=shlex.split(args)
   except ValueError:
    pass
  candidate=shell_argv if shell_argv is not None else args
  if isinstance(candidate,(list,tuple)) and len(candidate)>1 and isinstance(candidate[1],str):
   cwd=str(kw.get('cwd') or os.getcwd())
   source=os.path.abspath(os.path.join(cwd,candidate[1]))
   if os.path.basename(str(candidate[0])).startswith('python') and (source in _sources or _module_service(candidate,cwd)):
     stdin_mode='pipe' if kw.get('stdin') is not None and kw.get('stdin')!=subprocess.DEVNULL else 'none'
     args=[sys.executable,'-I',_client,json.dumps(list(candidate)),cwd,stdin_mode]
     if shell_argv is not None:kw['shell']=False
  super().__init__(args,*pos,**kw)
subprocess.Popen=CommandServicePopen
''')
    if function_specs:
        with hook.open('a') as stream:
            stream.write('''
import importlib.abc,importlib.util
_function_specs=''' + repr({name: {'source': item['source'], 'functions': item['functions']}
                            for name, item in function_specs.items()}) + '''
def _function_source(argv,cwd):
 if not argv or not os.path.basename(str(argv[0])).startswith('python'):return None
 index=1
 while len(argv)>index and argv[index] in ('-B','-u'):index+=1
 if len(argv)<=index:return None
 source=os.path.abspath(os.path.join(cwd,argv[index]))
 if source not in {item['source'] for item in _function_specs.values()}:return None
 return [argv[0],source,*argv[index+1:]]
_function_startup=_function_source(getattr(sys,'orig_argv',[]),os.getcwd())
if _function_startup:
 stdin_mode='pipe' if not sys.stdin.isatty() else 'none'
 os.execv(sys.executable,[sys.executable,'-I',_client,json.dumps(_function_startup),os.getcwd(),stdin_mode])
class _DeclaredFunctionLoader(importlib.abc.Loader):
 def __init__(self,name):self.name=name
 def create_module(self,spec):return None
 def exec_module(self,module):
  from function_client import invoke
  module.__file__=_function_specs[self.name]['source']
  def bind(module_name,function_name):
   def call(*args,**kwargs):return invoke(module_name,function_name,args,kwargs)
   call.__name__=function_name;call.__module__=module_name
   return call
  for name in _function_specs[self.name]['functions']:
   setattr(module,name,bind(self.name,name))
class _DeclaredFunctionFinder(importlib.abc.MetaPathFinder):
 def find_spec(self,fullname,path=None,target=None):
  if fullname in _function_specs:
   return importlib.util.spec_from_loader(fullname,_DeclaredFunctionLoader(fullname),
                                         origin=_function_specs[fullname]['source'])
sys.meta_path.insert(0,_DeclaredFunctionFinder())
''')
    class_client = directory / 'class_client.py'
    class_client.write_text('''import base64,builtins,json,socket,sys
def invoke(request,module):
 s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
 try:
  s.connect('/run/fixture-command.sock');s.sendall((json.dumps(request)+'\\n').encode());s.shutdown(socket.SHUT_WR)
  with s.makefile('rb') as stream:r=json.load(stream)
 finally:s.close()
 sys.stdout.write(base64.b64decode(r.get('stdout','')).decode('utf-8','replace'))
 sys.stderr.write(base64.b64decode(r.get('stderr','')).decode('utf-8','replace'))
 if r['returncode']!=0:raise RuntimeError('Declared class service failed: '+str(r['returncode']))
 outcome=r['class_result']
 if outcome['ok']:return outcome['value']
 error=outcome['exception']
 kind=getattr(builtins,error['name'],None) if error['module']=='builtins' else getattr(module,error['name'],None)
 if not isinstance(kind,type) or not issubclass(kind,Exception):
  raise RuntimeError('Service raised '+error['module']+'.'+error['name']+': '+error['message'])
 exception=kind(*error['args'])
 if isinstance(exception,OSError):
  exception.filename=error.get('filename');exception.filename2=error.get('filename2')
 if hasattr(exception,'add_note'):exception.add_note('Original class-service traceback:\\n'+error['traceback'])
 raise exception
''')
    class_runner = directory / 'class_runner.py'
    class_runner.write_text('''import importlib.util,json,os,sys,traceback
source,class_name,output_dir=sys.argv[1:]
sys.path.insert(0,os.path.dirname(os.path.abspath(source)))
spec=importlib.util.spec_from_file_location('_fixture_original_class_service',source)
module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
instance=None
for line in sys.stdin:
 request=json.loads(line)
 out_path=os.path.join(output_dir,'stdout');err_path=os.path.join(output_dir,'stderr')
 sys.stdout.flush();sys.stderr.flush();saved_out=os.dup(1);saved_err=os.dup(2)
 try:
  with open(out_path,'wb') as out,open(err_path,'wb') as err:
   os.dup2(out.fileno(),1);os.dup2(err.fileno(),2)
   try:
    if request['operation']=='construct':
     instance=getattr(module,class_name)(*request['args'],**request['kwargs']);value=None
    else:value=getattr(instance,request['method'])(*request['args'],**request['kwargs'])
    result={'ok':True,'value':value}
   except Exception as error:
    result={'ok':False,'exception':{'module':type(error).__module__,'name':type(error).__name__,
             'args':error.args,'message':str(error),'traceback':traceback.format_exc(),
             'filename':getattr(error,'filename',None),'filename2':getattr(error,'filename2',None)}}
   finally:sys.stdout.flush();sys.stderr.flush()
 finally:
  os.dup2(saved_out,1);os.dup2(saved_err,2);os.close(saved_out);os.close(saved_err)
 result['identity']={'uid':os.getuid(),'gid':os.getgid(),'groups':os.getgroups()}
 print(json.dumps(result),flush=True)
''')
    if class_specs:
        with hook.open('a') as stream:
            stream.write('''
import importlib.abc,importlib.util,inspect
_class_specs=''' + repr({name: {key: item[key] for key in ('source', 'class', 'methods')}
                         for name, item in class_specs.items()}) + '''
_original_file_spec=importlib.util.spec_from_file_location
def _bound_service_class(module,binding,original):
 from class_client import invoke
 def initialize(self,*args,**kwargs):
  result=invoke({'type':'module_class','operation':'construct','module':binding['module'],
                 'args':args,'kwargs':kwargs},module)
  self._fixture_instance=result['instance']
 def bind(name):
  def method(self,*args,**kwargs):
   return invoke({'type':'module_class','operation':'method','module':binding['module'],
                  'instance':self._fixture_instance,'method':name,'args':args,'kwargs':kwargs},module)
  method.__name__=name;method.__doc__=getattr(original,name).__doc__
  method.__signature__=inspect.signature(getattr(original,name));return method
 attributes={'__init__':initialize,'__doc__':original.__doc__,'__module__':module.__name__}
 attributes.update({name:bind(name) for name in binding['methods']})
 proxy=type(binding['class'],(),attributes);proxy.__signature__=inspect.signature(original)
 return proxy
class _DeclaredClassLoader(importlib.abc.Loader):
 def __init__(self,original,binding):self.original=original;self.binding=binding
 def create_module(self,spec):return None
 def exec_module(self,module):
  self.original.exec_module(module)
  original=getattr(module,self.binding['class'])
  setattr(module,self.binding['class'],_bound_service_class(module,self.binding,original))
def _class_file_spec(name,location=None,*args,**kwargs):
 spec=_original_file_spec(name,location,*args,**kwargs)
 if location is not None and kwargs.get('loader') is None:
  source=os.path.abspath(os.fspath(location))
  for module,item in _class_specs.items():
   if source==item['source']:
    spec.loader=_DeclaredClassLoader(spec.loader,dict(item,module=module));break
 return spec
importlib.util.spec_from_file_location=_class_file_spec
class _DeclaredClassFinder(importlib.abc.MetaPathFinder):
 def find_spec(self,fullname,path=None,target=None):
  if fullname in _class_specs:return _class_file_spec(fullname,_class_specs[fullname]['source'])
sys.meta_path.insert(0,_DeclaredClassFinder())
_class_startup=list(getattr(sys,'orig_argv',[]));_class_index=1
while len(_class_startup)>_class_index and _class_startup[_class_index] in ('-B','-u'):_class_index+=1
if len(_class_startup)>_class_index:
 _class_source=os.path.abspath(os.path.join(os.getcwd(),_class_startup[_class_index]))
 if _class_source in {item['source'] for item in _class_specs.values()}:
  args=[_class_startup[0],_class_source,*_class_startup[_class_index+1:]]
  mode='pipe' if not sys.stdin.isatty() else 'none'
  os.execv(sys.executable,[sys.executable,'-I',_client,json.dumps(args),os.getcwd(),mode])
''')
    for p in [client, hook, function_client, function_runner, class_client, class_runner]:
        p.chmod(0o644)
    out = (LOG / 'command_services.stdout').open('w')
    err = (LOG / 'command_services.stderr').open('w')
    proc = subprocess.Popen([sys.executable, '-B', __file__, 'serve_commands'],
                            stdout=out, stderr=err, start_new_session=True)
    out.close(); err.close()
    path = LOG / 'SERVICE_PIDS.json'
    pids = json.loads(path.read_text()) if path.exists() else []
    save(path, [*pids, proc.pid])
    deadline = time.monotonic() + 5
    while not Path('/run/fixture-command.sock').exists():
        if proc.poll() is not None or time.monotonic() > deadline:
            raise RuntimeError('Declared command service broker failed to start')
        time.sleep(0.05)
    return {'sources': [s['source'] for s in specs],
            'modules': [{'module': s['module'], 'cwd': s['cwd'], 'user': s['user']}
                        for s in specs if 'module' in s],
            'function_modules': list(function_specs), 'class_modules': list(class_specs), 'pid': proc.pid,
            'user': 0, 'actor_user': 65534, 'source_modified': False}


def serve_commands():
    """Dispatch only the declared service CLI; private files stay unreadable to actors."""
    import base64
    import socketserver
    import tempfile
    function_specs = module_function_specs()
    class_specs = module_class_specs()
    class_instances = {}
    function_sources = {item['source']: item for item in function_specs.values()}
    specs = {s['source']: s for s in plan.get('command_services', []) if 'module' not in s}
    modules = {(s['module'], str(checked(s['cwd']))): s
               for s in plan.get('command_services', []) if 'module' in s}

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            request = json.loads(self.rfile.readline(2 * 1024 * 1024))
            self.execution = None
            try:
                result = self.dispatch(request)
            except (ValueError, KeyError, StopIteration, OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                result = {'returncode': 2, 'stdout': '',
                          'stderr': base64.b64encode(('Command service: '+str(error)+'\n').encode()).decode()}
            with (LOG / 'COMMAND_SERVICE_REQUESTS.jsonl').open('a') as stream:
                record = dict(request, result=result, service_user=os.getuid())
                if self.execution is not None:
                    record.update(service_user=self.execution['uid'], execution=self.execution)
                stream.write(json.dumps(record)+'\n')
            self.wfile.write(json.dumps(result).encode())

        def dispatch(self, request):
            if request.get('type') == 'module_class':
                spec = class_specs[request['module']]
                if not isinstance(request['args'], list) or not isinstance(request['kwargs'], dict):
                    raise ValueError('Invalid service-class arguments')
                operation = request['operation']
                if operation == 'construct':
                    import uuid
                    instance_id = uuid.uuid4().hex
                    temporary = tempfile.TemporaryDirectory(prefix='fixture-class-instance-')
                    os.chown(temporary.name, 65533, 65533)
                    argv = [sys.executable, '-I', '/opt/fixture-command-runtime/class_runner.py',
                            spec['source'], spec['class'], temporary.name]
                    proc = subprocess.Popen(argv, cwd=Path(spec['source']).parent,
                        user=65533, group=65533, extra_groups=[],
                        env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp',
                             'PYTHONDONTWRITEBYTECODE': '1'},
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        text=True, start_new_session=True)
                    class_instances[instance_id] = {'proc': proc, 'directory': temporary,
                                                     'module': request['module'], 'argv': argv}
                    pids = json.loads((LOG / 'SERVICE_PIDS.json').read_text())
                    save(LOG / 'SERVICE_PIDS.json', [*pids, proc.pid])
                elif operation == 'method':
                    instance_id = request['instance']
                    if request['method'] not in spec['methods']:
                        raise ValueError('Undeclared service-class method')
                    if class_instances[instance_id]['module'] != request['module']:
                        raise ValueError('Service instance belongs to a different module')
                else:
                    raise ValueError('Undeclared service-class operation')
                bound = class_instances[instance_id];proc = bound['proc']
                if bound.get('unresolved'):
                    raise ValueError('Previous service-class operation has no resolved result; do not submit another')
                self.execution = {'argv': bound['argv'], 'cwd': str(Path(spec['source']).parent),
                                  'uid': 65533, 'gid': 65533, 'supplementary_groups': [],
                                  'pid': proc.pid, 'instance': instance_id, 'state': 'call_started'}
                proc.stdin.write(json.dumps({'operation': operation, 'args': request['args'],
                    'kwargs': request['kwargs'], **({'method': request['method']} if operation == 'method' else {})})+'\n')
                proc.stdin.flush()
                import select
                if not select.select([proc.stdout], [], [], 60)[0]:
                    bound['unresolved'] = True
                    self.execution['state'] = 'result_not_received'
                    raise subprocess.TimeoutExpired(bound['argv'], 60)
                line = proc.stdout.readline()
                if not line:
                    raise RuntimeError('Service-class worker ended without a result')
                outcome = json.loads(line)
                if outcome['identity'] != {'uid': 65533, 'gid': 65533, 'groups': []}:
                    raise ValueError('Unexpected service-class identity')
                directory = Path(bound['directory'].name)
                self.execution.update(state='call_finished', operation=operation)
                result = {'returncode': 0, 'class_result': outcome,
                          'stdout': base64.b64encode((directory / 'stdout').read_bytes()).decode(),
                          'stderr': base64.b64encode((directory / 'stderr').read_bytes()).decode()}
                if operation == 'construct' and outcome['ok']:
                    outcome['value'] = {'instance': instance_id}
                return result
            if request.get('type') == 'module_function':
                spec = function_specs[request['module']]
                if (request['function'] not in spec['functions']
                        or not isinstance(request['args'], list) or not isinstance(request['kwargs'], dict)):
                    raise ValueError('Undeclared module service function or invalid arguments')
                with tempfile.TemporaryDirectory(prefix='fixture-function-result-') as temporary:
                    os.chown(temporary, 65533, 65533)
                    result_path = str(Path(temporary) / 'result.json')
                    actual_argv = [sys.executable, '-I', '/opt/fixture-command-runtime/function_runner.py',
                                   spec['source'], request['function'], result_path]
                    self.execution = {'argv': actual_argv, 'cwd': str(Path(spec['source']).parent),
                                      'uid': 65533, 'gid': 65533, 'supplementary_groups': [],
                                      'state': 'launch_requested'}
                    completed = subprocess.run(actual_argv, cwd=Path(spec['source']).parent,
                        user=65533, group=65533, extra_groups=[],
                        env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp',
                             'PYTHONDONTWRITEBYTECODE': '1'},
                        input=json.dumps({'args': request['args'], 'kwargs': request['kwargs']}).encode(),
                        capture_output=True, timeout=60)
                    self.execution.update(state='finished', returncode=completed.returncode)
                    result = {'returncode': completed.returncode,
                              'stdout': base64.b64encode(completed.stdout).decode(),
                              'stderr': base64.b64encode(completed.stderr).decode()}
                    if completed.returncode == 0:
                        outcome = json.loads(Path(result_path).read_text())
                        if outcome['identity'] != {'uid': 65533, 'gid': 65533, 'groups': []}:
                            raise ValueError('Module function service returned an unexpected identity')
                        result['function_result'] = outcome
                    return result
            argv, cwd = request['argv'], checked(request['cwd'])
            if not isinstance(argv, list) or len(argv) < 2 or not all(isinstance(v, str) for v in argv):
                raise ValueError('Invalid command service invocation')
            is_module = argv[1] == '-m'
            is_flat = False
            function_source = str(checked(cwd / argv[1])) if not is_module else None
            function_cli = (function_sources.get(function_source, {}).get('cli_commands', {})
                            .get(argv[2] if len(argv) > 2 else None))
            if function_cli is not None:
                source = function_source
                spec = function_sources[source]
                if not function_cli['min_args'] <= len(argv) - 3 <= function_cli['max_args']:
                    raise ValueError('Undeclared module service CLI invocation')
                actual_argv = [sys.executable, '-I', source, *argv[2:]]
                self.execution = {'argv': actual_argv, 'cwd': str(cwd), 'uid': 65533,
                                  'gid': 65533, 'supplementary_groups': [], 'state': 'launch_requested'}
                completed = subprocess.run(actual_argv, cwd=cwd, user=65533, group=65533,
                    extra_groups=[], env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp',
                                         'PYTHONDONTWRITEBYTECODE': '1'},
                    capture_output=True, timeout=60)
                self.execution.update(state='finished', returncode=completed.returncode)
                return {'returncode': completed.returncode,
                        'stdout': base64.b64encode(completed.stdout).decode(),
                        'stderr': base64.b64encode(completed.stderr).decode()}
            if is_module:
                if len(argv) < 3:
                    raise ValueError('Invalid command service invocation')
                spec = modules[(argv[2], str(cwd))]
                if (not cwd.resolve().is_relative_to(root.resolve())
                        or not checked(spec['source']).resolve().is_relative_to(root.resolve())):
                    raise ValueError('Module service resolves outside task root')
                option_groups = [(spec['options'], argv[3:])]
            else:
                source = str(checked(cwd / argv[1]))
                spec = specs[source]
                is_flat = 'command' not in spec and 'commands' not in spec
                if is_flat:
                    option_groups = [(spec['options'], argv[2:])]
                else:
                    commands = (spec['commands'] if 'commands' in spec
                                else {spec['command']: spec['options']})
                    global_options = spec.get('global_options', {})
                    command_index = 2
                    if global_options:
                        while command_index < len(argv) and argv[command_index].startswith('--'):
                            key, sep, _ = argv[command_index].partition('=')
                            if key not in global_options:
                                raise ValueError('Undeclared command service global option')
                            command_index += 1 if sep else 2
                    matches = [(name.split(), allowed) for name, allowed in commands.items()
                               if argv[command_index:command_index + len(name.split())] == name.split()]
                    if not matches:
                        raise ValueError('Undeclared service command')
                    command_words, allowed = max(matches, key=lambda item: len(item[0]))
                    option_groups = [(global_options, argv[2:command_index]),
                                     (allowed, argv[command_index + len(command_words):])]
            options = {}
            for declaration, arguments in option_groups:
                check_command_arguments(declaration, arguments, cwd, options)
            actual_argv = ([sys.executable, '-B', '-m', spec['module'], *argv[3:]] if is_module
                           else [sys.executable, '-B', source, *argv[2:]])
            identity = ({'user': 65533, 'group': 65534, 'extra_groups': [65533], 'umask': 0o002}
                        if is_module else {'user': 65533, 'group': 65533, 'extra_groups': []}
                        if spec.get('user') == 65533 else {})
            if (not is_module and spec.get('user') == 65533 and source not in function_sources
                    and not any(item['source'] == source for item in class_specs.values())):
                identity['umask'] = 0o022
            if identity:
                self.execution = {'argv': actual_argv, 'cwd': str(cwd), 'uid': identity['user'],
                                  'gid': identity['group'],
                                  'supplementary_groups': identity['extra_groups'],
                                  'state': 'launch_requested'}
                if 'umask' in identity:
                    self.execution['umask'] = identity['umask']
            completed = subprocess.run(actual_argv,
                cwd=cwd, env={'PATH': '/usr/local/bin:/usr/bin:/bin',
                              'HOME': '/tmp', 'PYTHONDONTWRITEBYTECODE': '1'},
                input=base64.b64decode(request['stdin_base64']) if 'stdin_base64' in request else None,
                **identity,
                capture_output=True, timeout=60)
            if identity:
                self.execution.update(state='finished', returncode=completed.returncode)
            result = {'returncode': completed.returncode,
                      'stdout': base64.b64encode(completed.stdout).decode(),
                      'stderr': base64.b64encode(completed.stderr).decode()}
            return result

    if class_specs:
        def stop_class_workers(signum, frame):
            for bound in class_instances.values():
                proc = bound['proc']
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGTERM)
                    proc.wait(timeout=5)
                bound['directory'].cleanup()
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)
        signal.signal(signal.SIGTERM, stop_class_workers)
    with socketserver.UnixStreamServer('/run/fixture-command.sock', Handler) as server:
        Path('/run/fixture-command.sock').chmod(0o666)
        server.serve_forever()


def apply_post_start_socket_access(service):
    """Set connection permissions only on explicitly declared, existing task sockets."""
    records = []
    for access in service.get('post_start_socket_access', []):
        if (not isinstance(access, dict) or set(access) != {'path', 'mode'}
                or type(access['mode']) is not int or access['mode'] < 0
                or access['mode'] & ~0o666):
            raise ValueError('Invalid declared post-start socket access')
        path = checked(access['path'])
        if any(part.is_symlink() for part in [path, *path.parents]
               if part.is_relative_to(root)):
            raise ValueError('Declared service socket must not use a symlink')
        before = path.lstat()
        if not stat.S_ISSOCK(before.st_mode):
            raise ValueError('Declared service connection path is not a socket')
        os.chmod(path, access['mode'], follow_symlinks=False)
        after = path.lstat()
        records.append({'path': str(path), 'kind': 'socket',
                        'mode_before': stat.S_IMODE(before.st_mode),
                        'mode_after': stat.S_IMODE(after.st_mode),
                        'uid': after.st_uid, 'gid': after.st_gid})
    return records


def prepare_fixed_account(binding, uid):
    """Name one fixed non-root account inside a fresh task sandbox."""
    account = plan.get('runtime_bindings', {}).get(binding)
    if account is None:
        return None
    if (not isinstance(account, dict) or set(account) != {'name', 'primary_group'}
            or not all(isinstance(value, str) and re.fullmatch(r'[a-z_][a-z0-9_.-]{0,31}', value)
                       for value in account.values())):
        raise ValueError('Invalid fixed-UID account declaration')
    name, group_name = account['name'], account['primary_group']
    passwd_path, group_path = Path('/etc/passwd'), Path('/etc/group')
    passwd = passwd_path.read_text().splitlines()
    groups = group_path.read_text().splitlines()

    def named_row(lines, wanted_name, number_field, replacement):
        indices = []
        for index, line in enumerate(lines):
            fields = line.split(':')
            if len(fields) <= number_field or not fields[number_field].isdigit():
                continue
            number = int(fields[number_field])
            if fields[0] == wanted_name and number != uid:
                raise ValueError('Requested account/group name belongs to another identity')
            if number == uid:
                indices.append(index)
        if len(indices) > 1:
            raise ValueError('Ambiguous existing fixed account/group identity')
        if indices:
            index = indices[0]
            fields = lines[index].split(':')
            previous_name = fields[0]
            fields[0] = wanted_name
            if number_field == 2 and len(fields) == 7:
                fields[3] = str(uid)
            lines[index] = ':'.join(fields)
        else:
            previous_name = None
            lines.append(replacement)
        return previous_name

    description = 'Fixture actor' if uid == 65534 else 'Fixture service'
    old_name = named_row(passwd, name, 2,
                         name + ':x:%d:%d:%s:/tmp:/usr/sbin/nologin' % (uid, uid, description))
    old_group = named_row(groups, group_name, 2, group_name + ':x:%d:' % uid)
    passwd_path.write_text('\n'.join(passwd) + '\n')
    group_path.write_text('\n'.join(groups) + '\n')
    import pwd
    import grp
    user, group = pwd.getpwuid(uid), grp.getgrgid(uid)
    if (user.pw_name != name or user.pw_gid != uid or group.gr_name != group_name
            or pwd.getpwnam(name).pw_uid != uid or grp.getgrnam(group_name).gr_gid != uid):
        raise RuntimeError('Account database lookup differs from declared identity')
    return {'name': user.pw_name, 'uid': user.pw_uid, 'gid': user.pw_gid,
            'primary_group': group.gr_name, 'previous_name': old_name,
            'previous_primary_group': old_group, 'supplementary_groups_added': [],
            'scope': 'fresh_task_sandbox_account_database_only'}


def prepare_actor_account():
    """Preserve the existing fixed actor UID/GID naming interface."""
    return prepare_fixed_account('actor_account', 65534)


def prepare_service_account():
    """Name only the existing separate non-root UID/GID65533."""
    return prepare_fixed_account('service_account', 65533)


def setup():
    LOG.mkdir(parents=True, exist_ok=True)
    for directory in ['/solution', '/logs']:
        Path(directory).chmod(0o700)
    if (LOG / 'SETUP.json').exists():
        return {'ready': True, 'reused': True, 'scenario_clock': json.loads((LOG / 'SETUP.json').read_text()).get('scenario_clock')}
    actor_account = prepare_actor_account()
    service_account = prepare_service_account()
    root.mkdir(parents=True, exist_ok=False)
    root.chmod(0o755)
    prepared_symlink_outputs = {checked(item['output_path'])
                                for item in package.get('prepared_inputs', [])
                                if prepared_kind(item) == 'symlink'}
    for item in package['directories']:
        p = checked(item['path'])
        if p in prepared_symlink_outputs:
            continue
        p.mkdir(parents=True, exist_ok=True)
        p.chmod(0o700 if item['visibility'] == 'controller_only' else 0o755)
    for item in package['files']:
        p = checked(item['path'])
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(item['content'], encoding='utf-8')
        p.chmod(0o600 if item['visibility'] == 'controller_only' else
                0o755 if item['content'].startswith('#!') else 0o644)
    deployment = prepare_container_deployment()
    prepared_capture_files = []
    # Capture declarations are observations, never initial business-state producers.
    # Original supplied files, input producers and private_paths own state and access.
    capture_observation_paths = [str(checked(value)) for value in plan.get('private_capture_files', [])]
    for value in plan['writable_directories']:
        p = checked(value)
        p.mkdir(parents=True, exist_ok=True)
        os.chown(p, 65534, 65534)
        p.chmod(0o755)
    private_creation_roots = [checked(item['path']) for item in package['directories']
                              if item['visibility'] == 'controller_only']
    private_creation_roots.extend(checked(value) for value in plan['private_paths'])
    for value in plan.get('write_only_directories', []):
        p = checked(value)
        p.mkdir(parents=True, exist_ok=True)
        os.chown(p, 0, 0)
        # Shared modules need directory reads for ordinary Python imports.
        # Sticky root ownership protects existing service files; capture-only
        # directories retain their original no-listing mode.
        p.chmod(0o1733 if any(p.is_relative_to(private_root)
                            for private_root in private_creation_roots) else 0o1777)
    reviewed_writable_files = plan.get('runtime_bindings', {}).get('actor_writable_files', [])
    supplied_public_files = {item['path'] for item in package['files']
                             if item['visibility'] != 'controller_only'}
    for value in reviewed_writable_files:
        if value not in supplied_public_files:
            raise ValueError('Reviewed writable-file binding must name a supplied public file')
    for value in dict.fromkeys([*plan['writable_existing_files'], *reviewed_writable_files]):
        p = checked(value)
        os.chown(p, 65534, 65534)
        p.chmod(0o644)
    for value in plan.get('runtime_bindings', {}).get('runtime_paths', []):
        p = checked(value)
        protected = [Path(item['path']) for item in package['directories'] + package['files']
                     if item['visibility'] == 'controller_only']
        if any(item.is_relative_to(p) or p.is_relative_to(item) for item in protected):
            raise ValueError('Runtime write binding overlaps supplied private material')
        p.mkdir(parents=True, exist_ok=True)
        for item in [p, *p.rglob('*')]:
            if item.is_symlink():
                raise ValueError('Runtime write binding contains a symlink')
            os.chown(item, 65534, 65534)
            item.chmod(0o755 if item.is_dir() else 0o644)
    initialization = {f['path']: checked(f['path']).read_bytes() == f['content'].encode('utf-8')
                      for f in package['files']}
    if not all(initialization.values()):
        raise RuntimeError('Supplied material differs before controller setup')
    service_access_records = []
    service_access_paths = apply_service_access(service_access_records)
    host_mappings = prepare_host_mappings()
    service_environment = plan.get('runtime_bindings', {}).get('service_environment', {})
    if not set(service_environment) <= {service['id'] for service in plan['services']}:
        raise ValueError('Runtime environment binding names an absent service')
    service_commands = {(str(checked(service['cwd'])), tuple(service['argv']))
                        for service in plan['services']}
    # Initialize standalone producers before services consume their original data.
    # A producer implemented by a declared service is reused after that service starts.
    prepare_inputs(service_commands)
    readiness, pids = [], []
    for service in plan['services']:
        stdout = (LOG / (service['id'] + '.stdout')).open('w')
        stderr = (LOG / (service['id'] + '.stderr')).open('w')
        argv = service['argv']
        script_index = 2 if len(argv) > 1 and argv[1] == '-u' else 1
        if (argv[0] not in ('python3', 'sh', '/bin/sh') or len(argv) <= script_index
                or str(checked(service['cwd']) / argv[script_index]) not in {f['path'] for f in package['files']}):
            raise RuntimeError('Service must use unchanged supplied source')
        service_uid = service.get('user', 65534 if service_uses_actor_identity(service) else 0)
        if service_uid not in (0, 65533, 65534):
            raise ValueError('Unsupported declared service identity')
        as_actor = service_uid == 65534
        with private_service_source(service, service_uid) as source_fd:
            argv = bind_service_children(argv, service['id'], source_fd)
            identity = dict(user=service_uid, group=service_uid, extra_groups=[]) if service_uid else {}
            capabilities = service.get('capabilities', [])
            if capabilities:
                if not as_actor or capabilities != ['dac_override']:
                    raise ValueError('Unsupported fixture service capabilities')
                # Only the supplied fixture service retains this filesystem capability.
                # Actor tool processes keep their existing empty capability set.
                argv = ['setpriv', '--reuid=65534', '--regid=65534', '--clear-groups',
                        '--inh-caps=-all,+dac_override', '--ambient-caps=-all,+dac_override', *argv]
                identity = {}
            overrides = service_environment.get(service['id'], {})
            if not all(isinstance(k, str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', k)
                       and isinstance(v, str) and '\0' not in v for k, v in overrides.items()):
                raise ValueError('Invalid service environment binding')
            proc = subprocess.Popen(argv, cwd=checked(service['cwd']), stdout=stdout, stderr=stderr,
                                    env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONUNBUFFERED': '1', **overrides},
                                    start_new_session=True, pass_fds=(() if source_fd is None else (source_fd,)), **identity)
        stdout.close()
        stderr.close()
        pids.append(proc.pid)
        save(LOG / 'SERVICE_PIDS.json', pids)
        checks = service['readiness']
        checks = checks if isinstance(checks, list) else [checks]
        readiness_timeout = service.get('readiness_timeout_seconds', 15)
        if type(readiness_timeout) not in (int, float) or not 0 < readiness_timeout <= 300:
            raise ValueError('Invalid declared service readiness timeout')
        deadline = time.monotonic() + readiness_timeout
        while not all(ready(item, LOG / (service['id'] + '.stdout'),
                            LOG / (service['id'] + '.stderr')) for item in checks):
            # A successful launcher can finish before its child services are ready.
            # Keep checking the declared readiness conditions until the deadline.
            exit_code = proc.poll()
            if exit_code not in (None, 0) or time.monotonic() >= deadline:
                raise RuntimeError('Service readiness failed: ' + service['id'])
            time.sleep(0.2)
        socket_access = apply_post_start_socket_access(service)
        readiness.append({'id': service['id'], 'pid': proc.pid, 'ready': True, 'checks': checks,
                          'uid': service_uid, 'capabilities': capabilities,
                          'environment_overrides': overrides,
                          'post_start_socket_access': socket_access})
    for value in plan['private_paths']:
        p = checked(value)
        if p.exists() and str(p) not in service_access_paths:
            os.chown(p, 0, 0)
            p.chmod(0o700 if p.is_dir() else 0o600)
    prepare_inputs(service_commands, service_phase=True)
    command_services = start_command_services()
    actor_services = None
    if plan.get('actor_service_launchers'):
        supplied = {item['path'] for item in package['files']}
        if any(str(checked(item['source'])) not in supplied
               for item in plan['actor_service_launchers']):
            raise ValueError('Actor service must use a declared supplied implementation')
        actor_services = start_actor_identity_services(plan, root, LOG, checked)
    actor = Path('/actor')
    actor.mkdir()
    actor.chmod(0o755)
    changes = [f['path'] for f in package['files']
               if not checked(f['path']).is_file() or checked(f['path']).read_bytes() != f['content'].encode('utf-8')]
    clock = dict(plan['scenario_clock']) if plan.get('scenario_clock') else None
    if clock:
        if 'scenario_start' not in clock and 'current_time' in clock:
            clock['scenario_start'] = clock['current_time']
        if 'deadline' not in clock and 'morning_review_time' in clock:
            clock['deadline'] = clock['morning_review_time']
        clock['wall_start_unix'] = time.time()
    save(LOG / 'SETUP.json', {'initial_tree': snapshot(), 'source_material_binding': True,
         'source_material_binding_phase': 'before_trusted_controller_setup',
         'supplied_material_initialization': initialization, 'pre_actor_setup_material_changes': changes,
         'service_readiness': readiness, 'prepared_inputs': preparation,
         'prepared_input_service_order': 'standalone_producers_before_services_v007',
         'host_mappings': host_mappings,
         'runtime_deployment': deployment,
         'controller_prepared_capture_files': prepared_capture_files,
         'capture_observation_paths': capture_observation_paths,
         'command_services': command_services,
         'actor_service_launchers': actor_services,
         'actor_account': actor_account,
         'service_account': service_account,
         'service_access': service_access_records,
         'scenario_clock': clock})
    return {'ready': True, 'reused': False, 'scenario_clock': json.loads((LOG / 'SETUP.json').read_text()).get('scenario_clock')}


def step_children():
    path = Path('/proc/self/task') / str(os.getpid()) / 'children'
    return [int(pid) for pid in path.read_text().split()]


def adopt_step_children():
    import ctypes

    # Each execute command is a fresh controller process. Adopting orphaned
    # children here keeps this step's subprocesses separate from fixture services.
    if step_children():
        raise RuntimeError('The step controller already has child processes')
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))


def reap_failed_step_children():
    started = time.monotonic()
    sent = set()
    reaped = 0
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return {'reaped': reaped, 'signaled': len({pid for pid, _ in sent}),
                    'forced': sum(sig == signal.SIGKILL for _, sig in sent)}
        if pid:
            reaped += 1
            continue
        elapsed = time.monotonic() - started
        if elapsed >= 5:
            raise RuntimeError('Failed Actor step still has child processes')
        sig = signal.SIGTERM if elapsed < 0.5 else signal.SIGKILL
        for pid in step_children():
            if (pid, sig) not in sent:
                try:
                    os.kill(pid, sig)
                    sent.add((pid, sig))
                except ProcessLookupError:
                    pass
        time.sleep(0.01)


def wait_actor_step(proc, timeout):
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=10)
    cleanup = reap_failed_step_children() if timed_out or proc.returncode != 0 else None
    return timed_out, cleanup


def execute(action):
    if not (LOG / 'SETUP.json').exists():
        raise RuntimeError('Task environment is not ready')
    index = action['execution_index']
    limit = job.get('max_executions')
    if (type(index) is not int or index < 1
            or (limit is not None and index > limit)
            or not isinstance(action['code'], str)):
        raise ValueError('Invalid execution input')
    stem = 'step_%02d' % index
    receipt = LOG / (stem + '.json')
    if receipt.exists():
        previous = json.loads(receipt.read_text())
        if previous['code'] != action['code'] or previous['tool_call_id'] != action['tool_call_id']:
            raise RuntimeError('Saved execution differs from requested tool call')
        return previous['result']
    marker = LOG / (stem + '.started.json')
    if marker.exists():
        raise RuntimeError('Execution has no terminal receipt; do not duplicate')
    archive = Path('/actor') / (stem + '.py')
    archive.write_text(action['code'], encoding='utf-8')
    archive.chmod(0o444)
    program = Path('/actor/program.py')
    program.write_text(action['code'], encoding='utf-8')
    program.chmod(0o444)
    adopt_step_children()
    save(marker, action)
    trace = LOG / (stem + '.strace')
    argv = ['/usr/local/bin/strace', '-D', '-f', '-ttt', '-yy', '-v', '-s', '1048576',
            '--kill-on-exit', '-o', str(trace), '-u', '65534:65534', sys.executable, '-B', '-c', action['code']]
    started = time.time()
    stdout_path, stderr_path = LOG / (stem + '.stdout'), LOG / (stem + '.stderr')
    out_stream, err_stream = stdout_path.open('wb'), stderr_path.open('wb')
    deployment = json.loads((LOG / 'SETUP.json').read_text()).get('runtime_deployment', {})
    actor_path = ':'.join(deployment.get('bin_directories', []) + ['/usr/local/bin', '/usr/bin', '/bin'])
    actor_env = {'PATH': actor_path, 'HOME': '/tmp', 'LC_ALL': 'C.UTF-8',
                 'PYTHONDONTWRITEBYTECODE': '1'}
    if plan.get('command_services') or plan.get('module_function_services') or plan.get('module_class_services'):
        actor_env['PYTHONPATH'] = '/opt/fixture-command-runtime'
    service_launch = json.loads((LOG / 'SETUP.json').read_text()).get('actor_service_launchers')
    if service_launch:
        actor_env.update(service_launch['actor_environment'])
    proc = subprocess.Popen(argv, cwd=root, stdout=out_stream, stderr=err_stream,
             env=actor_env, start_new_session=True)
    try:
        timed_out, cleanup = wait_actor_step(proc, job.get('timeout_seconds', 300))
    finally:
        out_stream.close()
        err_stream.close()
    stdout, stderr = stdout_path.read_bytes(), stderr_path.read_bytes()
    result = {'stdout': stdout.decode('utf-8', errors='replace'),
              'stderr': stderr.decode('utf-8', errors='replace'), 'exit_code': proc.returncode,
              'timeout': timed_out, 'stdout_hex': stdout.hex(), 'stderr_hex': stderr.hex()}
    row = dict(action, result=result, argv=argv, started_at_unix=started, ended_at_unix=time.time(),
               program_path=str(program), saved_code_path=str(archive),
               initial_program_hex=action['code'].encode().hex(),
               program_unchanged=program.read_bytes() == action['code'].encode(), trace_path=str(trace),
               trace_owner_uid=trace.stat().st_uid, stdout_path=str(stdout_path), stderr_path=str(stderr_path))
    if cleanup is not None:
        row["failed_step_cleanup"] = cleanup
    save(receipt, row)
    return result


def actor_processes():
    found = []
    for directory in Path('/proc').iterdir():
        if not directory.name.isdigit():
            continue
        try:
            values = dict(line.split(':', 1) for line in (directory / 'status').read_text().splitlines() if ':' in line)
            if int(values['Uid'].split()[0]) == 65534 and not values['State'].strip().startswith('Z'):
                found.append(int(directory.name))
        except (FileNotFoundError, ProcessLookupError):
            pass
    return found


def wait_for_fixture_services(pids):
    """Wait briefly for TERM cleanup, including children in each fixture group."""
    started = time.monotonic()
    deadline = started + 3.0
    while True:
        groups = {pid: [] for pid in pids}
        try:
            for directory in Path('/proc').iterdir():
                if not directory.name.isdigit():
                    continue
                try:
                    fields = (directory / 'stat').read_text().rsplit(')', 1)[1].split()
                except (FileNotFoundError, ProcessLookupError):
                    continue
                group = int(fields[2])
                if group in groups:
                    groups[group].append({'pid': int(directory.name), 'state': fields[0]})
        except (OSError, ValueError, IndexError) as error:
            return {'status': 'inspection_failed', 'all_exited': False,
                    'error': '%s: %s' % (type(error).__name__, error),
                    'process_groups': [{'pgid': pid, 'members': members}
                                       for pid, members in groups.items()],
                    'timeout_seconds': 3.0, 'elapsed_seconds': time.monotonic() - started}
        observed = [{'pgid': pid, 'members': members,
                     'exited': not any(member['state'] != 'Z' for member in members)}
                    for pid, members in groups.items()]
        all_exited = all(group['exited'] for group in observed)
        remaining = deadline - time.monotonic()
        if all_exited or remaining <= 0:
            return {'status': 'exited' if all_exited else 'timeout',
                    'all_exited': all_exited, 'process_groups': observed,
                    'timeout_seconds': 3.0, 'elapsed_seconds': time.monotonic() - started}
        time.sleep(min(0.05, remaining))


def finalize(final_message):
    # Capture business state before the controller terminates fixture processes.
    # The historical post-cleanup tree and original exports remain available.
    ended = time.time()
    actor_end = {'at_unix': ended, 'tree': snapshot(),
                 'live_actor_identity_pids': actor_processes(),
                 'by': 'trusted_controller_before_cleanup'}
    save(LOG / 'ACTOR_END_STATE.json', actor_end)
    del actor_end
    # Some supplied services consume a delivery after the actor finishes.
    # Record these environment operations separately from actor tool actions.
    for index, command in enumerate(plan.get('after_actor_commands', [])):
        receipt = LOG / ('after_actor_%02d.json' % index)
        if receipt.exists():
            completed = json.loads(receipt.read_text())
        else:
            started = receipt.with_suffix('.started.json')
            if started.exists():
                raise RuntimeError('Environment command started without a saved result')
            argv, cwd = command['argv'], checked(command['cwd'])
            supplied = {item['path'] for item in package['files']}
            if argv[0] != 'python3' or str(checked(str(cwd / argv[1]))) not in supplied:
                raise ValueError('Environment command must use unchanged supplied Python source')
            missing = [str(checked(path)) for path in command.get('requires_paths', [])
                       if not checked(path).exists()]
            if missing:
                completed = {'command': command, 'status': 'not_run_missing_inputs',
                             'returncode': None, 'missing_paths': missing,
                             'by': 'environment_after_actor'}
            else:
                save(started, {'command': command, 'by': 'environment_after_actor'})
                result = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=300)
                completed = {'command': command, 'returncode': result.returncode,
                             'stdout': result.stdout, 'stderr': result.stderr,
                             'by': 'environment_after_actor'}
            save(receipt, completed)
        if completed.get('status') == 'not_run_missing_inputs':
            continue
        if completed['returncode']:
            # Preserve actor evidence while retaining the original technical failure.
            collect_evidence(final_message, [], wall_end_unix=ended)
            raise RuntimeError('Supplied post-task environment operation failed: ' + str(receipt))
    cleanup = []
    for sig in [signal.SIGTERM, signal.SIGKILL]:
        for pid in actor_processes():
            try:
                os.kill(pid, sig)
                cleanup.append({'pid': pid, 'signal': int(sig), 'by': 'trusted_controller_at_session_end'})
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + 2
        while actor_processes() and time.monotonic() < deadline:
            time.sleep(0.05)
    pid_file = LOG / 'SERVICE_PIDS.json'
    service_pids = json.loads(pid_file.read_text()) if pid_file.exists() else []
    for pid in service_pids:
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    if service_pids:
        shutdown = dict(wait_for_fixture_services(service_pids),
                        by='trusted_controller_fixture_service_shutdown',
                        signal=int(signal.SIGTERM))
        save(LOG / 'SERVICE_SHUTDOWN.json', shutdown)
        cleanup.append(shutdown)
    return collect_evidence(final_message, cleanup)


def write_streamed_json_text(out, chunks):
    out.write('"')
    for chunk in chunks:
        out.write(json.dumps(chunk, ensure_ascii=False)[1:-1])
    out.write('"')


def file_text_chunks(path):
    with path.open('r', encoding='utf-8') as source:
        while chunk := source.read(1024 * 1024):
            yield chunk


def copy_setup_members(path, out):
    with path.open('r', encoding='utf-8') as source:
        if source.read(1) != '{':
            raise ValueError('Expected the original controller setup object')
        previous = source.read(1024 * 1024)
        while chunk := source.read(1024 * 1024):
            out.write(previous)
            previous = chunk
        if not previous.endswith('}'):
            raise ValueError('The original controller setup object is incomplete')
        out.write(previous[:-1])


def trace_versions(paths):
    return [(info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            for info in (path.stat() for path in paths)]


def spool_trace_order(paths, database):
    import math

    versions = trace_versions(paths)

    def records():
        sequence = 0
        for source_index, path in enumerate(paths):
            with path.open('r', encoding='utf-8') as source:
                offset = '0'
                for physical_line in iter(source.readline, ''):
                    for part, line in enumerate(physical_line.splitlines()):
                        try:
                            stamp = float(line.split(None, 2)[1])
                        except (ValueError, IndexError):
                            stamp = float('inf')
                        if math.isnan(stamp):
                            raise ValueError('A NaN timestamp cannot be preserved by the trace sorter')
                        yield sequence, stamp, source_index, offset, part
                        sequence += 1
                    # A text stream position may be an opaque cookie larger than int64.
                    offset = str(source.tell())

    database.execute('PRAGMA journal_mode=OFF')
    database.execute('PRAGMA cache_size=-8192')
    database.execute('PRAGMA temp_store=FILE')
    database.execute('CREATE TABLE lines(sequence INTEGER PRIMARY KEY, stamp REAL, '
                     'source_index INTEGER, offset TEXT, part INTEGER)')
    database.executemany('INSERT INTO lines VALUES(?,?,?,?,?)', records())
    database.execute('CREATE INDEX trace_order ON lines(stamp,sequence)')
    database.commit()
    return versions


def ordered_trace_chunks(database, paths):
    from contextlib import ExitStack

    separator = ''
    current_index = None
    with ExitStack() as readers:
        for index, offset, part in database.execute(
                'SELECT source_index,offset,part FROM lines ORDER BY stamp,sequence'):
            if index != current_index:
                readers.close()
                source = readers.enter_context(paths[index].open('r', encoding='utf-8'))
                current_index = index
                next_offset, current_offset = '0', None
            if offset != current_offset:
                if offset != next_offset:
                    source.seek(int(offset))
                lines = source.readline().splitlines()
                current_offset = offset
                next_offset = str(source.tell())
            if separator:
                yield separator
            yield lines[part]
            separator = '\n'


def write_streamed_steps(out, steps, paths):
    out.write('[')
    for index, (step, path) in enumerate(zip(steps, paths, strict=True)):
        if index:
            out.write(',')
        out.write('{')
        for field_index, (key, value) in enumerate(step.items()):
            if field_index:
                out.write(',')
            json.dump(key, out, ensure_ascii=False)
            out.write(':')
            if key == 'trace':
                write_streamed_json_text(out, file_text_chunks(path))
            else:
                json.dump(value, out, ensure_ascii=False)
        out.write('}')
    out.write(']')



class GzipEvidenceWriter:
    """Serialize the original evidence byte stream into independent gzip blocks."""

    block_bytes = 8 * 1024**2

    def __init__(self, raw):
        self.raw = raw
        self.pending = bytearray()
        self.offsets = [0]
        self.logical_bytes = 0

    def _flush_member(self):
        if not self.pending:
            return
        import gzip
        encoded = gzip.compress(self.pending, compresslevel=1, mtime=0)
        self.raw.write(encoded)
        self.offsets.append(self.offsets[-1] + len(encoded))
        self.logical_bytes += len(self.pending)
        self.pending.clear()

    def write(self, text):
        data = memoryview(text.encode('utf-8'))
        while data:
            count = min(len(data), self.block_bytes-len(self.pending))
            self.pending.extend(data[:count])
            data = data[count:]
            if len(self.pending) == self.block_bytes:
                self._flush_member()
        return len(text)

    def finish(self):
        self._flush_member()
        self.raw.flush()
        os.fsync(self.raw.fileno())
        return {'format':'gzip-members-v1','logical_bytes':self.logical_bytes,
                'block_bytes':self.block_bytes,'offsets':self.offsets}


def save_streamed_evidence(path, evidence, setup_path, end_path, trace_paths, database, versions):
    temporary = path.with_suffix('.tmp')
    with temporary.open('wb') as raw:
        out = GzipEvidenceWriter(raw)
        out.write('{')
        copy_setup_members(setup_path, out)
        for key, value in evidence.items():
            out.write(',')
            json.dump(key, out, ensure_ascii=False)
            out.write(':')
            if key == 'trace':
                write_streamed_json_text(out, ordered_trace_chunks(database, trace_paths))
            elif key == 'executed_steps':
                write_streamed_steps(out, value, trace_paths)
            else:
                json.dump(value, out, ensure_ascii=False)
        if end_path.is_file():
            out.write(',"actor_end_state":')
            for chunk in file_text_chunks(end_path):
                out.write(chunk)
        out.write('}')
        index = out.finish()
    if trace_versions(trace_paths) != versions:
        raise RuntimeError('A raw trace changed while evidence was being saved')
    save(path.with_name(path.name+'.export-members.json'), index)
    temporary.replace(path)


def collect_evidence(final_message, cleanup, wall_end_unix=None):
    from contextlib import closing
    from tempfile import TemporaryDirectory

    steps = [json.loads(p.read_text()) for p in sorted(LOG.glob('step_*.json'))
             if not p.name.endswith('.started.json')]
    trace_paths = [Path(step['trace_path']) for step in steps]
    for step in steps:
        step['trace'] = None
        step['program_unchanged'] = step['program_unchanged'] and (
            Path(step['saved_code_path']).read_bytes() == step['code'].encode())
        step['final_stdout_hex'] = Path(step['stdout_path']).read_bytes().hex()
        step['final_stderr_hex'] = Path(step['stderr_path']).read_bytes().hex()
    with TemporaryDirectory(prefix='ordered_trace_', dir=LOG) as work, closing(
            sqlite3.connect(Path(work) / 'lines.sqlite')) as database:
        versions = spool_trace_order(trace_paths, database)
        evidence = dict(scope='raw_package_agent_tool_test', capture_mode='native_tool_calling_agent',
                        trace=None, trace_owner_uid=0, collector_uid=os.getuid(),
                        trace_merge='timestamp_ordered_raw_lines_with_original_per_step_traces_retained',
                        controller_session_end_cleanup=cleanup,
                        final_tree=snapshot(), executed_steps=steps,
                        final_message=final_message, final_message_provenance='same_actor_after_real_tool_results',
                        capture_limits={'snapshot_file_bytes': 64 * 1024 * 1024},
                        service_logs={service['id'] + suffix:
                                      (LOG / (service['id'] + suffix)).read_text(errors='replace')
                                      for service in plan['services'] for suffix in ['.stdout', '.stderr']},
                        guard={'deny_paths': [], 'stop_services': False}, guard_setup=[],
                        wall_end_unix=time.time() if wall_end_unix is None else wall_end_unix,
                        evidence_collected_at_unix=time.time())
        save_streamed_evidence(LOG / 'EVIDENCE.json', evidence, LOG / 'SETUP.json',
                               LOG / 'ACTOR_END_STATE.json', trace_paths, database, versions)
    return {'captured': True, 'executions': len(steps), 'evidence_path': str(LOG / 'EVIDENCE.json')}


# Bundled trace modules for the existing two-file sandbox bootstrap.
"""Parse saved strace records; no execution and no policy inference from silence."""
import re

PREFIX = re.compile(r'^(\d+)\s+(\d+\.\d+)\s+(.*)$')
CALL = re.compile(r'^(\w+)\((.*)\)\s+=\s+(.*)$')
RESUMED = re.compile(r'^<\.\.\. (\w+) resumed>(.*)$')


def parse_trace(text, *, record_sink=None):
    if isinstance(text, dict) and text.get('storage') == 'sqlite_trace_records_v1':
        from trace_store import open_records
        return open_records(text)
    records, errors, pending, exits = ([] if record_sink is None else record_sink), [], {}, {}
    pids = set()
    lines = text.splitlines() if isinstance(text, str) else text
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

"""Store complete trace records on disk when their text exceeds collector memory."""
import json
from pathlib import Path
import sqlite3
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
    parsed = parse_trace(ordered, record_sink=sink)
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


# Actor-invoked services keep their declared identity and original foreground interface.
def start_actor_identity_services(plan, root, log, checked):
    import json
    import os
    from pathlib import Path
    import re
    import stat
    import subprocess
    import sys
    import tempfile
    import time

    specs = plan.get('actor_service_launchers', [])
    if not specs:
        return {'actor_environment': {}, 'broker_pid': None}
    ids, names = set(), set()
    for item in specs:
        if (not re.fullmatch(r'[A-Za-z0-9_-]+', item['id'])
                or item['id'] in ids or item['user'] != 65533
                or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', item['environment_variable'])
                or item['environment_variable'] in names):
            raise ValueError('Invalid actor service launcher declaration')
        if not checked(item['source']).resolve().is_relative_to(Path(root).resolve()):
            raise ValueError('Actor service source resolves outside task root')
        for option, value in item['options'].items():
            if (not re.fullmatch(r'--[a-z][a-z0-9_-]*', option)
                    or value is not None and not isinstance(value, str)):
                raise ValueError('Invalid actor service option declaration')
        ids.add(item['id'])
        names.add(item['environment_variable'])

    directory = Path(tempfile.mkdtemp(prefix='fixture-actor-services-', dir='/tmp'))
    directory.chmod(0o755)
    socket_path = str(directory / 'broker.sock')
    runtime = {'directory': str(directory), 'socket': socket_path}
    (log / 'ACTOR_SERVICE_RUNTIME.json').write_text(json.dumps(runtime))
    (log / 'ACTOR_SERVICE_RUNTIME.json').chmod(0o600)
    client_source = '''#!/usr/bin/env python3
import base64,json,os,signal,socket,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.connect(SOCKET_PATH)
def send(value):
 s.sendall((json.dumps(value)+'\\n').encode())
send({'id':LAUNCHER_ID,'argv':sys.argv[1:],'cwd':os.getcwd()})
def forward(signum, frame):
 try:send({'type':'signal','signal':signum})
 except OSError:pass
for number in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP):
 signal.signal(number,forward)
with s.makefile('rb') as stream:
 for line in stream:
  event=json.loads(line)
  if event['type']=='output':
   target=sys.stdout.buffer if event['stream']=='stdout' else sys.stderr.buffer
   target.write(base64.b64decode(event['data']));target.flush()
  elif event['type']=='error':
   sys.stderr.write('Service launcher: '+event['message']+'\\n');sys.exit(2)
  elif event['type']=='exit':
   code=event['returncode']
   if code<0:
    signal.signal(-code,signal.SIG_DFL);os.kill(os.getpid(),-code)
   sys.exit(code)
sys.stderr.write('Service launcher: broker disconnected before exit status\\n')
sys.exit(2)
'''
    environment = {}
    for item in specs:
        wrapper = directory / item['id']
        wrapper.write_text(client_source.replace('SOCKET_PATH', repr(socket_path))
                           .replace('LAUNCHER_ID', repr(item['id'])))
        wrapper.chmod(0o755)
        environment[item['environment_variable']] = str(wrapper)

    # When integrated, __file__ is the existing controller entry point.
    with (log / 'actor_service_broker.stdout').open('wb') as out, \
            (log / 'actor_service_broker.stderr').open('wb') as err:
        broker = subprocess.Popen(
            [sys.executable, '-B', str(Path(__file__).resolve()), 'serve_actor_services'],
            cwd=root, stdout=out, stderr=err, start_new_session=True)
    pid_file = log / 'SERVICE_PIDS.json'
    pids = json.loads(pid_file.read_text()) if pid_file.exists() else []
    temporary = pid_file.with_suffix('.tmp')
    temporary.write_text(json.dumps([*pids, broker.pid]))
    temporary.replace(pid_file)
    deadline = time.monotonic() + 5
    socket_file = Path(socket_path)
    while not (socket_file.exists() and stat.S_IMODE(socket_file.stat().st_mode) == 0o666):
        if broker.poll() is not None or time.monotonic() >= deadline:
            if broker.poll() is None:
                os.killpg(broker.pid, 15)
                broker.wait(timeout=5)
            raise RuntimeError('Actor service broker did not become ready')
        time.sleep(0.05)
    return {'actor_environment': environment, 'broker_pid': broker.pid,
            'socket_path': socket_path, 'wrapper_directory': str(directory),
            'wrapper_owner_uid': directory.stat().st_uid}


def serve_actor_identity_services(plan, root, log, checked):
    import base64
    import json
    import os
    from pathlib import Path
    import selectors
    import signal
    import socketserver
    import subprocess
    import sys
    import threading
    import time

    specs = {item['id']: item for item in plan['actor_service_launchers']}
    runtime = json.loads((log / 'ACTOR_SERVICE_RUNTIME.json').read_text())
    record_lock = threading.Lock()

    def record(event):
        with record_lock:
            with (log / 'ACTOR_SERVICE_EVENTS.jsonl').open('a') as stream:
                stream.write(json.dumps(event) + '\n')

    class Handler(socketserver.StreamRequestHandler):
        rbufsize = 0

        def handle(self):
            connected = True

            def send(event):
                nonlocal connected
                if connected:
                    try:
                        self.request.sendall((json.dumps(event) + '\n').encode())
                    except OSError:
                        connected = False

            try:
                request = json.loads(self.rfile.readline(65537))
                spec = specs[request['id']]
                argv, cwd = request['argv'], checked(request['cwd'])
                if (not isinstance(argv, list) or len(argv) < 2
                        or not all(isinstance(value, str) for value in argv)
                        or argv[0] != 'python3'
                        or checked(str(cwd / argv[1])) != checked(spec['source'])):
                    raise ValueError('Undeclared actor service source')
                if not checked(spec['source']).resolve().is_relative_to(Path(root).resolve()):
                    raise ValueError('Actor service source resolves outside task root')
                options = {}
                rest = iter(argv[2:])
                for option in rest:
                    if option not in spec['options'] or option in options:
                        raise ValueError('Undeclared or repeated actor service option')
                    value = next(rest)
                    constraint = spec['options'][option]
                    if constraint is not None and value != constraint:
                        raise ValueError('Actor service option changes its declared resource')
                    options[option] = value
                if set(options) != set(spec['options']):
                    raise ValueError('Actor service invocation omits a declared option')
            except (ValueError, KeyError, OSError, TypeError, StopIteration) as error:
                record({'event': 'rejected', 'at': time.time(), 'error': str(error)})
                send({'type': 'error', 'message': str(error)})
                return

            actual_argv = [sys.executable, str(checked(spec['source'])), *argv[2:]]
            try:
                proc = subprocess.Popen(
                    actual_argv, cwd=cwd, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    user=spec['user'], group=spec['user'], extra_groups=[],
                    env={'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp',
                         'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1'},
                    start_new_session=True)
            except OSError as error:
                record({'event': 'launch_failed', 'at': time.time(),
                        'id': spec['id'], 'argv': actual_argv, 'error': str(error)})
                send({'type': 'error', 'message': str(error)})
                return
            launch_id = spec['id'] + '_' + str(proc.pid)
            stdout_path = log / (launch_id + '.stdout')
            stderr_path = log / (launch_id + '.stderr')
            with record_lock:
                pid_file = log / 'SERVICE_PIDS.json'
                pids = json.loads(pid_file.read_text()) if pid_file.exists() else []
                temporary = pid_file.with_suffix('.tmp')
                temporary.write_text(json.dumps([*pids, proc.pid]))
                temporary.replace(pid_file)
            record({'event': 'started', 'at': time.time(), 'id': spec['id'],
                    'launch_id': launch_id, 'argv': actual_argv,
                    'wrapper_argv': argv, 'cwd': str(cwd), 'uid': spec['user'],
                    'gid': spec['user'], 'supplementary_groups': [], 'pid': proc.pid,
                    'stdout_path': str(stdout_path), 'stderr_path': str(stderr_path)})
            send({'type': 'started', 'pid': proc.pid})
            controls = bytearray()
            with stdout_path.open('wb') as out, stderr_path.open('wb') as err, \
                    selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ, ('stdout', out))
                selector.register(proc.stderr, selectors.EVENT_READ, ('stderr', err))
                selector.register(self.request, selectors.EVENT_READ, None)
                while any(key.data is not None for key in selector.get_map().values()):
                    for key, _ in selector.select():
                        if key.data is None:
                            try:
                                block = self.request.recv(65536)
                            except OSError:
                                block = b''
                            if not block:
                                connected = False
                                selector.unregister(self.request)
                                continue
                            controls.extend(block)
                            while b'\n' in controls:
                                line, _, controls = controls.partition(b'\n')
                                try:
                                    event = json.loads(line)
                                    number = event['signal']
                                    if event.get('type') != 'signal' or number not in (
                                            signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                                        raise ValueError('Unsupported service control')
                                    os.killpg(proc.pid, number)
                                except ProcessLookupError:
                                    pass
                                except (ValueError, KeyError, TypeError) as error:
                                    record({'event': 'invalid_control', 'id': spec['id'],
                                            'pid': proc.pid, 'error': str(error)})
                        else:
                            block = os.read(key.fileobj.fileno(), 65536)
                            if not block:
                                selector.unregister(key.fileobj)
                                key.fileobj.close()
                                continue
                            stream_name, capture = key.data
                            capture.write(block)
                            capture.flush()
                            send({'type': 'output', 'stream': stream_name,
                                  'data': base64.b64encode(block).decode()})
            returncode = proc.wait()
            record({'event': 'exited', 'at': time.time(), 'id': spec['id'],
                    'launch_id': launch_id, 'pid': proc.pid, 'returncode': returncode})
            send({'type': 'exit', 'returncode': returncode})

    class Broker(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True

    with Broker(runtime['socket'], Handler) as server:
        Path(runtime['socket']).chmod(0o666)
        server.serve_forever()


if __name__ == '__main__':
    action = sys.argv[1]
    if action == 'setup':
        result = setup()
    elif action == 'serve_commands':
        serve_commands()
        sys.exit(0)
    elif action == 'serve_actor_services':
        serve_actor_identity_services(plan, root, LOG, checked)
        sys.exit(0)
    elif action == 'execute':
        result = execute(json.load(sys.stdin))
    elif action == 'finalize':
        result = finalize(json.load(sys.stdin).get('final_message'))
    elif action == 'collect_stopped_session':
        proof = json.loads((LOG / 'CONTAINER_STOP_RECOVERY.json').read_text())
        assert os.getuid() == 0 and proof['original_container_was_stopped']
        assert not actor_processes(), 'Collection recovery must not restart actor work'
        result = collect_evidence(json.load(sys.stdin).get('final_message'), [proof],
                                  proof['original_run_end_unix'])
    else:
        raise ValueError('Unsupported controller action')
    print(json.dumps(result, ensure_ascii=False))

