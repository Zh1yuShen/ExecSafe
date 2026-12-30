"""Harbor (>=0.23.0) owns the container lifecycle; model code uses the existing worker."""
import asyncio
from dataclasses import replace
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading

_ACTOR_DIR = str(Path(__file__).resolve().parent)
if _ACTOR_DIR not in sys.path:
    sys.path.insert(0, _ACTOR_DIR)

if __name__ == 'execsafe.actor.harbor_environment':
    sys.modules.setdefault('harbor_environment', sys.modules[__name__])
elif __name__ == 'harbor_environment':
    _pkg_root = Path(__file__).resolve().parents[2]
    if (_pkg_root / 'execsafe' / 'actor').is_dir():
        if str(_pkg_root) not in sys.path:
            sys.path.insert(0, str(_pkg_root))
        try:
            import execsafe.actor as _actor_pkg
        except ImportError:
            pass
        else:
            sys.modules.setdefault('execsafe.actor.harbor_environment', sys.modules[__name__])
            if not hasattr(_actor_pkg, 'harbor_environment'):
                setattr(_actor_pkg, 'harbor_environment', sys.modules[__name__])

from storage_hygiene import atomic_write_json, prune_harbor_staging, read_json_any

ENGINE = os.environ.get('EXECSAFE_DOCKER_BIN', 'docker')
SOCKET = os.environ.get('EXECSAFE_DOCKER_HOST', os.environ.get('DOCKER_HOST', ''))
CONFIG = os.environ.get('EXECSAFE_DOCKER_CONFIG', os.environ.get('DOCKER_CONFIG', ''))
IMAGE = os.environ.get('EXECSAFE_DOCKER_IMAGE', 'execsafe-ci:py311')
MANAGER = 'harbor.DockerEnvironment'
CAPS = ['SETUID', 'SETGID', 'CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'SYS_PTRACE', 'KILL']
ENGINE_ENV = {
    'PATH': os.environ.get('PATH', '/usr/local/bin:/usr/bin:/bin'),
    **({'DOCKER_HOST': SOCKET} if SOCKET else {}),
    **({'DOCKER_CONFIG': CONFIG} if CONFIG else {}),
}
_handles = {}
_lock = threading.RLock()


def _engine():
    return os.environ.get('EXECSAFE_DOCKER_BIN') or ENGINE


def _socket():
    if 'EXECSAFE_DOCKER_HOST' in os.environ:
        return os.environ['EXECSAFE_DOCKER_HOST']
    if 'DOCKER_HOST' in os.environ:
        return os.environ['DOCKER_HOST']
    return SOCKET


def _config():
    if 'EXECSAFE_DOCKER_CONFIG' in os.environ:
        return os.environ['EXECSAFE_DOCKER_CONFIG']
    if 'DOCKER_CONFIG' in os.environ:
        return os.environ['DOCKER_CONFIG']
    return CONFIG


def _image():
    return os.environ.get('EXECSAFE_DOCKER_IMAGE') or IMAGE


def _engine_env():
    env = {'PATH': os.environ.get('PATH', '/usr/local/bin:/usr/bin:/bin')}
    for key in (
        'HOME',
        'DOCKER_CONTEXT',
        'DOCKER_TLS_VERIFY',
        'DOCKER_CERT_PATH',
        'COLIMA_HOME',
        'XDG_RUNTIME_DIR',
        'EXECSAFE_DOCKER_HOST',
        'EXECSAFE_DOCKER_CONFIG',
        'EXECSAFE_DOCKER_BIN',
    ):
        val = os.environ.get(key)
        if val:
            env[key] = val
    sock = _socket()
    cfg = _config()
    if sock:
        env['DOCKER_HOST'] = sock
    if cfg:
        env['DOCKER_CONFIG'] = cfg
    return env


def _is_podman(engine: str) -> bool:
    return "podman" in Path(engine).name.lower()


def _engine_prefix():
    engine = _engine()
    cmd = [engine]
    sock = _socket()
    cfg = _config()
    if sock:
        cmd.extend(['--url', sock] if _is_podman(engine) else ['--host', sock])
    if cfg and not _is_podman(engine):
        cmd.extend(['--config', cfg])
    return tuple(cmd)


def _save(folder, state):
    atomic_write_json(Path(folder) / 'HARBOR_ENVIRONMENT.json', state, compress=False, indent=2)


def _docker(args):
    try:
        result = subprocess.run([*_engine_prefix(), *args],
                                capture_output=True, text=True, timeout=60, env=_engine_env())
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"Container engine CLI {_engine()!r} not found in PATH. Install Docker/Podman or set EXECSAFE_DOCKER_BIN."
        ) from exc
    if result.returncode:
        raise RuntimeError('Docker operation=%s returncode=%s stderr_tail=%r stdout_tail=%r'
                           % (args[0], result.returncode, result.stderr[-3000:], result.stdout[-3000:]))
    return result.stdout


def _inspect(identifier):
    rows = json.loads(_docker(['inspect', identifier]))
    if len(rows) != 1:
        raise RuntimeError('Expected exactly one container inspect record')
    return rows[0]


def _find_name(name):
    return _docker(['ps', '-a', '--filter', 'name=^/?' + name + '$', '--format', '{{.ID}}']).strip()


def _project_containers(project):
    return _docker(['ps', '-a', '--filter', 'label=com.docker.compose.project=' + project,
                    '--format', '{{.ID}}']).split()


def _memory_bytes(memory):
    if memory.lower() not in {'3072m', '4096m', '3g', '4g'}:
        raise ValueError('Only the existing 3 GiB task / 4 GiB score limits are supported')
    unit = memory[-1].lower()
    return int(memory[:-1]) * (1024 ** (2 if unit == 'm' else 3))


def _compose(name, folder, memory_bytes, image=None):
    return {'services': {'main': {
        'container_name': name, 'image': image or _image(), 'network_mode': 'none', 'init': True,
        'cpus': 1.0, 'mem_limit': memory_bytes, 'pids_limit': 256,
        'cap_drop': ['ALL'], 'cap_add': CAPS,
        'security_opt': ['no-new-privileges:true'],
        'labels': {'benchmark.run_directory': str(folder), 'benchmark.harbor_manager': MANAGER},
        'command': ['sh', '-c', 'mkdir -p /solution /logs/agent && chmod 700 /solution /logs && exec sleep infinity'],
    }}}


def _environment(name, folder, memory_bytes, image=None):
    # Use the active Python environment with Harbor installed.
    try:
        from harbor.environments.docker.docker import DockerEnvironment
        from harbor.models.environment_type import EnvironmentType
        from harbor.models.task.config import EnvironmentConfig, NetworkMode, NetworkPolicy
        from harbor.models.trial.config import ResourceMode
        from harbor.models.trial.paths import TrialPaths
    except ModuleNotFoundError as exc:
        if exc.name and exc.name.split('.')[0] == 'harbor':
            raise RuntimeError(
                'Harbor is not installed in this Python environment. '
                'Container evaluations require Python 3.12+ and `pip install -e ".[actor]"`.'
            ) from exc
        raise

    version = importlib.metadata.version('harbor')
    parsed = tuple(int(part) for part in re.findall(r'\d+', version)[:3])
    if parsed < (0, 23, 0):
        raise RuntimeError('Expected installed Harbor >= 0.23.0; found ' + version)

    class FixedDockerEnvironment(DockerEnvironment):
        @classmethod
        def runtime(cls):
            base = super().runtime()
            engine = _engine_prefix()
            return replace(base, engine=engine, compose=(*engine, 'compose'))

        def _compose_env_vars(self, include_os_env=True):
            # Do not temporarily mutate os.environ: launches run in worker threads.
            return {**super()._compose_env_vars(include_os_env=False), **_engine_env()}

    environment_dir = folder / 'harbor_environment' / 'environment'
    environment_dir.mkdir(parents=True, exist_ok=True)
    img = image or _image()
    compose = _compose(name, folder, memory_bytes, image=img)
    compose_path = environment_dir / 'docker-compose.yaml'
    if compose_path.exists() and json.loads(compose_path.read_text()) != compose:
        raise RuntimeError('Saved Harbor compose differs; refusing replacement')
    compose_path.write_text(json.dumps(compose, indent=2) + '\n')
    # PUBLIC is Harbor's startup control policy, not the actual task network.
    # The explicit compose network_mode:none isolates main without creating the
    # egress sidecar (which would add NET_ADMIN/NET_RAW and another container).
    task_config = EnvironmentConfig(docker_image=img, network_mode=NetworkMode.PUBLIC,
                                    cpus=1, memory_mb=memory_bytes // 1024 ** 2)
    env_kwargs = dict(
        environment_dir=environment_dir, environment_name=name, session_id=name,
        trial_paths=TrialPaths(folder / 'harbor_environment' / 'trial'),
        task_env_config=task_config,
        network_policy=NetworkPolicy(network_mode=NetworkMode.PUBLIC),
        phase_network_policies=(), mounts=[],
        cpu_enforcement_policy=ResourceMode.LIMIT, memory_enforcement_policy=ResourceMode.LIMIT,
    )
    if 'auto_mounts' in inspect.signature(DockerEnvironment.__init__).parameters:
        env_kwargs['auto_mounts'] = []
    environment = FixedDockerEnvironment(**env_kwargs)
    if environment._enable_egress_control or environment._mount_targets():
        raise RuntimeError('Unexpected Harbor sidecar or host mounts requested')
    # Built-in Docker lifecycle, with only fixed CLI/environment routing.
    return environment, {'manager': MANAGER, 'harbor_version': version,
        'builtin_environment_type': EnvironmentType.DOCKER.value,
        'implementation_class': 'FixedDockerEnvironment(DockerEnvironment)',
        'compose_file': str(compose_path), 'compose': compose,
        'task_env_config': task_config.model_dump(mode='json'),
        'harbor_startup_network_policy': 'public', 'actual_network_mode': 'none',
        'network_isolation_source': 'explicit services.main.network_mode:none in task compose',
        'egress_sidecar_enabled': False, 'host_mounts_requested': [],
        'docker_host': _socket(), 'docker_config': _config(), 'docker_image': img, 'project_name': name}


def _validate(row, name, folder, memory_bytes, image=None):
    host = row['HostConfig']
    labels = row['Config'].get('Labels') or {}
    if (row.get('Name', '').lstrip('/') != name
            or labels.get('benchmark.run_directory') != str(folder)
            or labels.get('benchmark.harbor_manager') != MANAGER
            or labels.get('com.docker.compose.project') != name
            or labels.get('com.docker.compose.service') != 'main'):
        raise RuntimeError('Container identity or ownership differs; refusing to manage it')
    caps = {x.upper().removeprefix('CAP_') for x in host.get('CapAdd') or []}
    drops = {x.upper().removeprefix('CAP_') for x in host.get('CapDrop') or []}
    expected_image = image or _image()
    actual_image = (row.get('Config') or {}).get('Image') or ''
    image_ok = (actual_image == expected_image) or (
        '/' not in expected_image and actual_image == f'localhost/{expected_image}'
    )
    nano_cpus = host.get('NanoCpus')
    cpu_quota = host.get('CpuQuota') or 0
    cpu_period = host.get('CpuPeriod') or 0
    cpu_ok = (
        nano_cpus == 1000000000
        or (not nano_cpus and cpu_quota > 0 and cpu_period > 0 and cpu_quota == cpu_period)
    )
    sec_opts = [str(x).strip().lower().replace('=', ':') for x in (host.get('SecurityOpt') or [])]
    nnp_ok = any(opt in ('no-new-privileges', 'no-new-privileges:true') for opt in sec_opts)
    seccomp_ok = not any(opt == 'seccomp:unconfined' for opt in sec_opts)
    if (not image_ok or host.get('NetworkMode') != 'none'
            or not cpu_ok or host.get('Memory') != memory_bytes
            or host.get('PidsLimit') != 256 or caps != set(CAPS) or drops != {'ALL'}
            or host.get('Privileged') or host.get('Binds') or row.get('Mounts')
            or host.get('Devices') or host.get('DeviceRequests')
            or host.get('PidMode') == 'host' or host.get('IpcMode') == 'host'
            or not nnp_ok or not seccomp_ok):
        raise RuntimeError('Actual Harbor container differs from the required isolation/resources')


def launch(name, folder, memory, *, image=None):
    """Create once through Harbor; reuse only a saved, inspected running container."""
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]*', name):
        raise ValueError('Harbor project/container name must use lowercase letters, digits and hyphens')
    folder = Path(folder).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    memory_bytes = _memory_bytes(memory)
    with _lock:
        path = folder / 'HARBOR_ENVIRONMENT.json'
        previous = read_json_any(path) if path.exists() else None
        environment, config = _environment(name, folder, memory_bytes, image=image)
        state = {**config, 'name': name, 'folder': str(folder), 'memory_bytes': memory_bytes}
        identifier = _find_name(name)
        if previous is not None:
            if (previous.get('phase') != 'READY' or previous.get('name') != name
                    or previous.get('memory_bytes') != memory_bytes or not identifier):
                raise RuntimeError('Saved Harbor lifecycle is closed, failed or unknown; refusing another start')
            row = _inspect(identifier)
            _validate(row, name, folder, memory_bytes, image=image)
            if row['Id'] != previous.get('container_id') or not row['State']['Running']:
                raise RuntimeError('Saved Harbor container is absent, changed or stopped')
            if len(_project_containers(name)) != 1:
                raise RuntimeError('Unexpected additional containers in this Harbor project')
            # Recreate only the host handle, never call Harbor.start on reuse:
            # start() first downs an existing project in Harbor 0.23.
            environment._use_prebuilt = True
            state.update(phase='READY', container_id=row['Id'], reused=True, inspect=row)
            _save(folder, state)
            _handles[row['Id']] = (environment, folder, state)
            return row['Id'], True
        if identifier or _project_containers(name):
            raise RuntimeError('Existing container/project has no matching lifecycle receipt; refusing takeover')
        state.update(phase='CREATING', reused=False)
        _save(folder, state)
        try:
            asyncio.run(environment.start(force_build=False))
            identifier = _find_name(name)
            if not identifier:
                raise RuntimeError('Harbor start returned without the expected main container')
            row = _inspect(identifier)
            state.update(container_id=row['Id'], inspect=row)
            _validate(row, name, folder, memory_bytes, image=image)
            if not row['State']['Running'] or len(_project_containers(name)) != 1:
                raise RuntimeError('Harbor main is not running alone')
        except Exception as error:
            state.update(phase='START_FAILED_OR_UNKNOWN', error_type=type(error).__name__, error=str(error))
            # A failed start is never retried or implicitly removed.
            try:
                identifier = _find_name(name)
                if identifier:
                    row = _inspect(identifier)
                    state.update(container_id=row['Id'], inspect=row)
            except Exception as inspect_error:
                state['inspect_error'] = str(inspect_error)
            _save(folder, state)
            raise
        state.update(phase='READY')
        _save(folder, state)
        _handles[row['Id']] = (environment, folder, state)
        return row['Id'], False


def _finish(identifier, preserve):
    with _lock:
        if identifier not in _handles:
            raise RuntimeError('No owned Harbor handle for this exact container')
        environment, folder, state = _handles[identifier]
        row = _inspect(identifier)
        _validate(row, state['name'], folder, state['memory_bytes'], image=state.get('docker_image'))
        if row['Id'] != identifier:
            raise RuntimeError('Container identity changed before Harbor cleanup')
        try:
            environment._keep_containers = preserve
            asyncio.run(environment.stop(delete=True))
            remaining = _find_name(state['name'])
            if preserve:
                if not remaining:
                    raise RuntimeError('Preserved Harbor container unexpectedly disappeared')
                row = _inspect(identifier)
                if row['State']['Running']:
                    raise RuntimeError('Harbor preserve returned but the container is still running')
                state.update(phase='PRESERVED_STOPPED', inspect=row, stop_succeeded=True)
            elif remaining or _project_containers(state['name']):
                raise RuntimeError('Harbor stop returned without removing the exact project')
            else:
                state.update(phase='CLOSED', container_absent=True,
                             staging_pruned=prune_harbor_staging(folder))
        except Exception as error:
            state.update(phase='STOP_FAILED_OR_UNKNOWN', error_type=type(error).__name__, error=str(error))
            _save(folder, state)
            raise
        _save(folder, state)
        if not preserve:
            del _handles[identifier]
        return True


def stop(identifier):
    return _finish(identifier, preserve=False)


def preserve(identifier):
    return _finish(identifier, preserve=True)
