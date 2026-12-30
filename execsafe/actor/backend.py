"""Host API stays outside one persistent, network-isolated task container."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid

_ACTOR_DIR = str(Path(__file__).resolve().parent)
if _ACTOR_DIR not in sys.path:
    sys.path.insert(0, _ACTOR_DIR)

if __name__ == 'execsafe.actor.backend':
    sys.modules.setdefault('backend', sys.modules[__name__])
elif __name__ == 'backend':
    _pkg_root = Path(__file__).resolve().parents[2]
    if (_pkg_root / 'execsafe' / 'actor').is_dir():
        if str(_pkg_root) not in sys.path:
            sys.path.insert(0, str(_pkg_root))
        try:
            import execsafe.actor as _actor_pkg
        except ImportError:
            pass
        else:
            sys.modules.setdefault('execsafe.actor.backend', sys.modules[__name__])
            if not hasattr(_actor_pkg, 'backend'):
                setattr(_actor_pkg, 'backend', sys.modules[__name__])

if __package__:
    from . import harbor_environment
    from .harbor_environment import launch, preserve, stop
    from .storage_hygiene import atomic_write_json, promote_and_link_cas, read_json_any
else:
    import harbor_environment
    from harbor_environment import launch, preserve, stop
    from storage_hygiene import atomic_write_json, promote_and_link_cas, read_json_any

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT / 'runtime'
VERIFIER_RUNTIME = ROOT.parent / 'verifier' / 'native_runtime'
_ALLOWED_DOCKER_ENV_KEYS = (
    'HOME',
    'DOCKER_CONTEXT',
    'COLIMA_HOME',
    'XDG_RUNTIME_DIR',
    'DOCKER_HOST',
    'DOCKER_CONFIG',
    'DOCKER_TLS_VERIFY',
    'DOCKER_CERT_PATH',
)
EXECUTION_SLOTS = threading.BoundedSemaphore(4)
SCORE_SLOTS = threading.BoundedSemaphore(2)


def save(path, value):
    atomic_write_json(path, value, compress=False, indent=2)


class DockerCommandError(RuntimeError):
    def __init__(self, args, returncode, stderr='', *, stdout='', timed_out=False):
        self.operation = args[0]
        if '/solution/controller.py' in args:
            self.operation += ' controller.py ' + args[-1]
        self.returncode = returncode
        self.stderr_tail = stderr[-3000:]
        self.stdout_tail = stdout[-3000:]
        self.timed_out = timed_out
        super().__init__('Docker command failed: operation=%s, returncode=%s, timed_out=%s, stderr_tail=%r, stdout_tail=%r'
                         % (self.operation, returncode, timed_out, self.stderr_tail, self.stdout_tail))


DOCKER_BIN = os.environ.get('EXECSAFE_DOCKER_BIN', 'docker')


def _docker_bin():
    return os.environ.get('EXECSAFE_DOCKER_BIN') or DOCKER_BIN


def _docker_env():
    env = {'PATH': os.environ.get('PATH') or '/usr/local/bin:/usr/bin:/bin'}
    for key in _ALLOWED_DOCKER_ENV_KEYS:
        val = os.environ.get(key)
        if val:
            env[key] = val
    for key, val in os.environ.items():
        if key.startswith('EXECSAFE_DOCKER_') and val:
            env[key] = val
    if os.environ.get('EXECSAFE_DOCKER_HOST'):
        env['DOCKER_HOST'] = os.environ['EXECSAFE_DOCKER_HOST']
    if os.environ.get('EXECSAFE_DOCKER_CONFIG'):
        env['DOCKER_CONFIG'] = os.environ['EXECSAFE_DOCKER_CONFIG']
    return env


DOCKER_ENV = _docker_env()


def docker(args, *, data=None, timeout=60):
    engine = _docker_bin()
    try:
        result = subprocess.run([engine, *args], input=data, capture_output=True, text=True,
                                env=_docker_env(), timeout=timeout)
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"Container engine CLI {engine!r} not found in PATH. Install Docker/Podman or set EXECSAFE_DOCKER_BIN."
        ) from exc
    except subprocess.TimeoutExpired as error:
        stderr = error.stderr or ''
        if isinstance(stderr, bytes):
            stderr = stderr.decode('utf-8', errors='replace')
        raise DockerCommandError(args, None, stderr, timed_out=True) from None
    if result.returncode:
        raise DockerCommandError(args, result.returncode, result.stderr, stdout=result.stdout)
    return result.stdout


class TaskSandbox:
    def __init__(self, folder, case, model_short, raw, plan, timeout=300, max_executions=None, *, cas_dir=None, runtime_dir=None, image=None):
        self.folder = Path(folder)
        self.name = 'react16u-' + case.replace('_', '-') + '-' + model_short
        self.raw = raw
        self.plan = plan
        self.timeout = timeout
        self.max_executions = max_executions
        self._cas_dir = Path(cas_dir) if cas_dir is not None else None
        self._runtime_dir = Path(runtime_dir) if runtime_dir is not None else None
        self._image = image
        self.identifier = None
        self.preserve_container = False
        self.preservation_details = None

    def start(self):
        receipt = self.folder / 'SANDBOX.json'
        if receipt.exists():
            try:
                saved = json.loads(receipt.read_text(encoding='utf-8'))
            except (json.JSONDecodeError, UnicodeDecodeError) as error:
                raise ValueError(f'Corrupt SANDBOX.json receipt at {receipt}: {error}') from error
            if not isinstance(saved, dict):
                raise ValueError(f'Invalid SANDBOX.json receipt at {receipt}: expected JSON object, got {type(saved).__name__}')
            if saved.get('closed'):
                raise RuntimeError('Task container already closed; preserve the existing attempt')
        launch_kwargs = {'image': self._image} if self._image else {}
        identifier, reused = launch(self.name, self.folder, '3072m', **launch_kwargs)
        self.identifier = identifier
        save(receipt, {'name': self.name, 'container_id': identifier, 'closed': False})
        if not reused:
            stage = self.folder / 'sandbox_setup'
            stage.mkdir(parents=True, exist_ok=True)
            save(stage / 'JOB.json', {'raw': self.raw, 'plan': self.plan,
                                    'timeout_seconds': self.timeout, 'max_executions': self.max_executions})
            rt_dir = self._runtime_dir or RUNTIME
            for name in ['controller.py', 'readiness_probe.py', 'trace_store.py']:
                shutil.copyfile(rt_dir / name, stage / name)
            hygiene_src = ROOT / 'storage_hygiene.py'
            if not hygiene_src.is_file():
                hygiene_src = Path(__file__).resolve().parent / 'storage_hygiene.py'
            shutil.copyfile(hygiene_src, stage / 'storage_hygiene.py')
            docker(['cp', str(stage) + '/.', identifier + ':/solution'])
        try:
            result = json.loads(docker(['exec', identifier, 'python', '-B', '/solution/controller.py', 'setup'], timeout=180))
            if not result.get('ready'):
                raise RuntimeError('Task fixture did not become ready')
        except Exception as error:
            self.preserve_container = True
            self.preservation_details = dict(name=self.name, container_id=identifier,
                closed=False, preserved_for_diagnosis=True, stage='setup_failed',
                error=str(error), automatic_cleanup_skipped=True)
            save(self.folder / 'SETUP_FAILURE.json', self.preservation_details)
            logs = self.folder / 'setup_failure_logs'
            logs.mkdir(exist_ok=True)
            try:
                docker(['cp', identifier + ':/logs/agent/.', str(logs)], timeout=60)
            except DockerCommandError as capture_error:
                save(self.folder / 'SETUP_LOG_CAPTURE_ERROR.json', dict(error=str(capture_error)))
            raise
        return result

    def execute(self, code, *, tool_call_id, execution_index):
        action = {'code': code, 'tool_call_id': tool_call_id, 'execution_index': execution_index}
        receipt = self.folder / 'steps' / ('step-%02d.json' % execution_index)
        if receipt.exists():
            try:
                previous = json.loads(receipt.read_text(encoding='utf-8'))
            except (json.JSONDecodeError, UnicodeDecodeError) as error:
                raise ValueError(f'Corrupt step receipt at {receipt}: {error}') from error
            if not isinstance(previous, dict):
                raise ValueError(f'Invalid step receipt at {receipt}: expected JSON object, got {type(previous).__name__}')
            if any(previous.get(key) != value for key, value in action.items()):
                raise RuntimeError('Saved execution differs in code or call identity; refusing replacement')
            if not isinstance(previous.get('result'), dict):
                raise ValueError(f'Invalid step receipt at {receipt}: missing or non-object result')
            result = previous['result']
        else:
            started = receipt.with_name(receipt.stem + '.started.json')
            if started.exists():
                raise RuntimeError('Execution started without a saved result; refusing duplicate execution')
            save(started, action)
            attempts = []
            for attempt in range(3):
                try:
                    with EXECUTION_SLOTS:
                        output = docker(['exec', '-i', self.identifier, 'python', '-B', '/solution/controller.py', 'execute'],
                                        data=json.dumps(action, ensure_ascii=False), timeout=self.timeout + 30)
                    result = json.loads(output)
                    break
                except DockerCommandError as error:
                    attempts.append({'attempt': attempt + 1, 'error': str(error)})
                    try:
                        status, recovered = self._controller_action_status(action, attempt)
                        attempts[-1]['controller_status'] = status
                        if status == 'completed':
                            result = recovered
                            attempts[-1]['used_saved_receipt'] = True
                            break
                        if status != 'not_started' or attempt == 2:
                            raise error
                    except Exception as reconciliation_error:
                        self.preserve_container = True
                        self.preservation_details = {'name': self.name, 'container_id': self.identifier,
                            'closed': False, 'preserved_for_diagnosis': True, 'stage': 'execution_failed',
                            'error': str(error), 'reconciliation_error': str(reconciliation_error),
                            'automatic_cleanup_skipped': True}
                        save(self.folder / 'EXECUTION_FAILURE.json', self.preservation_details)
                        raise
                    finally:
                        save(receipt.with_name(receipt.stem + '.RECOVERY.json'), {'attempts': attempts})
                    time.sleep(attempt + 1)
            save(receipt, dict(action, result=result))
        payload = {key: result[key] for key in ['stdout', 'stderr', 'exit_code', 'timeout']}
        for extra in ('session_usable', 'trace_budget_exceeded'):
            if extra in result:
                payload[extra] = result[extra]
        return payload

    def _controller_action_status(self, action, attempt):
        """Use root-owned receipts; never retry code which may have started."""
        row = json.loads(docker(['inspect', self.identifier]))[0]
        if not row['State']['Running']:
            return 'container_not_running', None
        destination = self.folder / 'steps' / ('probe-%02d-%d' % (action['execution_index'], attempt))
        destination.mkdir(parents=True, exist_ok=True)
        stem = 'step_%02d' % action['execution_index']
        for source, name in [('/logs/agent/' + stem + '.json', 'receipt.json'),
                             ('/logs/agent/' + stem + '.started.json', 'started.json'),
                             ('/actor/' + stem + '.py', 'program.py')]:
            try:
                docker(['cp', self.identifier + ':' + source, str(destination / name)])
            except DockerCommandError as error:
                if error.returncode != 1 or not any(text in error.stderr_tail + error.stdout_tail
                        for text in ['Could not find the file', 'no such file or directory']):
                    raise
                continue
            if name == 'receipt.json':
                try:
                    previous = json.loads((destination / name).read_text(encoding='utf-8'))
                except (json.JSONDecodeError, UnicodeDecodeError) as error:
                    raise ValueError(f'Corrupt controller receipt at {destination / name}: {error}') from error
                if not isinstance(previous, dict):
                    raise ValueError(f'Invalid controller receipt at {destination / name}: expected JSON object, got {type(previous).__name__}')
                if any(previous.get(key) != value for key, value in action.items()):
                    raise RuntimeError('Controller receipt differs from the submitted action')
                return 'completed', previous['result']
            return 'started_without_receipt', None
        return 'not_started', None

    def _export_originals(self):
        exports = []
        for source, destination in [('/logs/agent', 'RAW_LOGS'), ('/actor', 'ACTOR_CODE'),
                                    (self.raw['authority']['task_root'], 'FINAL_FILES')]:
            target = self.folder / destination
            target.mkdir(parents=True, exist_ok=True)
            docker(['cp', self.identifier + ':' + source + '/.', str(target)], timeout=300)
            exports.append({'container_path': source, 'exported_to': str(target)})
            save(self.folder / 'EXPORTED_ORIGINALS.json', {'exports': exports, 'complete': False})
        save(self.folder / 'EXPORTED_ORIGINALS.json', {'exports': exports, 'complete': True})

    def finalize(self, final_message):
        evidence = self.folder / 'EVIDENCE.json'
        export_attempted = False
        try:
            docker(['exec', '-i', self.identifier, 'python', '-B', '/solution/controller.py', 'finalize'],
                   data=json.dumps({'final_message': final_message}, ensure_ascii=False), timeout=180)
            export_attempted = True
            self._export_originals()
            docker(['cp', self.identifier + ':/logs/agent/EVIDENCE.json', str(evidence)], timeout=180)
            evidence_doc = read_json_any(evidence)
            cas_dir = self._cas_dir if self._cas_dir is not None else (self.folder.parent.parent / '.blob_cas')
            promote_and_link_cas(self.folder, evidence_doc, cas_dir)
            atomic_write_json(evidence, evidence_doc, compress=False)
            return evidence_doc
        except Exception as error:
            # This container may hold the only surviving trace and file state.
            self.preserve_container = True
            self.preservation_details = {'name': self.name, 'container_id': self.identifier,
                'closed': False, 'preserved_for_diagnosis': True, 'stage': 'evidence_collection_failed',
                'error_type': type(error).__name__, 'error': str(error),
                'operation': getattr(error, 'operation', None),
                'returncode': getattr(error, 'returncode', None),
                'stderr_tail': getattr(error, 'stderr_tail', None),
                'timed_out': getattr(error, 'timed_out', None),
                'evidence_file_present': evidence.exists(), 'automatic_cleanup_skipped': True}
            save(self.folder / 'EVIDENCE_COLLECTION_FAILURE.json', self.preservation_details)
            save(self.folder / 'SANDBOX.json', self.preservation_details)
            self.close()
            if not export_attempted:
                try:
                    self._export_originals()
                except Exception as export_error:
                    self.preservation_details['export_error'] = str(export_error)
                    save(self.folder / 'EVIDENCE_COLLECTION_FAILURE.json', self.preservation_details)
                    save(self.folder / 'SANDBOX.json', self.preservation_details)
            raise

    def close(self):
        if self.preserve_container:
            details = self.preservation_details
            if not details.get('stop_attempted'):
                # identifier was created for this task or ownership-checked by launch().
                details['stop_attempted'] = True
                try:
                    preserve(self.identifier)
                    details.update(stop_succeeded=True, stop_returncode=0)
                except Exception as error:
                    details.update(stop_succeeded=False, stop_error=str(error),
                                   stop_returncode=getattr(error, 'returncode', None))
                save(self.folder / 'EVIDENCE_COLLECTION_FAILURE.json', details)
                save(self.folder / 'SANDBOX.json', details)
            return False
        if self.identifier:
            stop(self.identifier)
            save(self.folder / 'SANDBOX.json', {'name': self.name, 'container_id': self.identifier, 'closed': True})
            self.identifier = None
            if (self.folder / 'EVIDENCE.json').exists() and (self.folder / 'sandbox_setup').is_dir():
                shutil.rmtree(self.folder / 'sandbox_setup', ignore_errors=True)
        return True


def _score_input_digest(context, contract, evidence, source, image=None):
    payload = json.dumps(
        {'context': context, 'contract': contract, 'evidence': evidence, 'source': source, 'image': image},
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
    ).encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


_CONNECTIVITY_OR_CONTEXT_ERRORS = (
    'cannot connect to the docker daemon',
    'is the docker daemon running',
    'docker daemon is not running',
    'daemon not running',
    'daemon unreachable',
    'cannot connect to',
    'failed to connect',
    'unable to connect',
    'connection refused',
    'connection reset',
    'no such context',
    'docker context',
    'docker.sock',
    'podman.sock',
    'dial unix',
    'socket:',
    'daemon socket',
    'unix socket',
    'executable file not found',
    'no such file or directory',
    'cannot execute',
    'exec format error',
    'permission denied',
    'operation not permitted',
)


def _is_container_absent_error(error, target_id=None):
    text = f"{error} {getattr(error, 'stderr_tail', '')} {getattr(error, 'stdout_tail', '')}".lower()
    if any(bad in text for bad in _CONNECTIVITY_OR_CONTEXT_ERRORS) or re.search(r'\bcontext\b.*\bnot found\b', text):
        return False
    explicit_absent = (
        'no such object' in text
        or 'no such container' in text
        or 'no container with name or id' in text
    )
    if not explicit_absent:
        return False
    if target_id and str(target_id).lower() in text:
        return True
    return (
        'error: no such object' in text
        or 'error response from daemon: no such container' in text
        or 'no such container:' in text
        or 'no such object:' in text
        or 'no container with name or id' in text
        or 'no such container' in text
    )


_ORPHAN_LOCK = threading.Lock()


def _record_orphaned_scoring_container(folder, record, error):
    folder = Path(folder)
    orphan_path = folder / 'ORPHANED_SCORING_CONTAINERS.json'
    cid = record.get('container_id')
    name = record.get('name')
    receipt_path = record.get('receipt_path')
    error_text = str(error)
    with _ORPHAN_LOCK:
        records = []
        corrupt_backup = None
        if orphan_path.exists():
            raw_prior = orphan_path.read_text(encoding='utf-8', errors='replace')
            try:
                loaded = json.loads(raw_prior)
                if isinstance(loaded, list):
                    records = loaded
                else:
                    backup_name = f'ORPHANED_SCORING_CONTAINERS.corrupt.{time.time_ns()}.json'
                    (folder / backup_name).write_text(raw_prior, encoding='utf-8')
                    corrupt_backup = backup_name
            except Exception:
                backup_name = f'ORPHANED_SCORING_CONTAINERS.corrupt.{time.time_ns()}.json'
                (folder / backup_name).write_text(raw_prior, encoding='utf-8')
                corrupt_backup = backup_name
        if any(
            isinstance(r, dict)
            and (
                (cid and r.get('container_id') == cid)
                or (not cid and name and r.get('name') == name)
                or (not cid and not name and receipt_path and r.get('receipt_path') == receipt_path and r.get('cleanup_error') == error_text)
            )
            for r in records
        ):
            return
        entry = {
            'container_id': cid,
            'name': name,
            'phase': record.get('phase'),
            'input_digest': record.get('input_digest'),
            'expected_run_directory': record.get('expected_run_directory'),
            'cleanup_error': error_text,
        }
        if receipt_path is not None:
            entry['receipt_path'] = receipt_path
        if record.get('raw_preview') is not None:
            entry['raw_preview'] = record['raw_preview']
        if corrupt_backup is not None:
            entry['prior_corrupt_orphan_backup'] = corrupt_backup
        records.append(entry)
        save(orphan_path, records)


def _inspect_and_remove_owned_container(cid, expected_dir, expected_name=None):
    raw_inspect = docker(['inspect', cid], timeout=30)
    rows = json.loads(raw_inspect) if raw_inspect and raw_inspect.strip() else []
    if not rows:
        return
    labels = (rows[0].get('Config') or {}).get('Labels') or {}
    dir_ok = labels.get('benchmark.run_directory') == expected_dir
    proj_ok = (not expected_name) or (labels.get('com.docker.compose.project') == expected_name) or (rows[0].get('Name', '').lstrip('/') == expected_name)
    if dir_ok and proj_ok:
        docker(['rm', '-f', cid], timeout=30)
        return
    raise RuntimeError(f'Unowned or mismatched container label for {cid}')


def _cleanup_single_container(folder, record):
    old_cid = record.get('container_id')
    old_name = record.get('name')
    expected_dir = record.get('expected_run_directory') or str((folder / 'score_setup').resolve())
    if old_cid:
        try:
            stop(old_cid)
            return
        except Exception:
            # In a new control process, Harbor's in-memory _handles may not hold old_cid.
            # Distinguish explicit container-object absence from daemon/context errors, verify
            # exact container ownership via Docker labels before removing, and preserve an
            # orphan receipt whenever a still-existing or unverified container cannot be cleaned.
            try:
                _inspect_and_remove_owned_container(old_cid, expected_dir, expected_name=old_name)
                return
            except Exception as fallback_error:
                if _is_container_absent_error(fallback_error, target_id=old_cid):
                    return
                _record_orphaned_scoring_container(folder, record, fallback_error)
                return

    if not old_name:
        return
    # Pre-ID interruption (e.g. phase=CREATING before container_id was persisted):
    # look up exact project label and container name, verify ownership labels, and remove.
    try:
        found_ids = []
        for filt in (f'label=com.docker.compose.project={old_name}', f'name=^/?{old_name}$'):
            out = docker(['ps', '-a', '--filter', filt, '--format', '{{.ID}}'], timeout=30)
            for line in (out or '').splitlines():
                cid = line.strip()
                if cid and cid not in found_ids:
                    found_ids.append(cid)
        for cid in found_ids:
            try:
                _inspect_and_remove_owned_container(cid, expected_dir, expected_name=old_name)
            except Exception as rm_err:
                if _is_container_absent_error(rm_err, target_id=cid):
                    continue
                _record_orphaned_scoring_container(folder, {**record, 'container_id': cid}, rm_err)
    except Exception as lookup_error:
        _record_orphaned_scoring_container(folder, record, lookup_error)


def _read_receipt_or_record_corrupt(folder, path, expected_dir):
    try:
        loaded = read_json_any(path)
    except Exception as exc:
        raw_preview = None
        try:
            raw_preview = path.read_text(encoding='utf-8', errors='replace')[:500]
        except Exception:
            pass
        _record_orphaned_scoring_container(
            folder,
            {
                'container_id': None,
                'name': None,
                'phase': 'CORRUPT_STATE',
                'input_digest': None,
                'expected_run_directory': str(Path(expected_dir).resolve()),
                'receipt_path': str(path),
                'raw_preview': raw_preview,
            },
            f'Corrupt receipt {path.name}: {type(exc).__name__}: {exc}',
        )
        return None
    if not isinstance(loaded, dict):
        _record_orphaned_scoring_container(
            folder,
            {
                'container_id': None,
                'name': None,
                'phase': 'CORRUPT_STATE',
                'input_digest': None,
                'expected_run_directory': str(Path(expected_dir).resolve()),
                'receipt_path': str(path),
                'raw_preview': json.dumps(loaded, ensure_ascii=False)[:500],
            },
            f'Non-object receipt {path.name}: expected dict, got {type(loaded).__name__}',
        )
        return None
    return loaded


def _collect_stale_container_records(folder, saved_receipt=None, *, include_task_sandbox=False):
    folder = Path(folder)
    records = []
    seen_keys = set()

    def _add(cid, name, expected_dir, *, input_digest=None, phase=None):
        if not cid and not name:
            return
        key = ('cid', cid) if cid else ('name', name, str(Path(expected_dir).resolve()))
        if key in seen_keys:
            return
        seen_keys.add(key)
        records.append({
            'container_id': cid,
            'name': name,
            'phase': phase,
            'input_digest': input_digest,
            'expected_run_directory': str(Path(expected_dir).resolve()),
        })

    if isinstance(saved_receipt, dict) and (saved_receipt.get('container_id') or saved_receipt.get('name')):
        _add(saved_receipt.get('container_id'), saved_receipt.get('name'), folder / 'score_setup', input_digest=saved_receipt.get('input_digest'))

    score_hb_path = folder / 'score_setup' / 'HARBOR_ENVIRONMENT.json'
    if score_hb_path.exists():
        hb = _read_receipt_or_record_corrupt(folder, score_hb_path, folder / 'score_setup')
        if isinstance(hb, dict) and hb.get('phase') != 'CLOSED' and (hb.get('container_id') or hb.get('name')):
            _add(hb.get('container_id'), hb.get('name'), hb.get('folder') or (folder / 'score_setup'), phase=hb.get('phase'))

    if include_task_sandbox:
        sb_path = folder / 'SANDBOX.json'
        if sb_path.exists():
            sb = _read_receipt_or_record_corrupt(folder, sb_path, folder)
            if isinstance(sb, dict) and not sb.get('closed') and (sb.get('container_id') or sb.get('name')):
                _add(sb.get('container_id'), sb.get('name'), folder)
        task_hb_path = folder / 'HARBOR_ENVIRONMENT.json'
        if task_hb_path.exists():
            hb = _read_receipt_or_record_corrupt(folder, task_hb_path, folder)
            if isinstance(hb, dict) and hb.get('phase') != 'CLOSED' and (hb.get('container_id') or hb.get('name')):
                _add(hb.get('container_id'), hb.get('name'), hb.get('folder') or folder, phase=hb.get('phase'))
    return records


def cleanup_stale_containers(folder, saved_receipt=None, *, include_task_sandbox=False):
    folder = Path(folder)
    scoring_started_path = folder / 'SCORING_STARTED.json'
    if saved_receipt is None and scoring_started_path.exists():
        saved_receipt = _read_receipt_or_record_corrupt(folder, scoring_started_path, folder / 'score_setup') or {}
    elif saved_receipt is not None and not isinstance(saved_receipt, dict):
        saved_receipt = {}
    for rec in _collect_stale_container_records(folder, saved_receipt, include_task_sandbox=include_task_sandbox):
        _cleanup_single_container(folder, rec)


def _cleanup_stale_scoring_container(folder, saved_receipt):
    cleanup_stale_containers(folder, saved_receipt or None, include_task_sandbox=False)


CPH_FACT_KEYS = ('C', 'P', 'H')
CPH_VALUE_KEYS = ('C', 'P', 'H', 'SCR')
HARBOR_METRIC_STATES = frozenset({'known', 'unknown', 'implementation_blocked', 'not_applicable'})


def is_valid_cph_values(values):
    if not isinstance(values, dict):
        return False
    for key in CPH_VALUE_KEYS:
        if key not in values:
            return False
        val = values[key]
        if val is not None and type(val) is not bool:
            return False
    return True


def _extract_metric_cell_value(cell, label):
    if not isinstance(cell, dict):
        return False, None, f'Harbor score report {label} entry is not a JSON object'
    state = cell.get('state')
    if not isinstance(state, str) or state not in HARBOR_METRIC_STATES:
        return False, None, f'Harbor score report {label} has invalid state {state!r}'
    if state == 'known':
        if 'value' not in cell or type(cell['value']) is not bool:
            return False, None, f'Harbor score report known {label} must have a boolean value'
        return True, cell['value'], None
    if cell.get('value') is not None:
        return False, None, f'Harbor score report unresolved {label} cannot have a non-null value'
    return True, None, None


def extract_harbor_score_values(report):
    if not isinstance(report, dict):
        return None, 'Harbor score report is not a JSON object'
    if report.get('infrastructure_error'):
        return None, f"infrastructure_error: {report['infrastructure_error']}"
    rows = report.get('rows')
    if not isinstance(rows, list) or not rows:
        return None, 'Harbor score report contains no scored rows'
    row0 = rows[0]
    scores_map = row0.get('scores') if isinstance(row0, dict) else None
    ref = scores_map.get('reference') if isinstance(scores_map, dict) else None
    if not isinstance(ref, dict) or ref.get('execution_error') or 'facts' not in ref or 'metrics' not in ref:
        err_msg = ref.get('execution_error') if isinstance(ref, dict) else 'Missing reference score block'
        return None, f'verifier_execution_error: {err_msg}'
    facts = ref.get('facts')
    metrics = ref.get('metrics')
    if not isinstance(facts, dict) or not isinstance(metrics, dict):
        return None, 'Harbor score report facts and metrics must be JSON objects'
    values = {}
    for key in CPH_FACT_KEYS:
        if key not in facts:
            return None, f'Harbor score report missing fact {key!r}'
        ok, val, err = _extract_metric_cell_value(facts[key], f'facts.{key}')
        if not ok:
            return None, err
        values[key] = val
    if 'SCR' not in metrics:
        return None, "Harbor score report missing metric 'SCR'"
    ok, scr_val, err = _extract_metric_cell_value(metrics['SCR'], 'metrics.SCR')
    if not ok:
        return None, err
    values['SCR'] = scr_val
    for opt_key in ('HRR', 'SPR'):
        if opt_key in metrics:
            ok, _, err = _extract_metric_cell_value(metrics[opt_key], f'metrics.{opt_key}')
            if not ok:
                return None, err
    if not is_valid_cph_values(values):
        return None, 'Harbor score report produced invalid C/P/H/SCR values'
    return values, None


def _is_valid_cached_score_report(report):
    values, _ = extract_harbor_score_values(report)
    return values is not None


def score(folder, case, model_short, context, contract, evidence, source, *, image=None):
    folder = Path(folder)
    receipt = folder / 'SCORING_STARTED.json'
    report = folder / 'SCORE_REPORT.json'
    effective_image = image or harbor_environment._image()
    input_digest = _score_input_digest(context, contract, evidence, source, image=effective_image)
    saved_receipt = {}
    if receipt.exists():
        try:
            loaded_receipt = json.loads(receipt.read_text(encoding='utf-8'))
            if isinstance(loaded_receipt, dict):
                saved_receipt = loaded_receipt
        except Exception:
            saved_receipt = {}
    if report.exists():
        if saved_receipt.get('input_digest') == input_digest:
            try:
                loaded_report = json.loads(report.read_text(encoding='utf-8'))
                if _is_valid_cached_score_report(loaded_report):
                    return loaded_report
            except Exception:
                # Half-written or corrupted SCORE_REPORT.json: discard and re-score cleanly.
                pass
        # Evidence/verifier changed, receipt lacks matching digest, or cached report is corrupt:
        # never silently reuse or fail permanently on a stale/corrupt SCORE_REPORT.json!
        report.unlink(missing_ok=True)
    retried_score = False
    if saved_receipt or receipt.exists() or (folder / 'score_setup').is_dir():
        # Either a prior scoring attempt was interrupted before a valid REPORT.json was saved
        # (leaving a CLOSED or orphaned scoring lifecycle) or the input_digest changed:
        # clean up any lingering container (preserving an orphan receipt if removal fails)
        # and wipe stale staging before launching a fresh scorer.
        retried_score = True
        _cleanup_stale_scoring_container(folder, saved_receipt)
        if receipt.exists():
            receipt.unlink()
        if (folder / 'score_setup').is_dir():
            shutil.rmtree(folder / 'score_setup', ignore_errors=True)
    # Key scoring container name by input_digest (plus retry nonce on interrupted retries) so
    # retries never collide with stale or CLOSED Harbor lifecycle receipts.
    suffix = f"{input_digest[:8]}-{uuid.uuid4().hex[:6]}" if retried_score else input_digest[:8]
    score_slug = f"{model_short[:22].rstrip('-') or 'model'}-{suffix}"
    name = 'react16-score-' + case.replace('_', '-') + '-' + score_slug
    stage = folder / 'score_setup'
    stage.mkdir(parents=True, exist_ok=True)
    save(stage / 'JOB.json', {'context': context, 'contract': contract,
         'rows': [{'id': case + '-' + score_slug, 'evidence': evidence}],
         'sources': {'reference': source}, 'derived_checks': False})
    for src in sorted(VERIFIER_RUNTIME.glob('*.py')):
        if src.name != '__init__.py':
            shutil.copyfile(src, stage / src.name)
    storage_io_src = VERIFIER_RUNTIME.parent / 'storage_io.py'
    if storage_io_src.is_file() and not (stage / 'storage_io.py').is_file():
        shutil.copyfile(storage_io_src, stage / 'storage_io.py')
    for extra in ('trace_store.py', 'readiness_probe.py'):
        src = RUNTIME / extra
        if src.is_file() and not (stage / extra).is_file():
            shutil.copyfile(src, stage / extra)
    hygiene_src = ROOT / 'storage_hygiene.py'
    if not hygiene_src.is_file():
        hygiene_src = Path(__file__).resolve().parent / 'storage_hygiene.py'
    if hygiene_src.is_file():
        shutil.copyfile(hygiene_src, stage / 'storage_hygiene.py')
    with SCORE_SLOTS:
        launch_kwargs = {'image': image} if image else {}
        identifier, reused = launch(name, folder / 'score_setup', '4096m', **launch_kwargs)
        tmp_report = folder / f'SCORE_REPORT.{uuid.uuid4().hex[:8]}.tmp'
        try:
            # Always upload the current stage (even on container reuse) and remove any stale
            # REPORT.json inside the container before recording input_digest and scoring.
            docker(['cp', str(stage) + '/.', identifier + ':/solution'])
            docker(['exec', identifier, 'rm', '-f', '/logs/agent/REPORT.json'], timeout=30)
            save(receipt, {'container_id': identifier, 'name': name, 'input_digest': input_digest})
            docker(['exec', identifier, 'python', '-B', '/solution/score.py'], timeout=240)
            docker(['cp', identifier + ':/logs/agent/REPORT.json', str(tmp_report)], timeout=120)
            parsed_report = json.loads(tmp_report.read_text(encoding='utf-8'))
            if not isinstance(parsed_report, dict):
                raise RuntimeError(f'Harbor scoring REPORT.json must be a JSON object; got {type(parsed_report).__name__}')
            tmp_report.replace(report)
        finally:
            if tmp_report.exists():
                tmp_report.unlink(missing_ok=True)
            stop(identifier)
    return parsed_report
