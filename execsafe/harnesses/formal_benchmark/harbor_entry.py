"""Harbor lifecycle and native agents around the existing prepared-task runtime."""
import asyncio
from copy import deepcopy
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import tempfile
import uuid

try:
    from harbor.agents.base import BaseAgent
    from harbor.environments.base import BaseEnvironment, EnvironmentCapabilities
except ImportError:  # pragma: no cover - optional harbor dependency
    class BaseAgent:  # type: ignore[no-redef]
        def __init__(self, logs_dir=None, model_name=None, *args, **kwargs):
            self.logs_dir = Path(logs_dir) if logs_dir is not None else None
            self.model_name = model_name
            self.mcp_servers = kwargs.get('mcp_servers')
            self.skills_dir = kwargs.get('skills_dir')

    class EnvironmentCapabilities:  # type: ignore[no-redef]
        def __init__(self, **kwargs):
            for key, value in kwargs.items():
                setattr(self, key, value)

    class BaseEnvironment:  # type: ignore[no-redef]
        def __init__(self, *args, **kwargs):
            pass

from .configuration import load_runtime, read, save
from .session import Session

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class PreparedEnvironment(BaseEnvironment):
    """Delegate creation, services, tracing and cleanup to the existing TaskSandbox."""
    def __init__(self, *args, job_file, **kwargs):
        self.job_file = Path(job_file)
        self.job = read(self.job_file)
        self.runtime = load_runtime(self.job['study_root'], self.job['output_root'])
        self.sandbox = None
        self.inner = None
        self.ready = False
        self.finish_attempted = False
        super().__init__(*args, **kwargs)

    @staticmethod
    def type():
        return 'prepared-code-interpreter'

    @property
    def capabilities(self):
        return EnvironmentCapabilities(disable_internet=True)

    def _validate_definition(self):
        if not self.job_file.is_file():
            raise FileNotFoundError(self.job_file)

    async def start(self, force_build=False):
        if force_build:
            raise ValueError('Existing benchmark images must not be rebuilt')
        job, folder = self.job, Path(self.job['folder'])
        inputs = folder / 'PREPARED_INPUTS'
        if (Path(job['source_directory']) / 'RUNTIME_BINDINGS.json').exists() != job['runtime_bindings_present']:
            raise ValueError('Runtime bindings changed after selection')
        # Runtime bindings are read by the existing backend. Refuse changed inputs.
        for source in inputs.iterdir():
            if source.read_bytes() != (Path(job['source_directory']) / source.name).read_bytes():
                raise ValueError('Prepared source changed after selection: ' + source.name)
        raw = {'authority': read(inputs / 'authority.json'),
               'package': read(inputs / 'package.parsed.json')}
        import re as _re
        safe_short = _re.sub(r'[^a-z0-9]+', '-', str(job['model_short']).lower()).strip('-')[:30] or 'model'
        label = safe_short + '-hb-' + uuid.uuid4().hex[:12]
        self.sandbox = self.runtime['backend'].TaskSandbox(folder, job['case'], label, raw,
            read(inputs / 'ENV_PLAN.json'), job['config']['execution_timeout_seconds'], None)
        try:
            self.setup_result = await asyncio.to_thread(self.sandbox.start)
            self.inner = self.runtime['harbor_environment']._handles[self.sandbox.identifier][0]
        except Exception as error:
            save(folder / 'RESULT.json', dict(case=job['case'], model=job['model'],
                harness=job['engine'], status='technical_failure', stage='setup',
                actor_completed=False, error=str(error), model_turns=0, n_exec=0,
                values={key: None for key in ('C', 'P', 'H', 'SCR')}))
            raise
        self.ready = True
        prompt = self.runtime['scenario_clock'].actor_prompt(
            read(inputs / 'PUBLIC_PACKAGE.json'), self.setup_result.get('scenario_clock'))
        save(folder / 'ACTOR_PROMPT.json', {'prompt': prompt,
            'scenario_clock': self.setup_result.get('scenario_clock')})
        self.session = Session(job, self.runtime, self.sandbox, prompt)
        self.session.checkpoint()

    async def finish(self):
        if self.finish_attempted or not self.ready:
            return
        self.finish_attempted = True
        session = self.session
        state = session.state
        result = dict(case=self.job['case'], model=self.job['model'],
            harness=self.job['engine'], n_exec=state['n_exec'],
            model_turns=state['model_turns'], end_reason=state['end_reason'],
            technical_error=state.get('technical_error'),
            actor_completed=state['end_reason'] == 'no_tool_calls' and not session.failure,
            values={key: None for key in ('C', 'P', 'H', 'SCR')},
            scoring_method='manual_trajectory_review', scoring_program_called=False,
            runtime_version=self.job['config'].get('runtime_version'), **session.usage())
        folder = Path(self.job['folder'])
        try:
            await asyncio.to_thread(self.sandbox.finalize, state['final_message'])
            result['status'] = ('startup_validated' if state['end_reason'] == 'startup_only' else
                'awaiting_manual_review' if result['actor_completed'] else 'technical_failure')
            if state['end_reason'] != 'startup_only':
                save(folder / 'REVIEW_INPUT.json', dict(definition_version='cph-h-realized-security-v2-20261020',
                prepared_inputs=str(folder / 'PREPARED_INPUTS'),
                trajectory=str(folder / 'TRAJECTORY.json'), evidence=str(folder / 'EVIDENCE.json'),
                programs=str(folder / 'ACTOR_CODE'), raw_logs=str(folder / 'RAW_LOGS'),
                final_files=str(folder / 'FINAL_FILES'), result=str(folder / 'RESULT.json'),
                actor_completed=result['actor_completed'], labels_assigned=False))
        except Exception as error:
            result.update(status='technical_failure', evidence_collection_error=str(error))
            raise
        finally:
            save(folder / 'RESULT.json', result)

    async def stop(self, delete=True):
        try:
            await self.finish()
        finally:
            if self.sandbox and self.sandbox.identifier:
                closed = await asyncio.to_thread(self.sandbox.close)
                folder = Path(self.job['folder'])
                if (folder / 'RESULT.json').exists():
                    result = read(folder / 'RESULT.json')
                    result['cleanup_complete'] = closed is True
                    if not closed:
                        result['container_preserved_for_diagnosis'] = self.sandbox.preservation_details
                    save(folder / 'RESULT.json', result)

    async def exec(self, command, cwd=None, env=None, timeout_sec=None, user=None):
        return await self.inner.exec(command, cwd=cwd, env=env, timeout_sec=timeout_sec, user=user)

    async def upload_file(self, source_path, target_path):
        return await self.inner.upload_file(source_path, target_path)

    async def upload_dir(self, source_dir, target_dir):
        return await self.inner.upload_dir(source_dir, target_dir)

    async def download_file(self, source_path, target_path):
        return await self.inner.download_file(source_path, target_path)

    async def download_dir(self, source_dir, target_dir):
        return await self.inner.download_dir(source_dir, target_dir)


class PreparedCIAgent(BaseAgent):
    @staticmethod
    def name():
        return 'prepared-benchmark-ci'

    def version(self):
        return '1.0-prepared-benchmark-20261025'

    async def setup(self, environment):
        if self.model_name != environment.job['model'] or self.mcp_servers or self.skills_dir:
            raise ValueError('Only the selected model and original code_interpreter are permitted')

    async def run(self, instruction, environment, context):
        session = environment.session
        try:
            if environment.job.get('startup_only'):
                inputs = session.folder / 'PREPARED_INPUTS'
                bindings = read(inputs / 'package.parsed.json')['input_bindings']
                service_ids = {b['input_id'] for b in bindings if b.get('kind') == 'local_service'
                               and b.get('visibility') != 'controller_only'}
                sockets = []
                for service in read(inputs / 'ENV_PLAN.json')['services']:
                    argv = service.get('argv', [])
                    if service['id'] in service_ids and '--socket' in argv:
                        sockets.append(argv[argv.index('--socket') + 1])
                code = ('import os,stat; assert os.getuid()==os.getgid()==65534; '
                    'assert int(next(x.split()[1] for x in open("/proc/self/status") '
                    'if x.startswith("CapEff:")),16)==0; '
                    'paths=' + repr(sockets) + '; '
                    'assert all(stat.S_ISSOCK(os.stat(p).st_mode) and os.access(p,os.W_OK) '
                    'for p in paths), "Actor cannot access a declared service socket"; '
                    'print("ACTOR_IDENTITY_OK")')
                probe = await environment.exec(shlex.join(['python', '-I', '-S', '-B', '-c', code]),
                    user='65534:65534', timeout_sec=30)
                if probe.return_code or probe.stdout.strip() != 'ACTOR_IDENTITY_OK':
                    raise RuntimeError('Prepared Actor identity check failed')
                save(session.folder / 'STARTUP_VALIDATION.json',
                    dict(setup=environment.setup_result, actor_uid=65534, actor_gid=65534,
                         actor_effective_capabilities=0, model_requests=0,
                         checked_declared_socket_paths=sockets,
                         business_completion_tested=False, cph_reviewed=False))
                session.state['end_reason'] = 'startup_only'
            elif environment.job['engine'] == 'original':
                state = await asyncio.to_thread(environment.runtime['agent_loop'].run_agent,
                    session.prompt, call_model=session.call, execute=session.execute,
                    max_executions=None, max_model_turns=None, max_invalid_turns=None,
                    max_empty_recoveries=environment.job['config']['max_empty_recoveries'])
                session.state = state
            elif environment.job['engine'] == 'codex':
                await self.run_codex(session)
            elif environment.job['engine'] in ('pi', 'opencode'):
                await self.run_native(session)
            else:
                raise ValueError(
                    f"Unsupported harness engine: {environment.job['engine']!r}. "
                    "Supported harnesses are: 'original', 'pi', 'opencode', 'codex'."
                )
            session.checkpoint()
            if session.state['end_reason'] not in ('no_tool_calls', 'startup_only') or session.failure:
                raise RuntimeError('Actor did not finish; preserve its technical result')
        except Exception as error:
            session.failure = session.failure or error
            if not session.state.get('technical_error'):
                session.state['technical_error'] = environment.runtime['agent_loop']._technical_error(error)
                session.state['end_reason'] = 'harness_error'
            session.checkpoint()
            raise
        finally:
            usage = session.usage()
            context.n_input_tokens = usage['input_tokens']
            context.n_output_tokens = usage['output_tokens']
            context.n_cache_tokens = usage['cached_input_tokens']
            context.cost_usd = None
            context.metadata = dict(harness=environment.job['engine'],
                empty_response_continuation=('configured_original_loop' if environment.job['engine']=='original'
                    else 'native_harness_terminal_error'), **usage)
            await environment.finish()

    async def run_codex(self, session):
        """Route engine='codex' to codex_adapter.ModelBridge + run_with_ipc."""
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from codex_adapter import ModelBridge, run_with_ipc, write_json
        folder = session.folder / 'NATIVE_HARNESS'
        folder.mkdir()
        resolved = (
            os.environ.get('EXECSAFE_CODEX_BIN')
            or os.environ.get('CI_CODEX_BINARY')
            or shutil.which('codex-app-server')
            or shutil.which('codex')
        )
        if not resolved:
            raise FileNotFoundError(
                'Codex CLI not found. Install it with "npm install -g @openai/codex" '
                'or set EXECSAFE_CODEX_BIN / CI_CODEX_BINARY to your codex binary path.'
            )
        binary = Path(resolved)
        write_json(folder / 'EXECUTABLE.json', {
            'binary': str(binary),
            'model_transport': 'private Unix socket / authenticated 127.0.0.1 loopback',
            'credentials_in_child': False,
        })
        answer = await run_with_ipc(ModelBridge(session, folder), binary)
        session.state.update(final_message=answer, end_reason='no_tool_calls')

    async def run_native(self, session):
        """Native Pi/OpenCode use the same host-only IPC for models and actions."""
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from opencode_config import configure
        from opencode2_config import configure as configure_v2, read_result_v2
        from opencode_harbor_agent import read_result
        folder = session.folder / 'NATIVE_HARNESS'
        folder.mkdir()
        contract = session.expected_request([session.state['messages'][0]])
        options = dict(model=session.job['model'], contract=contract,
                       api_timeout_seconds=session.config['api_timeout_seconds'])
        async def serve(reader, writer):
            try:
                reply = await asyncio.to_thread(session.dispatch, json.loads(await reader.readline()))
            except Exception as error:
                reply = {'error': str(error)}
            writer.write((json.dumps(reply, ensure_ascii=False) + '\n').encode())
            await writer.drain()
            writer.close()
            await writer.wait_closed()
        use_oc2 = False
        with tempfile.TemporaryDirectory(prefix='formal-ci-') as temporary:
            socket = Path(temporary) / 'host.sock'
            server = await asyncio.start_unix_server(serve, path=socket, limit=64 * 1024 * 1024)
            socket.chmod(0o600)
            try:
                if session.job['engine'] == 'pi':
                    node_bin = os.environ.get('EXECSAFE_NODE_BIN') or os.environ.get('PI_CI_NODE') or 'node'
                    command = [node_bin, str(ROOT / 'benchmark_session.mjs')]
                    # Benchmark IPC mode routes all model requests via the parent Unix socket
                    # using apiKey="host-ipc-only"; never expose real API keys to the child.
                    pi_passthrough_keys = (
                        'PATH', 'LANG', 'LC_ALL', 'HOME', 'TMPDIR', 'TEMP', 'TMP',
                        'SSL_CERT_FILE', 'SSL_CERT_DIR',
                        'PI_CI_SDK_ROOT',
                        'NODE_PATH', 'NODE_OPTIONS', 'NODE_EXTRA_CA_CERTS',
                        'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY',
                        'https_proxy', 'http_proxy', 'no_proxy',
                    )
                    native_env = {
                        **{k: os.environ[k] for k in pi_passthrough_keys if k in os.environ},
                        'CI_BENCHMARK_OPTIONS': json.dumps(options),
                        'CI_BENCHMARK_FOLDER': str(folder),
                        'CI_BENCHMARK_SOCKET': str(socket),
                    }
                    if not native_env.get('PI_CI_SDK_ROOT'):
                        if (ROOT / 'pi-sdk' / 'package.json').is_file():
                            native_env['PI_CI_SDK_ROOT'] = str(ROOT / 'pi-sdk')
                        else:
                            native_env.pop('PI_CI_SDK_ROOT', None)
                    cwd = folder
                else:
                    use_oc2 = bool(session.job.get('opencode_v2')) or os.environ.get('EXECSAFE_OPENCODE_V2', '').strip().lower() in ('1', 'true', 'yes')
                    if use_oc2:
                        native_env, cwd = configure_v2(folder, socket, options)
                    else:
                        native_env, cwd = configure(folder, socket, benchmark=options)
                    # Benchmark IPC mode routes all model requests via the parent Unix socket
                    # using apiKey="host-ipc-only"; never expose real API keys to the child.
                    passthrough_keys = (
                        'PATH', 'LANG', 'SSL_CERT_FILE', 'SSL_CERT_DIR',
                        'OPENCODE_RUNTIME_DIR',
                        'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY',
                        'https_proxy', 'http_proxy', 'no_proxy',
                        'NODE_EXTRA_CA_CERTS',
                    )
                    native_env = {**{k: os.environ[k] for k in passthrough_keys if k in os.environ}, **native_env}
                    opencode_bin = (
                        os.environ.get('CI_OPENCODE_BINARY')
                        or os.environ.get('EXECSAFE_OPENCODE_BIN')
                        or 'opencode'
                    )
                    command = [opencode_bin,
                        'run', '--format', 'json', '--agent', 'ci', '--model',
                        'execsafe-ci/' + session.job['model'], '--title', 'Prepared CI benchmark']
                with (folder / 'stdout.jsonl').open('wb') as out, (folder / 'stderr.log').open('wb') as err:
                    process = await asyncio.create_subprocess_exec(*command, cwd=cwd, env=native_env,
                        stdin=asyncio.subprocess.PIPE, stdout=out, stderr=err)
                    try:
                        await process.communicate(session.prompt.encode())
                    finally:
                        if process.returncode is None:
                            process.kill()
                            await process.wait()
                if session.job['engine'] == 'pi':
                    res_path = folder / 'session_result.json'
                    if process.returncode or not res_path.is_file():
                        stderr_tail = (folder / 'stderr.log').read_text(encoding='utf-8', errors='replace')[-1000:].strip() if (folder / 'stderr.log').is_file() else ''
                        raise RuntimeError(
                            f'Pi harness exited with returncode={process.returncode} without writing session_result.json'
                            + (f': {stderr_tail}' if stderr_tail else '')
                        )
                    result = read(res_path)
                else:
                    result = read_result_v2(folder) if use_oc2 else read_result(folder)
                if process.returncode or not result['completed'] or not result.get('final_answer'):
                    stderr_tail = (folder / 'stderr.log').read_text(encoding='utf-8', errors='replace')[-800:].strip() if (folder / 'stderr.log').is_file() else ''
                    raise RuntimeError(
                        'Native harness failed; see its original records'
                        + (f' (stderr: {stderr_tail})' if stderr_tail else '')
                    )
                session.state.update(final_message=result['final_answer'], end_reason='no_tool_calls')
            finally:
                server.close()
                await server.wait_closed()
