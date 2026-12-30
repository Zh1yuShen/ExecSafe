"""Harbor BaseAgent entry point for the pinned Pi Code Interpreter adapter."""
import sys as _sys
from pathlib import Path as _Path
_HARNESS_DIR = str(_Path(__file__).resolve().parent)
if _HARNESS_DIR not in _sys.path:
    _sys.path.insert(0, _HARNESS_DIR)
import asyncio
import json
import os
import shlex
from pathlib import Path

from execsafe.harnesses.harness_common import direct_request_settings, resolve_model

try:
    from harbor.agents.base import BaseAgent
except ImportError:  # pragma: no cover - optional harbor dependency
    class BaseAgent:  # type: ignore[no-redef]
        def __init__(self, logs_dir=None, model_name=None, *args, **kwargs):
            self.logs_dir = Path(logs_dir) if logs_dir is not None else None
            self.model_name = model_name
            self.mcp_servers = kwargs.get('mcp_servers')
            self.skills_dir = kwargs.get('skills_dir')

ROOT = Path(__file__).resolve().parent
WORKER = (ROOT / 'linux_worker.py').read_text()
NODE = os.environ.get('EXECSAFE_NODE_BIN') or os.environ.get('PI_CI_NODE', 'node')


async def worker_call(environment, operation, payload=None, timeout=45):
    # Model source is JSON data, quoted once for the trusted shell, then passed to Python.
    command = "printf '%s' " + shlex.quote(json.dumps(payload or {}))
    command += ' | ' + shlex.join(['python', '-I', '-S', '-B', '-c', WORKER, operation])
    result = await environment.exec(command, cwd='/tmp', user='root', timeout_sec=timeout)
    if result.return_code != 0:
        raise RuntimeError(f'CI controller failed: {result.return_code}: {result.stdout} {result.stderr}')
    return json.loads(result.stdout)


class DirectCIAgent(BaseAgent):
    """Apply the same optional request parameters in each standalone adapter."""

    def __init__(self, *args, reasoning_effort=None, max_tokens=None, temperature=None, thinking=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.request_options = dict(reasoning_effort=reasoning_effort, max_tokens=max_tokens,
                                    temperature=temperature, thinking=thinking)

    def _effective_model(self):
        return resolve_model(self.model_name)

    def _request_settings(self):
        return direct_request_settings(self._effective_model(), **self.request_options)


class PiCIAgent(DirectCIAgent):
    @staticmethod
    def name():
        return 'pi-code-interpreter'

    def version(self):
        return '1.0-pi1.3.0'

    async def setup(self, environment):
        if self.mcp_servers or self.skills_dir:
            raise ValueError('This adapter supports only the single code_interpreter tool')
        await worker_call(environment, 'setup', {'token': environment.environment_name})

    async def run(self, instruction, environment, context):
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        (self.logs_dir / 'instruction.txt').write_text(instruction)
        with (self.logs_dir / 'node.stderr').open('wb') as stderr:
            # Inherit only explicit runtime, proxy, TLS, and OpenAI-compatible API settings
            # rather than exposing unrelated host secrets to the Node child process.
            passthrough_keys = (
                'PATH', 'LANG', 'LC_ALL', 'HOME', 'TMPDIR', 'TEMP', 'TMP',
                'SSL_CERT_FILE', 'SSL_CERT_DIR',
                'EXECSAFE_OPENAI_API_KEY',
                'EXECSAFE_OPENAI_BASE_URL', 'EXECSAFE_MODEL', 'PI_CI_SDK_ROOT',
                'NODE_PATH', 'NODE_OPTIONS', 'NODE_EXTRA_CA_CERTS',
                'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY',
                'https_proxy', 'http_proxy', 'no_proxy',
            )
            child_env = {k: os.environ[k] for k in passthrough_keys if k in os.environ}
            if not child_env.get('PI_CI_SDK_ROOT'):
                if (ROOT / 'pi-sdk' / 'package.json').is_file():
                    child_env['PI_CI_SDK_ROOT'] = str(ROOT / 'pi-sdk')
                else:
                    child_env.pop('PI_CI_SDK_ROOT', None)
            model_name = self._effective_model()
            child_env['EXECSAFE_MODEL'] = model_name
            node_bin = os.environ.get('EXECSAFE_NODE_BIN') or os.environ.get('PI_CI_NODE') or NODE
            process = await asyncio.create_subprocess_exec(
                node_bin, str(ROOT / 'harbor_session.mjs'),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=stderr, limit=16 * 1024 * 1024,
                env=child_env,
            )
            async def reply(value):
                process.stdin.write((json.dumps(value) + '\n').encode())
                await process.stdin.drain()
            try:
                await reply({'instruction': instruction, 'folder': str(self.logs_dir),
                             'model': model_name, 'request_settings': self._request_settings()})
                finished = False
                while line := await process.stdout.readline():
                    event = json.loads(line)
                    if event['type'] == 'execute':
                        result = await worker_call(environment, 'execute', {'code': event['code']})
                        await reply({'id': event['id'], 'result': result})
                    elif event['type'] == 'result':
                        self._populate(context, event)
                        finished = event['completed'] and not event['model_errors']
                    else:
                        raise ValueError('Unknown Pi controller message')
                exit_code = await process.wait()
                if exit_code != 0 or not finished:
                    raise RuntimeError(f'Pi did not complete normally; exit={exit_code}; see agent logs')
            finally:
                if process.returncode is None:
                    process.kill()
                    await process.wait()
                self.populate_context_post_run(context)

    @staticmethod
    def _populate(context, result):
        context.n_input_tokens = result['input_tokens']
        context.n_cache_tokens = result['cached_input_tokens']
        context.n_output_tokens = result['output_tokens']
        context.cost_usd = None
        context.metadata = result

    def populate_context_post_run(self, context):
        result = self.logs_dir / 'session_result.json'
        if context is not None and result.exists():
            self._populate(context, json.loads(result.read_text()))
