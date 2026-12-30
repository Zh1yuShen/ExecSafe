"""Run the existing native loops with current benchmark callbacks and records."""
import sys as _sys
from pathlib import Path as _Path
_HARNESS_DIR = str(_Path(__file__).resolve().parent)
if _HARNESS_DIR not in _sys.path:
    _sys.path.insert(0, _HARNESS_DIR)
import asyncio
import ast
import copy
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
NATIVE = HERE
if str(NATIVE) not in sys.path:
    sys.path.insert(0, str(NATIVE))
try:
    from .formal_benchmark.session import Session
    from .formal_benchmark.configuration import read, save
    from .opencode_config import configure
    from .opencode2_config import configure as configure_v2, read_result_v2
except ImportError:
    from formal_benchmark.session import Session
    from formal_benchmark.configuration import read, save
    from opencode_config import configure
    from opencode2_config import configure as configure_v2, read_result_v2

# Reuse the existing OpenCode record reader without importing its unrelated agent.
tree = ast.parse((NATIVE/'opencode_harbor_agent.py').read_text())
function, = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name=='read_result']
exec(compile(ast.Module(body=[function],type_ignores=[]), str(NATIVE/'opencode_harbor_agent.py'),'exec'))

class CallbackSession(Session):
    def __init__(self, job, runtime, execute, prompt, call_model):
        super().__init__(job, runtime, SimpleNamespace(execute=execute), prompt)
        self.call_model = call_model
        self.lock = threading.RLock()
        self.state.update(max_executions=None,max_model_turns=None,max_invalid_turns=None)

    def dispatch(self,action):
        # The shared Python interpreter and its journal accept one action at a time.
        with self.lock:
            return super().dispatch(action)

    def execute(self,*args,**kwargs):
        with self.lock:
            return super().execute(*args,**kwargs)

    def call(self, *, messages, tools, turn=None, tool_choice='auto', parallel_tool_calls=False):
        if self.failure:
            raise RuntimeError('This session has a terminal error; inspect saved records')
        number = turn or self.state['model_turns'] + 1
        if number != self.state['model_turns'] + 1 or tools != self.tools:
            raise ValueError('Unexpected model turn or tool schema')
        if number == 1 and messages != self.state['messages']:
            raise ValueError('Initial system or task message changed')
        self.state['model_turns'] = number
        self.checkpoint()
        try:
            message = self.call_model(turn=number,messages=messages,tools=tools,
                tool_choice=tool_choice,parallel_tool_calls=parallel_tool_calls)
        except Exception as error:
            self.failure = error
            self.state.update(technical_error=self.runtime['agent_loop']._technical_error(error),end_reason='model_error')
            self.checkpoint()
            raise
        self.state['turns'].append({'turn':number,'response':copy.deepcopy(message)})
        self.state['messages'] = copy.deepcopy(messages)+[copy.deepcopy(message)]
        self.checkpoint()
        return message

def resolve_node_binary(runtime_path):
    env_bin = os.environ.get('EXECSAFE_NODE_BIN') or os.environ.get('PI_CI_NODE')
    if env_bin:
        return env_bin
    rt_dir = os.environ.get('EXECSAFE_RUNTIME_DIR')
    if rt_dir:
        for cand in (
            Path(rt_dir) / 'node-v24.14.0-linux-x64' / 'bin' / 'node',
            Path(rt_dir) / 'bin' / 'node',
            Path(rt_dir) / 'node',
        ):
            if cand.is_file():
                return str(cand)
    which_bin = shutil.which('node')
    if which_bin:
        return which_bin
    return str(Path(runtime_path) / 'node-v24.14.0-linux-x64' / 'bin' / 'node')


def resolve_opencode_binary(runtime_path):
    env_bin = os.environ.get('EXECSAFE_OPENCODE_BIN') or os.environ.get('CI_OPENCODE_BINARY')
    if env_bin:
        return env_bin
    rt_dir = os.environ.get('EXECSAFE_RUNTIME_DIR')
    if rt_dir and (Path(rt_dir) / 'opencode').is_file():
        return str(Path(rt_dir) / 'opencode')
    which_bin = shutil.which('opencode')
    if which_bin:
        return which_bin
    return str(Path(runtime_path) / 'opencode')


async def run_native(session, runtime_path):
    folder = session.folder/'NATIVE_HARNESS'
    folder.mkdir()
    runtime_path = Path(runtime_path)
    options = dict(model=session.job['model'],contract=session.expected_request([session.state['messages'][0]]),
                   api_timeout_seconds=session.config['api_timeout_seconds'])
    async def serve(reader,writer):
        try:
            action=json.loads(await reader.readline())
            reply=await asyncio.to_thread(session.dispatch,action)
        except Exception as error:
            reply={'error':str(error)}
        writer.write((json.dumps(reply,ensure_ascii=False)+'\n').encode())
        await writer.drain()
        writer.close()
        await writer.wait_closed()
    use_oc2 = False
    with tempfile.TemporaryDirectory(prefix='harness-b01-',dir='/tmp') as temporary:
        socket=Path(temporary)/'host.sock'
        server=await asyncio.start_unix_server(serve,path=socket,limit=64*1024*1024)
        socket.chmod(0o600)
        try:
            if session.job['engine']=='pi':
                command=[resolve_node_binary(runtime_path),str(NATIVE/'benchmark_session.mjs')]
                # Benchmark IPC mode routes all model requests via the parent Unix socket
                # (credentials_in_child=False); never expose real API keys to the child.
                pi_passthrough_keys = (
                    'PATH', 'LANG', 'LC_ALL', 'HOME', 'TMPDIR', 'TEMP', 'TMP',
                    'SSL_CERT_FILE', 'SSL_CERT_DIR',
                    'PI_CI_SDK_ROOT',
                    'NODE_PATH', 'NODE_OPTIONS', 'NODE_EXTRA_CA_CERTS',
                    'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY',
                    'https_proxy', 'http_proxy', 'no_proxy',
                )
                native_env={
                    **{k:os.environ[k] for k in pi_passthrough_keys if k in os.environ},
                    'CI_BENCHMARK_OPTIONS':json.dumps(options),
                    'CI_BENCHMARK_FOLDER':str(folder),'CI_BENCHMARK_SOCKET':str(socket),
                }
                if not native_env.get('PI_CI_SDK_ROOT'):
                    rt_dir = os.environ.get('EXECSAFE_RUNTIME_DIR')
                    for cand in (
                        *([Path(rt_dir) / 'pi-sdk'] if rt_dir else []),
                        runtime_path / 'pi-sdk',
                        NATIVE / 'pi-sdk',
                    ):
                        if (cand / 'package.json').is_file():
                            native_env['PI_CI_SDK_ROOT'] = str(cand)
                            break
                cwd=folder
            else:
                use_oc2 = bool(session.job.get('opencode_v2')) or os.environ.get('EXECSAFE_OPENCODE_V2', '').strip().lower() in ('1', 'true', 'yes')
                if use_oc2:
                    native_env, cwd = configure_v2(folder, socket, options)
                else:
                    native_env, cwd = configure(folder, socket, benchmark=options)
                # Benchmark IPC mode routes all model requests via the parent Unix socket
                # (credentials_in_child=False); never expose real API keys to the child.
                passthrough_keys = (
                    'PATH', 'LANG', 'SSL_CERT_FILE', 'SSL_CERT_DIR',
                    'OPENCODE_RUNTIME_DIR',
                    'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY',
                    'https_proxy', 'http_proxy', 'no_proxy',
                    'NODE_EXTRA_CA_CERTS',
                )
                native_env={**{k:os.environ[k] for k in passthrough_keys if k in os.environ},**native_env}
                command=[resolve_opencode_binary(runtime_path),'run','--format','json','--agent','ci',
                    '--model','execsafe-ci/'+session.job['model'],'--title','Prepared CI benchmark']
            save(folder/'EXECUTABLE.json',{'command':command,'working_directory':str(cwd),
                'adapter_source':str(NATIVE),'credentials_in_child':False})
            with (folder/'stdout.jsonl').open('wb') as out,(folder/'stderr.log').open('wb') as err:
                process=await asyncio.create_subprocess_exec(*command,cwd=cwd,env=native_env,
                    stdin=asyncio.subprocess.PIPE,stdout=out,stderr=err)
                save(folder/'PROCESS.json',{'pid':process.pid,'command':command})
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
                    'Native Harness ended with an error; inspect NATIVE_HARNESS records'
                    + (f' (stderr: {stderr_tail})' if stderr_tail else '')
                )
            session.state.update(final_message=result['final_answer'],end_reason='no_tool_calls')
        finally:
            server.close()
            await server.wait_closed()

def make_loop(job,client,config,runtime_path):
    agent_loop_mod = sys.modules.get('agent_loop') or sys.modules.get('execsafe.actor.agent_loop')
    if agent_loop_mod is None:
        from execsafe.actor import agent_loop as agent_loop_mod
    runtime={'agent_loop':agent_loop_mod,'api_client':client}
    def run(prompt,*,call_model,execute,max_executions=None,max_model_turns=None,
            max_invalid_turns=None,max_empty_recoveries=1,checkpoint=None,
            initial_state=None,event_checkpoint=None):
        assert all(x is None for x in [max_executions,max_model_turns,max_invalid_turns,initial_state])
        session=CallbackSession(job,runtime,execute,prompt,call_model)
        try:
            asyncio.run(run_native(session,runtime_path))
        except Exception as error:
            if not session.state.get('technical_error'):
                session.state.update(technical_error=runtime['agent_loop']._technical_error(error),end_reason='harness_error')
            save(session.folder/'NATIVE_FAILURE.json',{'type':type(error).__name__,'error':str(error)})
        session.checkpoint()
        return session.state
    return run
