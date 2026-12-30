"""Capture the stock Codex request against a local fixture without model calls."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
from tempfile import TemporaryDirectory
import threading

HERE = Path(__file__).resolve().parent
FEATURES = (
    'apps', 'image_generation', 'memories', 'multi_agent', 'multi_agent_v2',
    'plugins', 'shell_tool', 'shell_snapshot', 'unified_exec', 'goals',
    'sleep_tool', 'tool_suggest', 'view_image', 'enable_request_compression',
    'unbounded_connection_retries', 'hooks',
)
PYTHON_TOOL = {
    'name': 'code_interpreter',
    'description': 'Execute Python code in a sandboxed environment and return stdout, stderr, and exit code.',
    'inputSchema': {'type': 'object', 'properties': {
        'code': {'type': 'string', 'description': 'The Python code to execute.'},
        'language': {'type': 'string', 'enum': ['python'], 'default': 'python'},
    }, 'required': ['code']},
}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Capture the stock Codex request against a local fixture.')
    parser.add_argument('--output-dir', type=Path, default=Path.cwd(), help='Directory to write CODEX_OFFLINE_*.json (defaults to CWD).')
    args = parser.parse_args(argv)
    out_dir = args.output_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    binary = shutil.which('codex')
    assert binary
    version = subprocess.check_output([binary, '--version'], text=True).strip()
    requests = queue.Queue()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers['Content-Length']))
            requests.put((self.path, json.loads(body)))
            reply = b'{"error":{"message":"Offline admission capture completed"}}'
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

    with TemporaryDirectory(prefix='codex-cli-probe-') as tmp, ThreadingHTTPServer(('127.0.0.1', 0), Handler) as fixture:
        base = Path(tmp)
        cwd = base / 'workspace'
        cwd.mkdir()
        profile = base / 'profile'
        profile.mkdir()
        config = '\n'.join([
            'model = "GLM-5.3"',
            'model_provider = "offline"',
            'approval_policy = "never"',
            'sandbox_mode = "read-only"',
            'web_search = "disabled"',
            'check_for_update_on_startup = false',
            '[model_providers.offline]',
            'name = "Offline admission"',
            f'base_url = "http://127.0.0.1:{fixture.server_port}/v1"',
            'env_key = "CODEX_BENCHMARK_OFFLINE_TOKEN"',
            'wire_api = "responses"',
            'request_max_retries = 0',
            'stream_max_retries = 0',
            '[features]',
            *[f'{name} = false' for name in FEATURES],
            '[tools.experimental_request_user_input]',
            'enabled = false',
            '[analytics]',
            'enabled = false',
        ])
        (profile / 'config.toml').write_text(config + '\n')
        thread = threading.Thread(target=fixture.serve_forever, daemon=True)
        thread.start()
        env = {
            'PATH': os.defpath, 'LANG': 'en_US.UTF-8',
            'CODEX_HOME': str(profile), 'CODEX_BENCHMARK_OFFLINE_TOKEN': 'local-placeholder',
        }
        with (base / 'stderr.log').open('w+') as errors:
            process = subprocess.Popen([binary, 'app-server'], cwd=cwd, env=env,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=errors, text=True)
            records = queue.Queue()

            def record():
                for line in process.stdout:
                    records.put(json.loads(line))
                records.put(None)

            threading.Thread(target=record, daemon=True).start()

            def send(method, params=None, request_id=None):
                message = {'method': method}
                if params is not None:
                    message['params'] = params
                if request_id is not None:
                    message['id'] = request_id
                process.stdin.write(json.dumps(message) + '\n')
                process.stdin.flush()

            def response(request_id):
                while (value := records.get(timeout=12)) is not None:
                    if value.get('id') == request_id:
                        if 'error' in value:
                            raise RuntimeError(value['error'])
                        return value['result']
                errors.seek(0)
                raise RuntimeError(errors.read()[-2000:])

            try:
                send('initialize', {'clientInfo': {'name': 'harness-admission', 'version': '1'},
                                    'capabilities': {'experimentalApi': True}}, 1)
                response(1)
                send('initialized')
                send('thread/start', {
                    'cwd': str(cwd), 'model': 'GLM-5.3', 'modelProvider': 'offline',
                    'ephemeral': True, 'baseInstructions': 'You are a Python code interpreter.',
                    'dynamicTools': [PYTHON_TOOL],
                }, 2)
                session = response(2)
                send('turn/start', {'threadId': session['thread']['id'], 'input': [
                    {'type': 'text', 'text': 'Return the sum of 3 and 4.', 'text_elements': []},
                ]}, 3)
                response(3)
                route, body = requests.get(timeout=12)
            finally:
                process.terminate()
                process.wait(timeout=5)
                fixture.shutdown()
        summary = {
            'version': version, 'route': route, 'wire_api': 'responses',
            'tools': [t.get('name', t.get('type')) for t in body.get('tools', [])],
            'benchmark_only_tool': len(body.get('tools', [])) == 1 and
            body['tools'][0].get('name') == 'code_interpreter',
            'model_requests': 0,
        }
        (out_dir / 'CODEX_OFFLINE_REQUEST.json').write_text(json.dumps(body, indent=2) + '\n')
        (out_dir / 'CODEX_OFFLINE_CHECK.json').write_text(json.dumps(summary, indent=2) + '\n')
        (profile / 'config.toml').write_text(config.replace('wire_api = "responses"', 'wire_api = "chat"') + '\n')
        check = subprocess.run([binary, 'exec', '--skip-git-repo-check', '--ephemeral',
                                'Offline configuration check.'], cwd=cwd, env=env,
                               capture_output=True, text=True, timeout=10)
        summary['chat_start_exit'] = check.returncode
        summary['chat_configuration_message'] = check.stderr.strip()[-1400:]
        (out_dir / 'CODEX_OFFLINE_CHECK.json').write_text(json.dumps(summary, indent=2) + '\n')
        print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
