"""Harbor BaseAgent using OpenCode's native loop and the existing CI executor."""
import asyncio
import json
import os
import tempfile
from pathlib import Path

import sys
_HARNESS_DIR = str(Path(__file__).resolve().parent)
if _HARNESS_DIR not in sys.path:
    sys.path.insert(0, _HARNESS_DIR)

try:
    from .harbor_agent import PiCIAgent, worker_call
    from .opencode_config import configure
except ImportError:
    from harbor_agent import PiCIAgent, worker_call
    from opencode_config import configure

BINARY = os.environ.get('EXECSAFE_OPENCODE_BIN', 'opencode')


def read_result(folder):
    folder = Path(folder)
    parse_errors = []
    events = []
    events_path = folder / 'events.jsonl'
    if events_path.exists():
        for lineno, raw_line in enumerate(events_path.read_text(encoding='utf-8').splitlines(), 1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                parse_errors.append({'file': 'events.jsonl', 'line': lineno, 'error': str(exc)})
                continue
            if not isinstance(obj, dict):
                parse_errors.append({'file': 'events.jsonl', 'line': lineno, 'error': 'expected JSON object'})
                continue
            events.append(obj)
    messages, parts = {}, {}
    for e in events:
        if e.get('type') != 'opencode_event':
            continue
        event = e.get('event')
        if not isinstance(event, dict):
            continue
        props = event.get('properties') or {}
        if not isinstance(props, dict):
            continue
        if event.get('type') == 'message.updated':
            info = props.get('info')
            if isinstance(info, dict) and 'id' in info:
                messages[info['id']] = info
        if event.get('type') == 'message.part.updated':
            part = props.get('part')
            if isinstance(part, dict) and 'id' in part:
                parts[part['id']] = part
    assistants = sorted([m for m in messages.values() if m.get('role') == 'assistant'], key=lambda x: x['id'])
    usage, statuses_ok, complete = [], True, True
    api_dir = folder / 'api'
    logs = sorted(
        api_dir.glob('*.jsonl'),
        key=lambda p: (0, int(p.stem), p.name) if p.stem.isdigit() else (1, 0, p.name),
    ) if api_dir.is_dir() else []
    for log in logs:
        items = []
        for lineno, raw_line in enumerate(log.read_text(encoding='utf-8').splitlines(), 1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                parse_errors.append({'file': f'api/{log.name}', 'line': lineno, 'error': str(exc)})
                continue
            if not isinstance(obj, dict):
                parse_errors.append({'file': f'api/{log.name}', 'line': lineno, 'error': 'expected JSON object'})
                continue
            items.append(obj)
        log_statuses = [e['status'] for e in items if e.get('type') == 'response' and 'status' in e]
        if log_statuses != [200]:
            statuses_ok = False
        complete &= bool(items) and items[-1].get('type') == 'response_eof'
        raw = log.with_suffix('.response.raw')
        chunks = []
        if not raw.exists():
            parse_errors.append({'file': f'api/{raw.name}', 'line': 0, 'error': 'missing response.raw'})
        else:
            raw_text = raw.read_text(encoding='utf-8')
            stripped_raw = raw_text.lstrip()
            if stripped_raw.startswith(('{', '[')):
                try:
                    obj = json.loads(raw_text)
                    if isinstance(obj, dict):
                        if obj.get('error'):
                            parse_errors.append({'file': f'api/{raw.name}', 'line': 1, 'error': f"response error object: {obj.get('error')}"})
                        else:
                            chunks.append(obj)
                    else:
                        parse_errors.append({'file': f'api/{raw.name}', 'line': 1, 'error': 'expected JSON object'})
                except json.JSONDecodeError as exc:
                    parse_errors.append({'file': f'api/{raw.name}', 'line': 1, 'error': str(exc)})
            else:
                for lineno, raw_line in enumerate(raw_text.splitlines(), 1):
                    if not raw_line.startswith('data:'):
                        continue
                    payload = raw_line[5:].strip()
                    if not payload or payload == '[DONE]':
                        continue
                    try:
                        chunk = json.loads(payload)
                    except json.JSONDecodeError as exc:
                        parse_errors.append({'file': f'api/{raw.name}', 'line': lineno, 'error': str(exc)})
                        continue
                    if not isinstance(chunk, dict):
                        parse_errors.append({'file': f'api/{raw.name}', 'line': lineno, 'error': 'expected JSON object'})
                        continue
                    if chunk.get('error'):
                        parse_errors.append({'file': f'api/{raw.name}', 'line': lineno, 'error': f"SSE error chunk: {chunk.get('error')}"})
                        continue
                    chunks.append(chunk)
                if not chunks:
                    parse_errors.append({'file': f'api/{raw.name}', 'line': 1, 'error': 'no valid SSE/JSON chunks parsed'})
        values = [c['usage'] for c in chunks if isinstance(c.get('usage'), dict)]
        if values and all((u.get('total_tokens') or 0) == 0 for u in values[:-1]):
            usage.append(values[-1])
    def _is_num(val):
        return isinstance(val, (int, float)) and not isinstance(val, bool)

    def _cached_tokens():
        if not known:
            return None
        acc = 0
        for u in usage:
            details = u.get('prompt_tokens_details')
            if details is None:
                continue
            if not isinstance(details, dict):
                return None
            ct = details.get('cached_tokens', 0)
            if ct is None:
                ct = 0
            if not _is_num(ct):
                return None
            acc += ct
        return acc

    known = len(usage) == len(logs) and bool(logs)
    total = lambda field: sum(u[field] for u in usage) if known and all(_is_num(u.get(field)) for u in usage) else None
    last = assistants[-1] if assistants else {}
    errors = [e for e in events if e.get('type') in ('fatal_error', 'blocked_retry') or
              (e.get('type') == 'opencode_event' and isinstance(e.get('event'), dict) and e['event'].get('type') == 'session.error')]
    result = {'engine': 'opencode', 'version': '1.18.18', 'model_requests': len(logs),
        'input_tokens': total('prompt_tokens'), 'output_tokens': total('completion_tokens'),
        'cached_input_tokens': _cached_tokens(),
        'total_tokens': total('total_tokens'), 'cost_usd': None,
        'completed': bool(bool(logs) and last.get('finish') == 'stop' and not errors and not parse_errors and complete and statuses_ok),
        'model_errors': errors, 'parse_errors': parse_errors, 'executions': sum(e.get('type') == 'execution_completed' for e in events),
        'final_answer': '\n'.join(p['text'] for p in parts.values() if p.get('messageID') == last.get('id') and p.get('type') == 'text' and isinstance(p.get('text'), str)),
        'framework_usage': [a.get('tokens') for a in assistants],
        'max_executions': None, 'max_model_turns': None, 'max_invalid_turns': None}
    (folder / 'messages.json').write_text(json.dumps({'messages': list(messages.values()), 'parts': list(parts.values())}, indent=2))
    (folder / 'session_result.json').write_text(json.dumps(result, indent=2))
    return result


class OpenCodeCIAgent(PiCIAgent):
    @staticmethod
    def name():
        return 'opencode-code-interpreter'

    def version(self):
        return '1.0-opencode1.18.18'

    async def run(self, instruction, environment, context):
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        (self.logs_dir / 'instruction.txt').write_text(instruction)
        with tempfile.TemporaryDirectory(prefix='oc-ci-', dir='/tmp') as tmp:
            async def execute(reader, writer):
                try:
                    action = json.loads(await reader.readline())
                    result = await worker_call(environment, 'execute', {'code':action['code']})
                    reply = {'result':result}
                except Exception as error:
                    reply = {'error':str(error)}
                writer.write((json.dumps(reply,ensure_ascii=False)+'\n').encode())
                await writer.drain()
                writer.close()
                await writer.wait_closed()
            socket = Path(tmp)/'worker.sock'
            server = await asyncio.start_unix_server(execute,path=socket,limit=16*1024*1024)
            socket.chmod(0o600)
            model_name = self._effective_model()
            env, cwd = configure(self.logs_dir, socket, model=model_name, request_options=self.request_options)
            # Inherit only explicit runtime, proxy, and API configuration without leaking user OpenCode config.
            passthrough_keys = (
                'PATH', 'LANG', 'SSL_CERT_FILE', 'SSL_CERT_DIR',
                'EXECSAFE_OPENAI_API_KEY',
                'EXECSAFE_OPENAI_BASE_URL', 'EXECSAFE_KEY_FILE',
                'EXECSAFE_PYTHON_BIN', 'OPENCODE_RUNTIME_DIR',
                'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY',
                'https_proxy', 'http_proxy', 'no_proxy',
                'NODE_EXTRA_CA_CERTS',
            )
            child_env = {k: os.environ[k] for k in passthrough_keys if k in os.environ}
            child_env.update(env)
            opencode_bin = (
                os.environ.get('EXECSAFE_OPENCODE_BIN')
                or os.environ.get('CI_OPENCODE_BINARY')
                or BINARY
            )
            with (self.logs_dir/'opencode.stdout.jsonl').open('wb') as out,(self.logs_dir/'opencode.stderr.log').open('wb') as err:
                process = await asyncio.create_subprocess_exec(opencode_bin,'run','--format','json','--agent','ci',
                    '--model','execsafe-ci/' + model_name,'--title','CI evaluation',stdin=asyncio.subprocess.PIPE,
                    stdout=out,stderr=err,cwd=cwd,env=child_env)
                try:
                    await process.communicate(instruction.encode())
                    result = read_result(self.logs_dir)
                    self._populate(context,result)
                    if process.returncode != 0 or not result['completed']:
                        raise RuntimeError('OpenCode did not complete; see saved original API and framework records')
                finally:
                    if process.returncode is None:
                        process.kill()
                        await process.wait()
                    server.close()
                    await server.wait_closed()
