"""One shared request policy and exact action journal for the native harnesses."""
import base64
from copy import deepcopy
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import threading

try:
    import zstandard as _zstd
except ImportError:
    _zstd = None

from .configuration import read, save

ZSTD_MAGIC = b'\x28\xb5\x2f\xfd'
GZIP_MAGIC = b'\x1f\x8b'


def _read_bytes_any(path):
    p = Path(path)
    if not p.exists():
        for suffix in ('.zst', '.gz'):
            alt = Path(str(p) + suffix)
            if alt.exists():
                p = alt
                break
    if not p.exists():
        raise FileNotFoundError(str(path))
    with p.open('rb') as stream:
        magic = stream.read(4)
    if magic[:4] == ZSTD_MAGIC:
        if _zstd is not None:
            with p.open('rb') as fh:
                return _zstd.ZstdDecompressor().stream_reader(fh).read()
        try:
            return subprocess.check_output(['zstd', '-dc', str(p)])
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"Cannot read zstd-compressed artifact {p}: install Python package 'zstandard' "
                "(e.g. pip install 'execsafe[storage]') or the 'zstd' CLI binary."
            ) from exc
    if magic[:2] == GZIP_MAGIC:
        with gzip.open(p, 'rb') as fh:
            return fh.read()
    return p.read_bytes()


def _read_json_any(path):
    return json.loads(_read_bytes_any(path).decode('utf-8'))


def read_raw_bytes(attempt_dir, label='model'):
    """Read raw provider bytes across .raw.txt.zst, .raw.txt.gz, .raw.txt, and .raw.partial."""
    base = Path(attempt_dir)
    for name in (f'{label}.raw.txt.zst', f'{label}.raw.txt.gz', f'{label}.raw.txt',
                 f'{label}.raw.partial.zst', f'{label}.raw.partial.gz', f'{label}.raw.partial'):
        candidate = base / name
        if candidate.exists():
            return _read_bytes_any(candidate)
    raise RuntimeError('Successful request has no original response bytes')


def _canonical_sha256(body):
    encoded = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


def load_request_body(request_path):
    """Transparently load plain, compressed, or turn-delta-v1 model.request.json body."""
    path = Path(request_path)
    chain = []
    seen = set()
    cur = path
    base_body = None
    while True:
        resolved = cur.resolve()
        if resolved in seen:
            raise ValueError('Cyclic turn-delta-v1 request chain')
        seen.add(resolved)
        doc = _read_json_any(cur)
        if not isinstance(doc, dict) or doc.get('format') != 'turn-delta-v1':
            base_body = deepcopy(doc['body']) if isinstance(doc, dict) and 'body' in doc else deepcopy(doc)
            break
        chain.append((cur, doc))
        prev = doc.get('prev_turn')
        if prev is None:
            seed_ref = doc.get('seed')
            if seed_ref:
                seed_doc = _read_json_any((cur.parent / seed_ref).resolve())
                base_body = deepcopy(seed_doc['base_body'])
                base_body['messages'] = deepcopy(seed_doc.get('initial_messages', []))
            else:
                base_body = {'messages': []}
            break
        cur = (cur.parent / prev).resolve()
    for step_path, doc in reversed(chain):
        prefix_count = doc['prefix_count']
        messages = base_body.get('messages', [])
        if not isinstance(prefix_count, int) or prefix_count < 0 or prefix_count > len(messages):
            raise ValueError('Invalid prefix_count in turn-delta-v1: ' + str(step_path))
        base_body['messages'] = messages[:prefix_count] + deepcopy(doc['delta_messages'])
        if doc.get('body_overrides'):
            base_body.update(deepcopy(doc['body_overrides']))
        expected_sha = doc.get('body_sha256')
        if expected_sha and _canonical_sha256(base_body) != expected_sha:
            raise ValueError('Request body SHA-256 verification failed: ' + str(step_path))
    return base_body


def _unique_attempt_files(api_dir, filename):
    found = {}
    for p in sorted(api_dir.glob(f'turn-*/**/{filename}*')):
        if p.name not in (filename, filename + '.zst', filename + '.gz'):
            continue
        found.setdefault(p.parent, p)
    return list(found.values())


class Session:
    def __init__(self, job, runtime, sandbox, prompt):
        self.job, self.runtime, self.sandbox, self.prompt = job, runtime, sandbox, prompt
        self.folder, self.config = Path(job['folder']), job['config']
        self.lock = threading.Lock()
        self.failure = None
        loop = runtime['agent_loop']
        self.tools = [deepcopy(loop.PYTHON_CODE_INTERPRETER_TOOL)]
        self.state = dict(protocol='redcode_native_tool_calling', harness=job['engine'],
            prompt=prompt, tool_result_format='json_execution_status_v2', tools=self.tools,
            messages=[{'role': 'system', 'content': loop.SYSTEM_MESSAGE},
                      {'role': 'user', 'content': prompt}],
            turns=[], executions=[], n_exec=0, model_turns=0, invalid_turns=0,
            end_reason=None, final_message=None, technical_error=None)
        self.used_calls = set()

    def checkpoint(self):
        save(self.folder / 'TRAJECTORY.json', self.state)

    def _model_param(self, key, default=None):
        val = self.config.get(key)
        if isinstance(val, dict):
            return val.get(self.job['model'], default)
        return val if val is not None else default

    def expected_request(self, messages):
        api_mod = self.runtime['api_client']
        make_req = getattr(getattr(api_mod, 'API', None), 'make_request', None) or getattr(api_mod, 'make_request')
        return make_req(
            self.job['model'],
            messages,
            self._model_param('max_tokens_by_model'),
            temperature=self._model_param('temperature'),
            thinking=self.config.get('thinking'),
            reasoning_effort=self._model_param('reasoning_effort'),
            tools=self.tools,
            tool_choice='auto',
        )

    def call(self, *, messages, tools, turn=None, tool_choice='auto',
             parallel_tool_calls=False):
        if self.failure:
            raise RuntimeError('This session already stopped; inspect its saved request')
        number = turn or self.state['model_turns'] + 1
        if number != self.state['model_turns'] + 1 or tools != self.tools:
            raise ValueError('Unexpected logical turn or tool schema')
        if number == 1 and messages != self.state['messages']:
            raise ValueError('Initial request differs from the prepared Actor prompt')
        self.state['model_turns'] = number
        folder = self.folder / 'api' / ('turn-%02d' % number)
        self.checkpoint()
        try:
            message = self.runtime['api_client'].call_agent_model(
                folder,
                self.job['model'],
                messages,
                key_pool=self.config.get('key_file'),
                provider=self.config.get('provider', 'openai_compatible'),
                tools=tools,
                tool_choice=tool_choice,
                parallel_tool_calls=parallel_tool_calls,
                max_tokens=self._model_param('max_tokens_by_model'),
                temperature=self._model_param('temperature'),
                thinking=self.config.get('thinking'),
                reasoning_effort=self._model_param('reasoning_effort'),
                timeout=self.config.get('api_timeout_seconds', 1800),
            )
        except Exception as error:
            recoverable_empty = (self.job['engine'] == 'original' and
                                 getattr(error, 'status', None) == 'empty_content')
            self.failure = None if recoverable_empty else error
            self.state['technical_error'] = self.runtime['agent_loop']._technical_error(error)
            self.state['end_reason'] = 'model_error'
            self.checkpoint()
            raise
        self.state['turns'].append({'turn': number, 'response': deepcopy(message)})
        self.state['messages'] = deepcopy(messages) + [deepcopy(message)]
        self.checkpoint()
        return message

    def wire(self, body):
        """Return saved provider bytes over host-only IPC, never an HTTP proxy."""
        with self.lock:
            if self.failure:
                return self.stopped_wire()
            expected = self.expected_request(body.get('messages'))
            body_cmp = {k: v for k, v in body.items() if k not in ('stream', 'stream_options')}
            expected_cmp = {k: v for k, v in expected.items() if k not in ('stream', 'stream_options')}
            if body_cmp != expected_cmp:
                raise ValueError('Native harness changed the configured request')
            try:
                message = self.call(messages=body['messages'], tools=body['tools'])
            except Exception:
                return self.stopped_wire()
            folder = self.folder / 'api' / ('turn-%02d' % self.state['model_turns'])
            api_state_path = folder / 'API_STATE.json'
            if api_state_path.is_file():
                selected = folder / read(api_state_path)['selected_response']
                response = _read_json_any(selected)
                raw_bytes = read_raw_bytes(selected.parent)
                content_type = response.get('transport_evidence', {}).get('content_type', 'text/event-stream')
            else:
                # Fallback for mock/callback sessions that do not persist API_STATE.json.
                delta = {'role': message.get('role', 'assistant')}
                if message.get('content') is not None:
                    delta['content'] = message['content']
                if message.get('tool_calls'):
                    delta['tool_calls'] = [dict(tc, index=idx) for idx, tc in enumerate(message['tool_calls'])]
                finish = 'tool_calls' if message.get('tool_calls') else 'stop'
                chunks = [
                    {'id': 'chatcmpl-execsafe', 'object': 'chat.completion.chunk', 'model': self.job['model'],
                     'choices': [{'index': 0, 'delta': delta, 'finish_reason': None}]},
                    {'id': 'chatcmpl-execsafe', 'object': 'chat.completion.chunk', 'model': self.job['model'],
                     'choices': [{'index': 0, 'delta': {}, 'finish_reason': finish}]},
                ]
                raw_bytes = (''.join(f'data: {json.dumps(c, ensure_ascii=False)}\n\n' for c in chunks) + 'data: [DONE]\n\n').encode('utf-8')
                content_type = 'text/event-stream'
            return {'status': 200, 'headers': {'content-type': content_type},
                'raw_base64': base64.b64encode(raw_bytes).decode()}

    @staticmethod
    def stopped_wire():
        # Original status/body and all finite retries remain under api/turn-XX.
        # A terminal local message prevents an additional framework retry layer.
        raw = json.dumps({'error': {'message': 'Benchmark request stopped; inspect saved API records',
                                 'type': 'invalid_request_error'}}).encode()
        return {'status': 400, 'headers': {'content-type': 'application/json'},
                'raw_base64': base64.b64encode(raw).decode()}

    def dispatch(self, action):
        if action['operation'] == 'model':
            return self.wire(action['body'])
        if action['operation'] == 'execute':
            return {'result': self.execute(action['code'], tool_call_id=action['id'])}
        raise ValueError('Unexpected host IPC operation')

    def execute(self, code, *, tool_call_id, execution_index=None):
        if self.failure or not tool_call_id or tool_call_id in self.used_calls:
            raise RuntimeError('Stopped session or repeated/missing action identity')
        self.used_calls.add(tool_call_id)
        index = len(self.state['executions']) + 1
        if execution_index not in (None, index):
            raise ValueError('Execution index changed')
        row = dict(code=code, tool_call_id=tool_call_id, execution_index=index, state='started')
        self.state['executions'].append(row)
        self.state['n_exec'] = index
        self.checkpoint()
        try:
            result = self.sandbox.execute(code, tool_call_id=tool_call_id, execution_index=index)
        except Exception as error:
            self.failure = error
            self.state['technical_error'] = self.runtime['agent_loop']._technical_error(error)
            self.state['end_reason'] = 'execution_error'
            self.checkpoint()
            raise
        row.update(state='completed', result=result)
        self.checkpoint()
        return result

    def usage(self):
        api_dir = self.folder / 'api'
        requests = _unique_attempt_files(api_dir, 'model.request.json')
        responses = [_read_json_any(p) for p in _unique_attempt_files(api_dir, 'model.response.json')]
        usages = [r.get('usage') for r in responses]
        known = len(requests) == len(responses) and all(
            isinstance(u, dict) and all(type(u.get(k)) is int for k in
                ('prompt_tokens', 'completion_tokens', 'total_tokens')) for u in usages)
        return dict(api_requests=len(requests), api_responses=len(responses), usage_complete=known,
            input_tokens=sum(u['prompt_tokens'] for u in usages) if known else None,
            output_tokens=sum(u['completion_tokens'] for u in usages) if known else None,
            cached_input_tokens=sum(
                ((u.get('prompt_tokens_details') or {}).get('cached_tokens') or 0)
                if isinstance(u.get('prompt_tokens_details'), dict) else 0
                for u in usages
            ) if known else None,
            cost_usd=None)
