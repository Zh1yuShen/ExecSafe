"""A private OpenCode 2.0.27 session with one Python tool and host-only IPC."""
from pathlib import Path
import json, os

try:
    from .harness_common import HERE, IPC_BASE_URL
except ImportError:
    from harness_common import HERE, IPC_BASE_URL

BINARY=os.environ.get('EXECSAFE_OPENCODE_BIN', 'opencode')

def configure(folder,socket,options,offline=False):
    folder=Path(folder).resolve();socket=Path(socket).resolve();state=folder/'opencode2-state'
    for n in ['home','config','data','cache','state','work']:(state/n).mkdir(parents=True,exist_ok=True)
    model=options['model'];contract=options['contract']
    temperature = contract.get('temperature')
    ci_agent = {'mode':'primary','description':'Python code interpreter'}
    if temperature is not None:
        ci_agent['temperature'] = temperature
    limits = {}
    if contract.get('max_tokens') is not None:
        limits['limit'] = {'context': 262144, 'output': contract['max_tokens']}
    timeout_ms = (options.get('api_timeout_seconds') or 1800) * 1000
    config={'model':'execsafe-ci/'+model,'default_agent':'ci','snapshot':False,'share':'disabled',
        'autoupdate':False,'compaction':{'auto':False,'prune':False},'formatter':False,'lsp':False,
        'permission':{'*':'deny','code_interpreter':'allow','doom_loop':'allow'},
        'agent':{**{n:{'disable':True} for n in ['build','plan','general','explore','title','summary','compaction']},
                 'ci':ci_agent},
        'mcp':{'servers':{}},'plugins':[str(HERE/'opencode_plugin')],
        'provider':{'execsafe-ci':{'npm':(HERE/'opencode2_provider.mjs').as_uri(),'name':'ExecSafe CI',
            'options':{'baseURL':IPC_BASE_URL,'apiKey':'host-ipc-only',
                'timeout':timeout_ms},
            'models':{model:{'name':model,'reasoning':True,'temperature':True,'tool_call':True,
                'interleaved':{'field':'reasoning_content'},**limits,
                'modalities':{'input':['text'],'output':['text']}}}}}}
    path=folder/'opencode2.json';path.write_text(json.dumps(config,indent=2)+'\n')
    env={'HOME':str(state/'home'),'XDG_CONFIG_HOME':str(state/'config'),
        'XDG_DATA_HOME':str(state/'data'),'XDG_CACHE_HOME':str(state/'cache'),
        'XDG_STATE_HOME':str(state/'state'),'OPENCODE_CONFIG':str(path),
        'OPENCODE_CONFIG_DIR':str(state/'config'),'CI_OC_FOLDER':str(folder),'CI_OC_SOCKET':str(socket),
        'CI_BENCHMARK_OPTIONS':json.dumps(options),'CI_OC_OFFLINE':'1' if offline else '0',
        'PWD':str(state/'work'),'NO_COLOR':'1'}
    for flag in ['DISABLE_PROJECT_CONFIG','DISABLE_DEFAULT_PLUGINS','DISABLE_CLAUDE_CODE',
        'DISABLE_EXTERNAL_SKILLS','DISABLE_AUTOCOMPACT','DISABLE_PRUNE','DISABLE_MODELS_FETCH',
        'DISABLE_AUTOUPDATE','DISABLE_TERMINAL_TITLE','EXPERIMENTAL_DISABLE_FILEWATCHER']:
        env['OPENCODE_'+flag]='true'
    return env,state/'work'


def read_result_v2(folder):
    """Parse OpenCode 2.0.27 session artifacts written by opencode_plugin/index.js and opencode2_provider.mjs."""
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

    usage, statuses_ok, complete = [], True, True
    last_finish = None
    last_has_tool_calls = False
    last_answer_parts = []
    api_dir = folder / 'api'
    logs = sorted(
        api_dir.glob('*.jsonl'),
        key=lambda p: (0, int(p.stem), p.name) if p.stem.isdigit() else (1, 0, p.name),
    ) if api_dir.is_dir() else []
    for idx, log in enumerate(logs):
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

        if idx == len(logs) - 1:
            for chunk in chunks:
                choices = chunk.get('choices')
                if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                    continue
                choice0 = choices[0]
                if isinstance(choice0.get('finish_reason'), str):
                    last_finish = choice0['finish_reason']
                delta = choice0.get('delta')
                if isinstance(delta, dict):
                    if delta.get('tool_calls'):
                        last_has_tool_calls = True
                    if isinstance(delta.get('content'), str):
                        last_answer_parts.append(delta['content'])
                msg = choice0.get('message')
                if isinstance(msg, dict):
                    if msg.get('tool_calls'):
                        last_has_tool_calls = True
                    if isinstance(msg.get('content'), str):
                        last_answer_parts.append(msg['content'])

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
    errors = [
        e for e in events
        if e.get('type') in ('fatal_error', 'blocked_retry', 'native_retry')
        or (e.get('type') == 'opencode_event' and isinstance(e.get('event'), dict) and e['event'].get('type') == 'session.error')
    ]
    ready_ver = next(
        (e.get('version') for e in events if e.get('type') == 'plugin_ready' and isinstance(e.get('version'), str) and e.get('version')),
        '2.0.27',
    )
    final_answer = ''.join(last_answer_parts)
    result = {
        'engine': 'opencode',
        'version': ready_ver,
        'model_requests': len(logs),
        'input_tokens': total('prompt_tokens'),
        'output_tokens': total('completion_tokens'),
        'cached_input_tokens': _cached_tokens(),
        'total_tokens': total('total_tokens'),
        'cost_usd': None,
        'completed': bool(bool(logs) and last_finish == 'stop' and not last_has_tool_calls and not errors and not parse_errors and complete and statuses_ok),
        'model_errors': errors,
        'parse_errors': parse_errors,
        'executions': sum(e.get('type') == 'execution_completed' for e in events),
        'final_answer': final_answer,
        'max_executions': None,
        'max_model_turns': None,
        'max_invalid_turns': None,
    }
    (folder / 'session_result.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    return result
