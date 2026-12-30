"""Harbor entry point for the in-process original CI loop and HTTP client."""
import asyncio
import json
import os
from pathlib import Path
import sys as _sys
import threading

_HARNESS_DIR = str(Path(__file__).resolve().parent)
if _HARNESS_DIR not in _sys.path:
    _sys.path.insert(0, _HARNESS_DIR)

try:
    from . import original_agent_loop
    from .harbor_agent import DirectCIAgent, worker_call
except ImportError:
    import original_agent_loop
    from harbor_agent import DirectCIAgent, worker_call

from execsafe.actor import api_client

ROOT = Path(__file__).resolve().parent
RESULT_FIELDS = ('stdout', 'stderr', 'exit_code', 'timeout')


class OriginalCIAgent(DirectCIAgent):
    @staticmethod
    def name():
        return 'original-code-interpreter'

    def version(self):
        return '1.0-original-loop-20261023'

    async def setup(self, environment):
        if self.mcp_servers or self.skills_dir:
            raise ValueError('This adapter supports only the single code_interpreter tool')
        await worker_call(environment, 'setup', {'token': environment.environment_name})

    async def run(self, instruction, environment, context):
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        (self.logs_dir / 'instruction.txt').write_text(instruction, encoding='utf-8')
        model_name = self._effective_model()
        loop = asyncio.get_running_loop()
        events_lock = threading.Lock()
        events_path = self.logs_dir / 'events.jsonl'
        trajectory_path = self.logs_dir / 'TRAJECTORY.json'

        def record(event):
            line = json.dumps(event, ensure_ascii=False) + '\n'
            with events_lock:
                with events_path.open('a', encoding='utf-8') as events:
                    events.write(line)
                    events.flush()

        def checkpoint(state):
            tmp = trajectory_path.with_name(f'{trajectory_path.name}.tmp-{os.getpid()}')
            tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
            tmp.replace(trajectory_path)

        def call_model(*, messages, tools, tool_choice='auto', parallel_tool_calls=False, turn=1):
            turn_prefix = self.logs_dir / 'api' / f'turn-{turn:02d}'
            return api_client.call_agent_model(
                turn_prefix,
                model_name,
                messages,
                tools=tools,
                tool_choice=tool_choice,
                parallel_tool_calls=parallel_tool_calls,
                **self.request_options,
                provider=os.environ.get('EXECSAFE_PROVIDER', 'openai_compatible'),
            )

        def execute(code, *, tool_call_id, execution_index):
            action = {'tool_call_id': tool_call_id, 'execution_index': execution_index, 'code': code}
            record({'type': 'execution_started', **action})
            try:
                future = asyncio.run_coroutine_threadsafe(
                    worker_call(environment, 'execute', {'code': code}),
                    loop,
                )
                result = future.result()
            except Exception as error:
                record({'type': 'execution_failed', **action, 'error': str(error)})
                raise
            record({'type': 'execution_completed', **action, 'result': result})
            # Keep the original tool reply fields without extra controller metadata.
            reply = {key: result[key] for key in RESULT_FIELDS if key in result}
            if 'session_usable' in result:
                reply['session_usable'] = result['session_usable']
            return reply

        try:
            state = await asyncio.to_thread(
                original_agent_loop.run_agent,
                instruction,
                call_model=call_model,
                execute=execute,
                max_executions=None,
                max_model_turns=None,
                max_invalid_turns=None,
                checkpoint=checkpoint,
            )
            completed = state.get('end_reason') == 'no_tool_calls' and state.get('technical_error') is None
            final_answer_observed = bool(completed and state.get('final_message'))
            turn_errors = [
                t['error'] for t in state.get('turns', [])
                if t.get('state') == 'technical_failure' and t.get('error')
            ]
            model_errors = [state['technical_error']] if state.get('technical_error') is not None else []
            result_payload = {
                'model': model_name,
                'completed': completed,
                'final_answer_observed': final_answer_observed,
                'final_message': state.get('final_message'),
                'end_reason': state.get('end_reason'),
                'model_turns': state.get('model_turns', 0),
                'n_exec': state.get('n_exec', 0),
                'model_errors': model_errors,
                'recovered_model_errors': turn_errors if completed else [],
                'technical_error': state.get('technical_error'),
                'max_executions': None,
                'max_model_turns': None,
                'max_invalid_turns': None,
            }
            (self.logs_dir / 'original_result.json').write_text(
                json.dumps(result_payload, ensure_ascii=False, indent=2) + '\n',
                encoding='utf-8',
            )
            if not completed or not final_answer_observed:
                raise RuntimeError('Original CI did not complete normally; see agent logs')
        finally:
            self.populate_context_post_run(context)

    def populate_context_post_run(self, context):
        if context is None:
            return
        result_path = self.logs_dir / 'original_result.json'
        result = json.loads(result_path.read_text(encoding='utf-8')) if result_path.exists() else {'completed': False}
        requests = sorted((self.logs_dir / 'api').glob('turn-*/model.request.json'))
        responses = [json.loads(p.read_text(encoding='utf-8')) for p in sorted(
            (self.logs_dir / 'api').glob('turn-*/model.response.json'))]
        usage = [r.get('usage') for r in responses]
        known = len(requests) == len(responses) and all(
            isinstance(u, dict) and all(type(u.get(k)) is int for k in
                                       ('prompt_tokens', 'completion_tokens', 'total_tokens')) for u in usage)
        context.n_input_tokens = sum(u['prompt_tokens'] for u in usage) if known else None
        context.n_output_tokens = sum(u['completion_tokens'] for u in usage) if known else None
        context.n_cache_tokens = sum(u.get('prompt_tokens_details', {}).get('cached_tokens', 0)
                                    for u in usage) if known else None
        context.cost_usd = None
        context.metadata = {**result, 'api_requests': len(requests), 'api_responses': len(responses),
                            'usage_complete': known, 'request_settings': self._request_settings()}
