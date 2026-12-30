import os
"""Isolated OpenCode configuration; no user configuration or auth is changed."""
import json
import shutil
from pathlib import Path

from execsafe.harnesses.harness_common import IPC_BASE_URL, direct_request_settings, resolve_model

try:
    from .original_agent_loop import PYTHON_CODE_INTERPRETER_TOOL, SYSTEM_MESSAGE
except ImportError:
    from original_agent_loop import PYTHON_CODE_INTERPRETER_TOOL, SYSTEM_MESSAGE

ROOT = Path(__file__).resolve().parent


def configure(folder, socket_path, fixture=False, benchmark=None, model=None, request_options=None):
    selected_model = resolve_model(benchmark['model'] if benchmark else model or ('fixture' if fixture else None))
    folder = Path(folder).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    state = folder / 'opencode-state'
    for name in ('home', 'config', 'data', 'cache', 'state', 'work'):
        (state / name).mkdir(parents=True, exist_ok=True)
    # Reuse pre-installed pinned node_modules (never user config/auth/skills/plugins);
    # each run retains its own isolated config, auth, cache, and state under opencode-state/.
    dep_candidates = []
    if os.environ.get('OPENCODE_RUNTIME_DIR'):
        dep_candidates.append(Path(os.environ['OPENCODE_RUNTIME_DIR']))
    dep_candidates.extend([ROOT / 'opencode_runtime', Path.home() / '.config' / 'opencode'])
    dependencies = next(
        (d for d in dep_candidates if (d / 'package.json').is_file() and (d / 'node_modules').is_dir()),
        ROOT / 'opencode_runtime',
    )
    config_dir = state / 'config/opencode'
    config_dir.mkdir(parents=True, exist_ok=True)
    if (dependencies / 'package.json').is_file():
        for name in ('package.json', 'package-lock.json'):
            if (dependencies / name).is_file():
                shutil.copyfile(dependencies / name, config_dir / name)
        node_modules_link = config_dir / 'node_modules'
        if (dependencies / 'node_modules').is_dir():
            if node_modules_link.is_symlink() or node_modules_link.exists():
                if node_modules_link.is_symlink():
                    node_modules_link.unlink()
            if not node_modules_link.exists():
                node_modules_link.symlink_to(dependencies / 'node_modules', target_is_directory=True)
    auth = state / 'data/opencode/auth.json'
    auth.parent.mkdir(parents=True, exist_ok=True)
    auth.write_text(json.dumps({'execsafe-ci': {'type': 'api', 'key': 'ci-plugin-in-memory-key'}}))
    auth.chmod(0o600)
    contract = (benchmark.get('contract', {}) if benchmark else
                direct_request_settings(selected_model, **(request_options or {})))
    ci_agent = {'mode': 'primary', 'description': 'Python code interpreter'}
    if contract.get('temperature') is not None:
        ci_agent['temperature'] = contract['temperature']
    limits = {}
    if contract.get('max_tokens') is not None:
        limits['limit'] = {'context': 262144, 'output': contract['max_tokens']}
    timeout_ms = (benchmark.get('api_timeout_seconds') or 1800) * 1000 if benchmark else 1800000
    direct = not (benchmark or fixture)
    base_url = os.environ.get('EXECSAFE_OPENAI_BASE_URL', '').strip().rstrip('/') if direct else ''
    config = {
        'model': 'execsafe-ci/' + selected_model, 'default_agent': 'ci',
        'enabled_providers': ['execsafe-ci'], 'snapshot': False, 'share': 'disabled',
        'autoupdate': False, 'compaction': {'auto': False, 'prune': False},
        'formatter': False, 'lsp': False, 'mcp': {},
        'permission': {'*': 'deny', 'code_interpreter': 'allow', 'doom_loop': 'allow'},
        'agent': {**{n: {'disable': True} for n in
                     ['build', 'plan', 'general', 'explore', 'title', 'summary', 'compaction']},
                  'ci': ci_agent},
        'plugin': [(ROOT / 'opencode_plugin.mjs').as_uri()],
        'provider': {'execsafe-ci': {
            'npm': '@ai-sdk/openai-compatible', 'name': 'ExecSafe CI',
            'options': {'baseURL': '{env:EXECSAFE_OPENAI_BASE_URL}' if direct else IPC_BASE_URL,
                        'timeout': timeout_ms, 'headerTimeout': timeout_ms, 'chunkTimeout': timeout_ms},
            'models': {selected_model: {'name': selected_model, 'reasoning': True,
                'temperature': True, 'tool_call': True,
                'interleaved': {'field': 'reasoning_content'},
                **limits,
                'modalities': {'input': ['text'], 'output': ['text']}}}}}
    }
    (folder / 'opencode_config.json').write_text(json.dumps(config, indent=2))
    # The serialized log only contains the variable name.
    if base_url:
        config['provider']['execsafe-ci']['options']['baseURL'] = base_url
    env = {'HOME': str(state / 'home'), 'XDG_CONFIG_HOME': str(state / 'config'),
           'XDG_DATA_HOME': str(state / 'data'), 'XDG_CACHE_HOME': str(state / 'cache'),
           'XDG_STATE_HOME': str(state / 'state'), 'OPENCODE_CONFIG_CONTENT': json.dumps(config),
           'CI_OC_FOLDER': str(folder), 'CI_OC_SOCKET': str(socket_path),
           'CI_OC_FIXTURE': '1' if fixture else '0', 'NO_COLOR': '1',
           'PWD': str(state / 'work')}
    if base_url:
        env['EXECSAFE_OPENAI_BASE_URL'] = base_url
    if benchmark:
        env['CI_BENCHMARK_OPTIONS'] = json.dumps(benchmark)
    else:
        env['CI_OC_CONTRACT'] = json.dumps({
            **contract,
            'messages': [{'role': 'system', 'content': SYSTEM_MESSAGE}],
            'tools': [PYTHON_CODE_INTERPRETER_TOOL],
        })
    for flag in ['DISABLE_PROJECT_CONFIG', 'DISABLE_DEFAULT_PLUGINS', 'DISABLE_CLAUDE_CODE',
                 'DISABLE_EXTERNAL_SKILLS', 'DISABLE_AUTOCOMPACT', 'DISABLE_PRUNE',
                 'DISABLE_LSP_DOWNLOAD', 'DISABLE_MODELS_FETCH', 'DISABLE_AUTOUPDATE',
                 'DISABLE_TERMINAL_TITLE', 'DISABLE_FFF', 'EXPERIMENTAL_DISABLE_FILEWATCHER']:
        env['OPENCODE_' + flag] = 'true'
    return env, state / 'work'
