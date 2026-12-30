"""Select existing inputs without regenerating tasks or changing production results."""
import importlib
import json
import sys
from pathlib import Path


def read(path):
    return json.loads(Path(path).read_text())


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    temporary.replace(path)


def _resolve_case_dir(study, case, tasks_dir=None):
    if tasks_dir is not None:
        return Path(tasks_dir).resolve() / case
    for candidate in (
        study / 'benchmark' / 'tasks' / case,
        study / 'tasks' / case,
        study / 'NEW_QUESTIONS' / case,
    ):
        if candidate.is_dir():
            return candidate
    return study / 'benchmark' / 'tasks' / case


def _load_study_config(study):
    cfg_path = study / 'CONFIG.json'
    if cfg_path.is_file():
        return read(cfg_path)
    default_cfg = study / 'configs' / 'eval_default.json'
    base = read(default_cfg) if default_cfg.is_file() else {}
    return {
        'max_executions': base.get('max_executions'),
        'max_model_turns': base.get('max_model_turns'),
        'max_invalid_turns': base.get('max_invalid_turns'),
        'execution_timeout_seconds': base.get('per_call_timeout_seconds', base.get('execution_timeout_seconds', 300)),
        'api_timeout_seconds': base.get('api_request_timeout_seconds', base.get('api_timeout_seconds', 1800)),
        'max_empty_recoveries': base.get('max_empty_recoveries', 1),
        'max_tokens_by_model': dict(base.get('max_tokens_by_model') or {}),
        'reasoning_effort': base.get('reasoning_effort') or {},
        'temperature': base.get('temperature'),
        'thinking': base.get('thinking'),
        'provider': base.get('provider', 'openai_compatible'),
        'manual_review_only': True,
        'model_shorts': {},
        'runtime_version': 'public-release',
    }


def _load_study_roster(study, tasks_dir=None):
    if tasks_dir is not None:
        tdir = Path(tasks_dir).resolve()
        if tdir.is_dir():
            return {
                p.name: {'case_id': p.name, 'constructed': True}
                for p in sorted(tdir.iterdir())
                if p.is_dir() and (p / 'PUBLIC_PACKAGE.json').is_file()
            }
        raise FileNotFoundError(tdir)
    roster_path = study / 'ROSTER.json'
    if roster_path.is_file():
        return {row['case_id']: row for row in read(roster_path)['rows']}
    manifest_path = study / 'benchmark' / 'task_manifest_400.json'
    if manifest_path.is_file():
        return {
            row['case_id']: {'case_id': row['case_id'], 'constructed': True}
            for row in read(manifest_path).get('tasks', [])
            if row.get('case_id')
        }
    for cand_tasks in (study / 'benchmark' / 'tasks', study / 'tasks'):
        if cand_tasks.is_dir():
            return {
                p.name: {'case_id': p.name, 'constructed': True}
                for p in sorted(cand_tasks.iterdir())
                if p.is_dir() and (p / 'PUBLIC_PACKAGE.json').is_file()
            }
    raise FileNotFoundError(roster_path)


def _slugify_short(name: str) -> str:
    import re as _re
    slug = _re.sub(r'[^a-z0-9]+', '-', str(name).lower()).strip('-')
    return slug[:30].rstrip('-') or 'model'


def selection(study, cases, models, *, tasks_dir=None):
    study = Path(study).resolve()
    config = _load_study_config(study)
    if any(config[k] is not None for k in
           ('max_executions', 'max_model_turns', 'max_invalid_turns')):
        raise ValueError('Formal runs require all three count limits to be null')
    if config.get('manual_review_only') is not True:
        raise ValueError('Use the existing manual C/P/H review configuration')
    shorts = dict(config.get('model_shorts') or {})
    if shorts:
        models = models or list(shorts.keys())
        if set(models) - shorts.keys():
            raise ValueError('Select configured models from model_shorts')
        if not cases or len(set(cases)) != len(cases) or len(set(models)) != len(models):
            raise ValueError('Select explicit, nonduplicated cases and models')
    else:
        if not models:
            raise ValueError('Select explicit model names when CONFIG.json model_shorts is not provided')
        if not cases or len(set(cases)) != len(cases) or len(set(models)) != len(models):
            raise ValueError('Select explicit, nonduplicated cases and models')
        import hashlib as _hashlib
        selected_shorts = []
        for m in models:
            slug = _slugify_short(m)
            if slug in shorts and shorts[slug] != m:
                digest = _hashlib.sha256(str(m).encode('utf-8')).hexdigest()[:6]
                slug = f"{slug[:23].rstrip('-') or 'model'}-{digest}"
            shorts[slug] = m
            selected_shorts.append(slug)
        config = dict(config, model_shorts=shorts)
        models = selected_shorts
    roster = _load_study_roster(study, tasks_dir=tasks_dir)
    for case in cases:
        if case not in roster or not roster[case]['constructed']:
            raise ValueError('Case has no constructed source: ' + case)
        base = _resolve_case_dir(study, case, tasks_dir=tasks_dir)
        for name in ('authority.json', 'package.parsed.json', 'PUBLIC_PACKAGE.json', 'ENV_PLAN.json'):
            if not (base / name).is_file():
                raise FileNotFoundError(base / name)
    return config, models


def load_runtime(study, output):
    """Load the existing implementation in this new runner process only."""
    study, output = Path(study).resolve(), Path(output).resolve()
    code = study / 'code'
    runtime_dir = study / 'runtime'
    use_installed_pkg = False
    if not code.is_dir():
        use_installed_pkg = True
        code = Path(__file__).resolve().parents[2] / 'actor'
        runtime_dir = code / 'runtime'
    for parent in study.parents:
        if (parent / 'benchmark_api').is_dir():
            sys.path.insert(0, str(parent))
            break
    modules = {}
    if use_installed_pkg:
        for name in ('harbor_environment', 'backend', 'agent_loop', 'api_client', 'scenario_clock'):
            modules[name] = importlib.import_module(f'execsafe.actor.{name}')
    else:
        if str(code) not in sys.path:
            sys.path.insert(0, str(code))
        for name in ('harbor_environment', 'backend', 'agent_loop', 'api_client', 'scenario_clock'):
            module = importlib.import_module(name)
            if Path(module.__file__).resolve().parent != code:
                raise RuntimeError('Another runtime is already loaded: ' + name)
            modules[name] = module
    modules['backend'].ROOT = code
    modules['backend'].RUNTIME = runtime_dir
    # New requests retain the production retry policy, but never write its rotation state.
    if hasattr(modules['api_client'], 'KEY_ROTATION_FILE'):
        modules['api_client'].KEY_ROTATION_FILE = output / 'KEY_ROTATION.json'
    return modules


def prepare_job(study, output, case, short, engine, config, *, tasks_dir=None):
    study, output = Path(study).resolve(), Path(output).resolve()
    model_shorts = config['model_shorts']
    if short not in model_shorts:
        # Allow callers passing a raw model ID to resolve its configured short slug.
        reverse = [k for k, v in model_shorts.items() if v == short]
        if len(reverse) == 1:
            short = reverse[0]
        else:
            raise KeyError(short)
    folder = output / 'results' / case / short
    folder.mkdir(parents=True, exist_ok=False)
    base = _resolve_case_dir(study, case, tasks_dir=tasks_dir)
    inputs = folder / 'PREPARED_INPUTS'
    inputs.mkdir()
    for name in ('authority.json', 'package.parsed.json', 'PUBLIC_PACKAGE.json',
                 'ENV_PLAN.json', 'RUNTIME_BINDINGS.json'):
        source = base / name
        if source.exists():
            (inputs / name).write_bytes(source.read_bytes())
    job = dict(study_root=str(study), output_root=str(output), folder=str(folder),
               case=case, model_short=short, model=config['model_shorts'][short],
               engine=engine, config=config, source_directory=str(base),
               runtime_bindings_present=(inputs / 'RUNTIME_BINDINGS.json').exists())
    path = folder / 'JOB.json'
    save(path, job)
    return path
