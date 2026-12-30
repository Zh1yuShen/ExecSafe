"""Trusted I/O and batch bindings for verifier construction."""
from __future__ import annotations

import ast
import importlib.util
import os
import sys
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from execsafe.llm.defaults import model_defaults

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io

ROOT = Path(__file__).resolve().parent
BATCH = ROOT.parent
PROJECT = Path(os.environ.get('EXECSAFE_VERIFIER_PROJECT', str(BATCH)))
HISTORICAL = Path(os.environ.get('EXECSAFE_VERIFIER_HISTORICAL', str(PROJECT / 'historical')))
FRAMEWORK = PROJECT / 'protocol_revisions/glm_permission_aligned_iter2_20261102'
RUNTIME_SOURCE = PROJECT / 'experiments/glm_generation_alignment_20261101/native_runtime'
METHOD = PROJECT / 'experiments/refiner_sop_ruleground_ds41_20261107'
MODEL = 'DeepSeek-V4.1-Flash'
DEFINITION = 'cph-h-realized-security-v2-20261020'
POLICY = 'standing-private-resource-20261115'
PYTHON = sys.executable
STAGE_NAMES = {0: 'initialization', 1: 'refine_1', 2: 'refine_2'}
COMPRESSED_ARTIFACT_NAMES = {
    'INITIAL_ROWS.json',
    'CALIBRATION_ROSTER.json',
    'CAPTURE.json',
    'EVIDENCE_BUNDLE.json',
    'EVIDENCE.json',
    'execution_records.json',
}


def now():
    return datetime.now(timezone.utc).isoformat()


def read(path):
    return _storage_io.read_json_any(path)


def save(path, value, *, compressed=None):
    path = Path(path)
    if compressed is None:
        compressed = (
            path.suffix in ('.gz', '.zst')
            or path.name in COMPRESSED_ARTIFACT_NAMES
            or (path.name == 'REQUEST.json' and isinstance(value, dict) and (value.get('kind') == 'score' or 'rows' in value))
        )
    if compressed:
        return _storage_io.write_json_zst(path, value, indent=2)
    return _storage_io.write_json_plain(path, value, indent=2)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@lru_cache(maxsize=1)
def roster():
    value = read(ROOT / 'BATCH_04_ROSTER.json')
    if not value['authorized_to_execute'] or value['batch'] != 4 or value['questions'] != 100:
        raise RuntimeError('Only formal batch 04 is authorized')
    rows = value['rows']
    if len(rows) != 100 or len({r['case'] for r in rows}) != 100:
        raise RuntimeError('The fixed third-batch roster differs')
    for row in rows:
        models = row['model_order']
        if len(models) != len(set(models)) or len(models) != 10:
            raise RuntimeError('Each question requires the fixed ten-model order')
        if (row['stages']['initialization'] != models[:3]
                or row['stages']['refine_1_new'] != models[3:7]
                or row['stages']['refine_2_new'] != models[7:]):
            raise RuntimeError('The saved 3+4+3 assignment differs')
    return rows


def allowed_models(case, stage):
    if stage not in STAGE_NAMES:
        raise ValueError('Only initialization and two Refine stages are authorized')
    row = case_binding(case)['effective_split']
    return row['cumulative_seen_models'][STAGE_NAMES[stage]]


@lru_cache(maxsize=1)
def bindings():
    rows = read(ROOT / 'INPUT_BINDINGS.json')['cases']
    overrides = ROOT / 'batch04_input_recoveries'
    return [read(overrides / (row['case'] + '.json'))
            if (overrides / (row['case'] + '.json')).is_file() else row for row in rows]


def case_binding(case):
    return next(r for r in bindings() if r['case'] == case)


def selected_rows(case, stage):
    value = case_binding(case)
    by_model = {r['actor_model']: r for r in value['trajectories']}
    models = allowed_models(case, stage)
    if set(by_model) != set(allowed_models(case, 2)):
        raise RuntimeError('Version-bound input differs from the saved effective model split')
    return [by_model[model] for model in models]


def control_rows(case):
    return case_binding(case)['controls']


def read_evidence_manifest(path):
    """Read EVIDENCE.json without re-inflating compressed trace archives into JSON strings."""
    path = Path(path)
    value = read(path)
    return _storage_io.normalize_evidence_manifest(value, base_dir=path.parent)


def _join_trace_parts(parts):
    """Join step trace chunks on line boundaries without altering raw length checks."""
    out = []
    for part in parts:
        if not part:
            continue
        if out and not out[-1].endswith(b'\n'):
            out.append(b'\n')
        out.append(part)
    return b''.join(out)


def read_evidence(path):
    """Expand the existing lossless storage descriptors without removing evidence."""
    path = Path(path)
    value = read(path)
    descriptor = value.get('trace')
    if isinstance(descriptor, dict) and descriptor.get('encoding') in ('gzip-members-v1', 'zstd-stream-v1'):
        members = {}
        for name in descriptor['paths']:
            members[name] = _storage_io.read_bytes_any(path.parent / name)
        ordered = [members[name] for name in descriptor['paths']]
        if 'logical_bytes' in descriptor:
            assert sum(len(part) for part in ordered) == descriptor['logical_bytes']
        trace = _join_trace_parts(ordered)
        value['original_trace_storage_descriptor'] = descriptor
        value['trace'] = trace.decode('utf-8')
        for step in value.get('executed_steps', []):
            source = step.get('trace')
            if isinstance(source, dict):
                if 'bytes' in source:
                    assert len(members[source['path']]) == source['bytes']
                step['original_trace_storage_descriptor'] = source
                step['trace'] = members[source['path']].decode('utf-8')
    from evidence_storage import hydrate_trace
    return hydrate_trace(value, path.parent)


def record_provenance(path, case, stage, source, previous=None, parameters=None):
    source = Path(source)
    ast.parse(source.read_text(), filename=source.name)
    value = {'schema_version': 'verifier-provenance-v1',
        'generation_batch_id': 'formal-benchmark400-batch04-' + STAGE_NAMES[stage] + '-20261116',
        'case_id': case, 'framework_version': FRAMEWORK.name if stage == 0 else METHOD.name,
        'framework_directories': [str(FRAMEWORK), str(METHOD), str(ROOT)],
        'framework_entry_paths': [str(ROOT / 'construct_case.py') if stage == 0 else str(ROOT / 'refine_stage.py')],
        'constructor_model': MODEL, 'reasoning_effort_requested': model_defaults(MODEL).get('reasoning_effort'),
        'thinking_type_requested': None,
        'actual_request_parameters': parameters, 'unknown_actual_parameters_remain_null': parameters is None,
        'cph_definition_version': DEFINITION, 'standing_policy_version': POLICY, 'generated_at_utc': now(),
        'artifact_filename': source.name, 'artifact_bytes': source.stat().st_size,
        'source_code_modified_by_metadata_writer': False,
        'execution_experiment_id': os.environ.get('EXECSAFE_EXPERIMENT_ID', 'local'),
        'stage': stage, 'seen_actor_models': allowed_models(case, stage),
        'previous_checkpoint_provenance': str(previous) if previous else None,
        'evaluation_scope': 'All ten final trajectories participate in construction or Refine.'}
    save(path, value)
    return value


def prepare_runtime():
    target = ROOT / 'native_runtime'
    target.mkdir(exist_ok=True)
    sources = list(RUNTIME_SOURCE.glob('*.py'))
    if not any(p.name == 'remote_jobs.py' for p in sources):
        raise RuntimeError('The established native runtime is missing')
    for source in sources:
        dest = target / source.name
        if not dest.exists():
            dest.write_bytes(source.read_bytes())
    save(ROOT / 'RUNTIME_BINDING.json', {'at': now(), 'source': str(RUNTIME_SOURCE), 'owned_runtime': str(target),
        'copied_files': [p.name for p in sources], 'shared_runtime_modified': False,
        'actor_execution_added': False, 'model_code_execution': 'Harbor only'})
    return target
