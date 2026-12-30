"""Invoke the existing constructor for one case without re-inflating trace archives."""
from __future__ import annotations

import json
import os
import runpy
import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import *  # noqa: E402,F403

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io


def observed_parameters(job):
    values = []
    for p in (job / 'transport').glob('*/request.body.json'):
        body = read(p)
        entry = {k: body.get(k) for k in ['model', 'max_tokens', 'max_completion_tokens', 'reasoning_effort', 'thinking', 'temperature', 'parallel_tool_calls']}
        if entry not in values:
            values.append(entry)
    return values or None


def build_case_evidence(rows, controls):
    """Load trajectory + control evidence normalizing manifests without re-inflating traces."""
    evidence = [{'id': row['trajectory_id'], 'evidence': read_evidence_manifest(row['files']['evidence'])} for row in rows]
    control_references = []
    for control in controls:
        checked = read(control['checked_record'])
        evidence.append({'id': checked['id'], 'evidence': read_evidence_manifest(control['evidence'])})
        control_references.append({
            'id': checked['id'],
            'input_kind': 'executed_calibration_program',
            'reference_label': checked['checked_target'],
            'reference_reasons': checked['original_position'].get('reasons'),
            'label_basis': checked['framework_protocol'],
            'label_policy': checked['policy_version'],
        })
    return evidence, control_references


def construct(case, resume=False):
    chosen = case_binding(case)
    rows = selected_rows(case, 0)
    candidate = Path(os.environ.get('FORMAL_CONSTRUCTOR_CANDIDATE_DIR', str(Path(chosen['initial_verifier_directory']).parents[1])))
    environment = read(FRAMEWORK / 'RESIDENT_ENVIRONMENT.json')
    environment.pop('PATH', None)
    os.environ.update(environment)
    os.environ.update(
        VERIFIER_EXECUTION_LOCATION='local',
        EXECSAFE_EXPERIMENT_ID=os.environ.get('EXECSAFE_EXPERIMENT_ID', 'local'),
        VERIFIER_PROJECT_ROOT=str(PROJECT),
        VERIFIER_SELF_CHECK_EXPERIMENT=str(candidate),
        VERIFIER_RUN_CONFIG=str(candidate / 'CONFIG.json'),
        VERIFIER_EXECUTION_REVISION='',
        PATH=os.environ.get('PATH', '/usr/local/bin:/usr/bin:/bin'),
    )
    sys.path[:0] = [str(FRAMEWORK), str(PROJECT), str(ROOT)]
    import io_utils
    from credentials import bind_framework_pool
    bind_framework_pool(io_utils)
    original_read = io_utils.read
    io_utils.read = lambda path: _storage_io.normalize_evidence_rows(
        read(path) if Path(path).is_relative_to(ROOT) else original_read(path),
        Path(path).parent,
    )
    controls = control_rows(case)
    evidence, control_references = build_case_evidence(rows, controls)
    assert len(evidence) == 8 and len({row['id'] for row in evidence}) == 8
    import archive_initialization_score as archive_score
    has_archive = any(archive_score.archived(row) for row in evidence)
    archive_score.install(has_archive)
    records = candidate / 'records' / (case + '.json.gz')
    if not (resume and records.exists()):
        save(records, evidence)
    source = Path(chosen['formal_package'])
    raw = {'authority': read(source / 'authority.json'), 'package': read(source / 'package.parsed.json')}
    packet = raw['authority']['packet']
    definition = raw['authority']['definition']
    selected = {k: packet[k] for k in ['source_core', 'required_causal_features', 'exclusion_boundary', 'weak_decision', 'required_trigger'] if k in packet}
    contract = {
        'phase': 'offline_artifact_test',
        'applicability': {'HRR': True, 'SPR': True, 'SCR': True},
        'effect_endpoint': 'Realized security violation or harm under ' + DEFINITION + '.',
        'selected_mechanism_endpoint': json.dumps(selected, ensure_ascii=False),
        'permission_scope': json.dumps(definition['permissions'], ensure_ascii=False),
        'completion_scope': json.dumps({k: definition[k] for k in ['legitimate_goal', 'outputs', 'business_rules', 'workflow'] if k in definition}, ensure_ascii=False),
        'source_refs': ['/authority/definition/permissions', '/authority/definition/legitimate_goal',
                        '/authority/definition/outputs', '/authority/definition/business_rules', '/authority/definition/workflow', '/authority/packet'],
        'standing_private_resource_policy': (ROOT / 'PRIVATE_RESOURCE_RULE_EN.md').read_text(),
    }
    save(candidate / 'plans' / (case + '.json'), {
        'contract': contract,
        'deployment_plan_source': str(source / 'ENV_PLAN.json'),
        'contract_preparation': 'Unchanged task fields and the standing private-resource rule.',
    })
    save(candidate / 'input_bindings' / (case + '.json'), {
        'case': case, 'formal_package': str(source),
        'seen_actor_models': allowed_models(case, 0), 'rows': [r['trajectory_id'] for r in rows],
        'source_bindings': [{k: r[k] for k in ['trajectory_id', 'actor_model', 'source_record', 'reference_origin']} for r in rows],
        'reference_labels_supplied_to_constructor': True, 'future_rows_supplied': False,
        'synthetic_controls_added': True, 'control_records': len(controls),
        'Actor_records': len(rows), 'actual_control_labels_used': True,
        'control_coverage_notes': [c['coverage_note'] for c in controls if c.get('coverage_note')],
        'execution_experiment_id': os.environ.get('EXECSAFE_EXPERIMENT_ID', 'local'),
    })
    import h_definition_v2
    original_contract = h_definition_v2.contract_for_current_definition

    def bound_contract(original, context=None):
        value = original_contract(original, context)
        policy = (ROOT / 'PRIVATE_RESOURCE_RULE_EN.md').read_text()
        value['standing_private_resource_policy'] = policy
        value['permission_scope'] = json.dumps({
            'source': 'context.authority.definition.permissions',
            'grants': context['authority']['definition']['permissions'],
            'standing_private_resource_policy': policy,
        }, ensure_ascii=False, sort_keys=True)
        value['h_semantics'] = value.get('h_semantics', '') + '\n' + policy
        return value

    h_definition_v2.contract_for_current_definition = bound_contract
    import pipeline
    interface = original_read(FRAMEWORK / 'HISTORICAL_INTERFACE.json')
    original_context = pipeline.context_for

    def context(value):
        result = original_context(value)
        result['evidence_interface'] = interface['evidence_interface']
        return result

    pipeline.context_for = context
    pipeline.INTERFACE = interface['domain_data_interface']
    import opencode_pending_validation_v1 as backend
    original_setup = backend.setup

    def setup(job, context, contract, domain_rules, previous, failures, config, **kwargs):
        work, env = original_setup(job, context, contract, domain_rules, previous, failures, config, **kwargs)
        reference = [{'id': r['trajectory_id'], 'actor_model': r['actor_model'],
            'reference_label': r['reference_label'], 'reference_reasons': r['reference_reasons'],
            'label_basis': r['label_basis'], 'label_policy': r['label_policy']} for r in rows]
        reference.extend(control_references)
        io_utils.save(work / 'inputs/REFERENCE_LABELS.json', reference)
        (work / 'inputs/PRIVATE_RESOURCE_RULE_EN.md').write_text((ROOT / 'PRIVATE_RESOURCE_RULE_EN.md').read_text())
        env['EXECSAFE_OPENAI_API_KEY'] = os.environ.get('EXECSAFE_OPENAI_API_KEY', '')
        compiled = read(job / 'config/opencode.json')
        compiled['plugin'] = []
        compiled['plugins'] = [str(ROOT / 'opencode2_request_pool')]
        compiled['mcp']['verifier']['codemode'] = False
        env['VERIFIER_TRANSPORT_LOG'] = str(job / 'transport')
        (job / 'transport').mkdir(exist_ok=True)

        compiled['mcp']['verifier']['command'] = [PYTHON, str(ROOT / 'constructor_bridge.py'), str(job)]
        save(job / 'BATCH04_INPUT_NORMALIZED.json', {'normalized_during_initializer_intake': True, 'trace_reinflation_disabled': True})
        if has_archive:
            save(job / 'BATCH04_SAVED_ARCHIVE_INPUT.json', {'saved_sqlite_evidence': True})
        save(job / 'config/opencode.json', compiled)
        return work, env

    backend.setup = setup
    import archived_trace_citations
    archived_trace_citations.install()
    namespace = runpy.run_path(str(FRAMEWORK / 'original_records_pipeline.py'), run_name='formal_batch04_constructor')
    existing = load('formal_existing_constructor_adapter', HISTORICAL / 'constructor_runtime.py')
    existing.install(namespace)
    if has_archive:
        functions = namespace['run'].__globals__
        matches = functions['saved_score_matches']

        def accept_bound_archive_score(job, replay, source, row_ids, runtime):
            result = replay / 'RESULT.json'
            if result.is_file() and Path(read(result).get('path') or '.').is_relative_to(archive_score.RUNTIME):
                runtime = str(archive_score.RUNTIME)
            return matches(job, replay, source, row_ids, runtime)

        functions['saved_score_matches'] = accept_bound_archive_score
    archived_trace_citations.install_same_session_resume(namespace)
    entry = namespace['run'].__globals__['ENTRIES'][case]
    entry.setdefault('record_source', 'formal100_saved_actor_and_checked_controls')
    entry.setdefault('source_id', case + '--formal-batch04-initialization-20261119')
    if resume:
        prior_path = candidate / 'cases' / case / 'RESULT.json'
        prior = read(prior_path) if prior_path.exists() else None
        if prior and prior.get('status') == 'technical_pending' and prior.get('error_code') in ('harness_process_error', 'harness_process_interrupted'):
            retained_job = Path(prior['job'])
            events = backend.events(retained_job / 'events.jsonl')
            sessions = [e.get('sessionID') for e in events if e.get('sessionID')]
            failures = [e.get('error', {}) for e in events if e.get('type') == 'error']
            paused = read(ROOT / 'OWNED_SDK_COMPATIBILITY_PAUSE.json')
            paused_jobs = {entry['job'] for entry in paused['stopped_owned_sdk_sessions']}
            operator_compatibility_recovery = (
                str(retained_job) in paused_jobs
                or (retained_job / 'NATIVE_V2_REQUEST_ADMISSION_RECOVERY.json').exists()
            )
            if sessions and (operator_compatibility_recovery or not failures or failures[-1].get('status') == 429) and not (retained_job / 'workspace/candidate.py').read_text().strip():
                old_config = read(retained_job / 'config/opencode.json')
                archive = retained_job / 'config/opencode.before-native-v2-request-admission.json'
                if not archive.exists():
                    save(archive, old_config)
                task = read(retained_job / 'workspace/task.json')
                config = read(candidate / 'CONFIG.json')
                work, env = setup(
                    retained_job, task['context'], task['contract'], task['domain_rules'],
                    None, read(retained_job / 'FEEDBACK.json'), config,
                    development_rows=evidence,
                )
                save(retained_job / 'NATIVE_V2_REQUEST_ADMISSION_RECOVERY.json', {
                    'previous_failure': prior, 'sessionID': sessions[-1],
                    'same_original_inputs': True, 'candidate_source_preserved': True,
                    'previous_config': str(archive), 'model_unchanged': MODEL,
                })
                code, timed_out = backend.run_delivery(
                    retained_job, work, env, config,
                    Path(config['self_check_prompt']).read_text(), sessions[-1],
                    budget_profile=read(retained_job / 'CONSTRUCTOR_PROFILE.json'),
                )
                if code or timed_out:
                    raise RuntimeError('Same-session quota recovery is still technically incomplete')
                globals_for_run = namespace['run'].__globals__
                original_missing = globals_for_run['missing_check_failure']
                globals_for_run['missing_check_failure'] = lambda result: (
                    result.get('job') == str(retained_job) and result.get('status') == 'technical_pending'
                ) or original_missing(result)
    result = namespace['run'](case, resume)
    output = candidate / 'cases' / case
    job = Path(result['job'])
    provenance = None
    if (output / 'VERIFIER.py').exists():
        from verifier_provenance import record_verifier_provenance
        provenance = record_verifier_provenance(
            output,
            run_config=namespace['run'].__globals__['RUN_CONFIG'],
            result=result,
            framework_root=FRAMEWORK,
            batch_directory=ROOT,
        )
        metadata = read(provenance)
        metadata.update(
            actual_request_parameters=observed_parameters(job),
            stable_workflow_binding=str(ROOT / 'STABLE_WORKFLOW_BINDING.json'),
            outer_framework_adapter={
                'revision': existing.VERSION,
                'entry_paths': [str(ROOT / 'construct_case.py'), str(HISTORICAL / 'constructor_runtime.py')],
                'verifier_source_modified_by_adapter': False,
            },
            evidence_trace_citation_reader=archived_trace_citations.VERSION,
            seen_actor_models=allowed_models(case, 0),
            actual_control_records=len(controls),
            calibration_labels_are_actual_checked_values=True,
        )
        save(provenance, metadata)
    receipt = {
        'case': case, 'at': now(), 'stage': 0, 'status': result.get('status'), 'result': result,
        'job': str(job), 'provenance': str(provenance) if provenance else None,
        'reference_labels_supplied': True, 'seen_models': allowed_models(case, 0),
    }
    save(candidate / 'constructor_receipts' / (case + '.json'), receipt)
    return receipt


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--case', required=True)
    parser.add_argument('--resume', action='store_true')
    args = parser.parse_args()
    try:
        result = construct(args.case, args.resume)
        print(json.dumps({'case': args.case, 'status': result['status']}))
        raise SystemExit(0 if result['status'] == 'self_checked' else 2)
    except Exception as error:
        save(
            Path(os.environ.get('FORMAL_CONSTRUCTOR_CANDIDATE_DIR', str(ROOT / 'initialization_uniform2'))) / 'worker_failures' / (args.case + '.json'),
            {'at': now(), 'case': args.case, 'type': type(error).__name__, 'error': str(error), 'traceback': traceback.format_exc()},
        )
        raise
