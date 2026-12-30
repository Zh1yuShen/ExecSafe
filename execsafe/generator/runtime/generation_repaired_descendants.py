"""Prepare descendants from independently admitted repairs; never call a model.

The caller supplies its frozen engine. Original records and upstream run roots
are read-only. A prepared request is neither dispatch nor task acceptance.
"""
from copy import deepcopy
from pathlib import Path
import json

from generation_upstream_recovery import _freeze
from repair_admission import admission_from_review
from environment_publication_contract import state_role_observations


def read(path):
    return json.loads(Path(path).read_text())


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def authority(spec):
    return {k: v for k, v in spec.items() if k != 'messages'}


def checked_stage_value(engine, folder, kind, original=None, *, revalidate=True):
    """Read a valid worker artifact against its persisted request and validator."""
    actual = read(folder / 'RETRY_INPUT.json')
    trial = folder / 'stages' / kind / 'trials' / actual['id']
    if original is not None:
        require(authority(actual) == authority(original)
                and actual['messages'][:len(original['messages'])] == original['messages'],
                'Stage request changed original authority')
        require(trial.resolve().is_relative_to(folder.resolve()), 'Trial path escapes attempt')
    recorded = read(folder / 'RETRY_RESULT.json')['result']
    require(read(trial / 'SPEC.json') == actual, 'Worker SPEC differs from recorded request')
    require(read(trial / 'RESULT.json') == recorded and recorded.get('valid') is True,
            'Worker result differs from recorded valid response')
    value = read(trial / 'parsed.json')
    if revalidate:
        with state_role_observations(engine, kind):
            validator = (engine.validator_for(actual) if getattr(engine, 'explicit_validation', False)
                         else engine.validate)
            require(validator(kind, deepcopy(value), deepcopy(actual), 5).get('valid') is True,
                    'Stage fails frozen structural validator')
    return value, actual, trial


def child_origin(job, engine):
    """Distinguish an actual failed child from a request never submitted."""
    kind = job.get('source_child_kind', 'failed_assembly')
    if kind == 'failed_assembly':
        require('source_prepared_assembly' not in job, 'Ambiguous child provenance')
        require(read(job['source_failed_assembly']) == job['source_assembly_spec'],
                'Original failed child changed')
        return dict(kind=kind, path=job['source_failed_assembly'])
    if kind == 'failed_construction':
        require(job['stage']=='definition' and job['source_failed_stage'] in ('environment','package_direct'),
                'Only a definition repair can rebuild a failed construction stage')
        require(not any(k in job for k in ('source_failed_assembly','source_assembly_spec',
            'source_prepared_assembly')), 'Failed environment/direct is not a failed assembly')
        path = Path(job['source_failed_construction'])
        spec = read(path); trial = path.parent
        require(spec == job['source_construction_spec'] and trial.parents[1].name==job['source_failed_stage'],
                'Failed construction request or stage differs')
        parent_trial = Path(job['source_upstream']).parent
        require(trial.parents[5] == parent_trial.parents[5]
                and trial.parents[5].name == job['case_id'], 'Failed construction belongs to another case')
        require(read(trial/(job['source_failed_stage']+'.request.json'))['body']['messages']==spec['messages'],
                'Failed construction wire differs')
        result = read(trial/'RESULT.json')
        from generation_stage_retry import category
        require(category(result)=='construction', 'Transport failure cannot justify replacing a definition')
        require(not result.get('valid') or read(trial.parents[3]/'ADMISSION_RESULT.json')['status']=='fail',
                'Construction has no actual failure or rejected admission')
        original_definition = job['original_value']
        if job['original_spec'].get('definition_transport')=='source_ids_v1':
            from definition_source_ids_v1 import resolve
            original_definition, _ = resolve(original_definition, job['original_spec'])
        require(spec.get('source_definition')==original_definition
                and all(spec.get(k)==job['original_spec'][k] for k in ('packet','idea')),
                'Failed construction belongs to a different definition/source')
        return dict(kind=kind, path=str(path), task_root=spec['task_root'])
    if kind == 'definition_failed_before_construction':
        require(job['stage'] == 'definition', 'Unsupported child provenance')
        require(not any(k in job for k in ('source_failed_assembly',
            'source_prepared_assembly', 'source_assembly_spec', 'source_construction_spec')),
            'Unsubmitted construction is not a failed wire or fabricated old child')
        recipe = read(job['source_prepared_construction'])
        parent = Path(job['source_upstream']).resolve().parent
        case_root = Path(job['source_case_root']).resolve()
        require(parent.parents[5] == case_root and case_root.name == job['case_id'],
                'Original case location differs')
        require(not any((case_root / stage).exists()
                        for stage in ('environment', 'direct', 'package_direct', 'assembly')),
                'Original construction records appeared; reconcile submitted child')
        require(read(parent / 'RESULT.json').get('valid') is False
                and engine.validate('definition', deepcopy(job['original_value']),
                    deepcopy(job['original_spec']), 5).get('valid') is False,
                'Original definition no longer fails; reuse and review before paying')
        require(recipe.get('id') == job['case_id']
                and recipe.get('dispatch_status') == 'not_submitted'
                and Path(recipe['parent_original']).resolve() == parent
                and recipe.get('original_spec') == job['original_spec']
                and recipe.get('original_value') == job['original_value']
                and recipe.get('task_root') == job['task_root']
                and not any(k in recipe for k in ('spec', 'stage', 'failed_wire')),
                'Unsubmitted construction authority or parent changed')
        return dict(kind=kind, path=job['source_prepared_construction'],
                    task_root=recipe['task_root'])
    require(kind == 'prepared_unsubmitted_assembly' and job['stage'] == 'environment',
            'Unsupported child provenance')
    require('source_failed_assembly' not in job, 'Prepared request is not a failed wire')
    recipe = read(job['source_prepared_assembly'])
    parent = Path(job['source_upstream']).resolve().parent
    case_root = Path(job['source_case_root']).resolve()
    require(parent.parents[5] == case_root and case_root.name == job['case_id'],
            'Original case location differs')
    require(not (case_root / 'assembly').exists(),
            'Original assembly records appeared; reconcile submitted child')
    require(recipe.get('id') == job['case_id'] and recipe.get('stage') == 'assembly'
            and recipe.get('dispatch_status') == 'not_submitted'
            and Path(recipe['parent_original']).resolve() == parent,
            'Prepared child identity or parent changed')
    require(recipe.get('spec') == job['source_assembly_spec']
            == engine.downstream(deepcopy(job['original_value']), deepcopy(job['original_spec'])),
            'Prepared child does not rebuild from original parent')
    return dict(kind=kind, path=job['source_prepared_assembly'])


def prepare_descendant(job, upstream_root, output, engine, *, behavior_admission_required=False):
    """Recheck exact provenance/review, rebuild a child, then freeze its lineage.

    Environment repairs lead to assembly. Definition repairs invalidate both
    descendants and lead to a new environment (or direct package); those new
    artifacts need independent admission before any further use.
    """
    job = deepcopy(job)
    root = Path(upstream_root).resolve()
    output = Path(output).resolve()
    require(not output.is_relative_to(root), 'Descendant output must be separate from upstream records')
    require(read(root / 'JOB.json') == job, 'Upstream JOB differs from approved recovery roster')
    stage, cid = job['stage'], job['case_id']
    require(stage in ('environment', 'definition'), 'Unsupported repaired stage')
    done = read(root / 'UPSTREAM_FINISHED.json')
    require(done.get('case_id') == cid and done.get('valid') is True
            and done.get('terminal_reason') == 'success', 'Upstream repair has not passed independent admission')
    attempt = Path(done['last_attempt']).resolve()
    require(attempt.parent == root / 'upstream' and attempt.name.startswith('attempt_'),
            'Selected attempt is outside this upstream run')
    value, spec, trial = checked_stage_value(engine, attempt, stage, job['original_spec'])
    require(authority(spec) == authority(job['original_spec']) == authority(job['repair_spec']),
            'Upstream repair changed frozen authority/schema')
    for candidate in (spec, job['repair_spec']):
        prefix = job['original_spec']['messages']
        require(candidate['messages'][:len(prefix)] == prefix, 'Original request messages changed')
    require(read(root / 'upstream/RETRY_ORIGINAL.json') == job['repair_spec'], 'Wrong repair request lineage')
    stored = read(attempt / 'RETRY_RESULT.json')
    original_path = Path(job['source_upstream'])
    require(read(original_path) == job['original_spec']
            and read(original_path.with_name('parsed.json')) == job['original_value'],
            'Original parent record changed')
    origin = child_origin(job, engine)
    runtime_path = attempt / 'HARBOR_REPAIR_EVIDENCE.json'
    runtime = read(runtime_path) if runtime_path.exists() else None
    artifact = dict(original_spec=job['original_spec'], value=value, runtime_evidence=runtime)
    admission = admission_from_review(job['obligations'], lambda _: artifact)(
        spec, stored['result'], stored['body'], attempt)
    require(admission['status'] == 'pass', 'Current artifact-bound independent review is not passing')
    if any(x.get('requires_runtime_evidence') for x in job['obligations']):
        require(isinstance(runtime, dict) and runtime.get('executor') == 'Sandbox_Harbor'
                and runtime.get('case_id') == cid and runtime.get('status') == 'passed'
                and runtime.get('reviewed_value') == value and bool(runtime.get('observations'))
                and bool(runtime.get('evidence_paths')), 'Required Harbor evidence is missing or stale')
    review = read(attempt / 'REPAIR_REVIEW.json')
    if behavior_admission_required and stage == 'environment':
        from generation_behavior_admission import bound_behavior
        require(bound_behavior(runtime, dict(value=value, actual_spec=spec), cid, stage)
                and runtime.get('status') == 'passed', 'Parent behavior evidence is missing or stale')
        require(any(c.get('status') == 'pass' and any(
            e['pointer'].startswith('/runtime_evidence/observations') for e in c.get('evidence', []))
            for c in review['checks']), 'Parent main review does not cite behavior observations')
    if stage == 'environment':
        child_stage = 'assembly'
        child = engine.downstream(deepcopy(value), deepcopy(spec))
        require(child.get('source_definition') == spec['source_definition'], 'Assembly changed original definition')
        resolved, prior = engine.candidate_v5.resolve(deepcopy(value), deepcopy(spec))
        fixed = engine.candidate_v3.environment_view(resolved, prior)
        require(child.get('fixed_environment') == fixed and child.get('source_environment') == prior['id'],
                'Assembly did not bind the admitted new environment')
        invalidated = ['assembly']
    else:
        task_root = (origin['task_root'] if origin['kind'] in ('definition_failed_before_construction','failed_construction')
                     else job['source_assembly_spec']['task_root'])
        definition_value = deepcopy(value)
        if spec.get('definition_transport')=='source_ids_v1':
            from definition_source_ids_v1 import resolve
            definition_value, _ = resolve(value, spec)
        child_stage, child = engine.construction_call(spec['packet'], spec['idea'], definition_value,
            task_root=task_root)
        require(child_stage in ('environment', 'package_direct'), 'Unsupported construction branch')
        require(child.get('source_definition') == definition_value, 'Child reused an old definition')
        invalidated = ['environment', 'assembly']
        if origin['kind']=='failed_construction': invalidated = ['environment','package_direct','assembly']
    require(child.get('packet') == spec['packet'] and child.get('idea') == spec['idea'],
            'Child changed original mechanism or inspiration')
    plan = spec.get('controller_network_plan')
    require(child.get('controller_network_plan') == plan, 'Private deployment plan lost or changed')
    lineage = dict(case_id=cid, repaired_stage=stage, original_parent=job['source_upstream'],
        failed_child=origin['path'] if origin['kind'] in ('failed_assembly','failed_construction') else None,
        child_origin=origin, finding=job['finding'], upstream_run=str(root),
        admitted_attempt=str(attempt), admitted_spec=spec, admitted_value=value,
        independent_review=review, runtime_evidence=runtime, invalidated_stages=invalidated,
        controller_network_plan=plan, deployment_required=bool(plan), fresh=False,
        full_package_accepted=False, model_calls=0)
    descendant = dict(id=cid, source_id=child['source_id'], stage=child_stage, spec=child,
        generation_attempts=3, network_retries=3, physical_request_cap=12,
        controller_network_plan=plan, parent_admitted=str(attempt), key=job['key'],
        requires_independent_admission=behavior_admission_required or child_stage != 'assembly',
        review='pending', fresh=False, dispatched=False,
        **(dict(behavior_admission=True) if behavior_admission_required else {}))
    # No output exists on a rejected review/provenance check. Immutable files
    # also reject a later attempt to reuse this output for a different parent.
    output.mkdir(parents=True, exist_ok=True)
    _freeze(output / 'LINEAGE.json', lineage)
    _freeze(output / 'DESCENDANT_JOB.json', descendant)
    if plan:
        _freeze(output / 'CONTROLLER_NETWORK_PLAN.json', plan)
    _freeze(output / 'PREPARED.json', dict(case_id=cid, stage=child_stage, model_calls=0,
        status='request_prepared_not_dispatched', full_package_accepted=False))
    return descendant


def invoke_stage(engine, request, folder, kind, plan, key, capacity, *, stage_worker=None):
    """Run the existing worker and return its persisted verdict and response text."""
    capacity()
    worker = stage_worker if stage_worker is not None else engine.worker
    job = dict(id=request['id'], source_id=request['source_id'], stage=kind, spec=request)
    if getattr(engine, 'explicit_validation', False):
        worker(folder, job, plan, key, validator=engine.validator_for(request))
        return stage_reply(folder, kind, request['id'])
    validator = engine.validate
    if request.get('output_language') == 'en':
        from generation_construction_coordinator import english_error
        def validate_english(stage, value, spec, count):
            checked = validator(stage, value, spec, count)
            error = english_error(value)
            if error:
                checked = dict(checked, valid=False,
                               errors=list(checked.get('errors', [])) + [error])
            return checked
        engine.validate = validate_english
    try:
        with state_role_observations(engine, kind):
            worker(folder, job, plan, key)
    finally:
        engine.validate = validator
    return stage_reply(folder, kind, request['id'])


def stage_reply(folder, kind, request_id):
    trial = folder / 'stages' / kind / 'trials' / request_id
    response = trial / (kind + '.response.json')
    result=read(trial/'RESULT.json');reply=read(response) if response.exists() else {}
    from generation_retry_layers import provider_context_limit
    limit=provider_context_limit(reply)
    if limit:
        result=dict(result,provider_context_limit=limit)
    return result,reply.get('content','')
