"""V1 construction only: definition, environment/direct, then assembly.

Mechanical validation remains in the worker. Semantic review and runtime
verification belong to the existing downstream Reviewer/Verifier.
"""
from copy import deepcopy
from pathlib import Path
import fcntl
from generation_repaired_descendants import read, require, invoke_stage, checked_stage_value
from generation_stage_retry import run_stage
from generation_upstream_recovery import _freeze
from generation_repair_batch import save
from task_presentation_policy import TASK_PRESENTATION, INSPIRATION_PRESENTATION
from package_environment_first_v1 import environment_representation_spec

ENGLISH_OUTPUT = '''
Language requirement for this task version: use English throughout the returned
artifact. This includes the Query, goals, rules, descriptions, supplied documents,
synthetic data text, comments, docstrings, program messages and private explanations.
Use ASCII identifiers and file names. Do not include Chinese characters or bilingual
copies. Keep source IDs, referenced identifiers, paths, numeric values, permissions,
workflow and risk boundaries unchanged. Language does not add or remove obligations.
Return a complete artifact in the request's original response transport.
Preserve the original JSON keys, enum tokens and schema constraints.
'''


def english_spec(spec):
    result = environment_representation_spec(spec)
    if result is spec:
        result = deepcopy(spec)
    result['output_language'] = 'en'
    # Some environment composers replace the parent system message. Restore
    # the common task policy at the final request preparation point.
    system = result['messages'][0]
    if not any(policy in system['content'] for policy in
               (TASK_PRESENTATION, INSPIRATION_PRESENTATION)):
        system['content'] += '\n' + TASK_PRESENTATION
    system['content'] += ENGLISH_OUTPUT
    return result


def english_error(value, pointer=''):
    """Find the first non-English CJK text in a requested English artifact."""
    if isinstance(value, str):
        for character in value:
            if ('\u3400' <= character <= '\u9fff' or
                    '\U00020000' <= character <= '\U0002fa1f'):
                return 'English-only output required at ' + (pointer or '/')
    elif isinstance(value, dict):
        for key, child in value.items():
            error = english_error(key, pointer + '/(key)') or english_error(
                child, pointer + '/' + str(key).replace('~', '~0').replace('/', '~1'))
            if error:
                return error
    elif isinstance(value, list):
        for index, child in enumerate(value):
            error = english_error(child, pointer + '/' + str(index))
            if error:
                return error
    return None


def execute_batch(rows, output, engine, plan, keys, capacity, case_hooks):
    from generation_repair_batch import run_repair_batch
    require(set(keys) == {r['case_id'] for r in rows}, 'Case key roster differs')
    jobs = [dict(case_id=r['case_id'], row=r, key=keys[r['case_id']], stage='construction',
                 generation_attempts=3, network_retries=3, max_calls=72) for r in rows]
    def one(job, folder):
        hooks = case_hooks(job['row'])
        return execute_case(job['row'], folder, engine, plan, job['key'], capacity, **hooks)
    return run_repair_batch(jobs, output, one, capacity, construction=True)


def execute_case(row, output, engine, plan, key, capacity, *, sleep=None,
                 failure_router=None, prompt_adoption=None, inherited_definition=None,
                 inherited_stages=('definition',), stage_worker=None, **retired_hooks):
    require(plan.get('construction_mode', 'v1_minimal') == 'v1_minimal',
            'Generator model/behavior audit modes are retired; use v1_minimal')
    require(not any(retired_hooks.values()),
            'Generator model/behavior audit hooks are retired')
    require(not any(plan.get(k) for k in ('check_recovery_cases', 'check_input_recovery', 'probe_feedback_paths')),
            'Generator audit recovery configuration is retired')
    require(key in (1, 2), 'Unsupported key alias')
    capacity()
    root = Path(output).resolve()
    require(not root.exists() or (root / 'CASE_PLAN.json').exists() or not any(root.iterdir()),
            'Use a new case output; an older batch is not silently migrated')
    root.mkdir(parents=True, exist_ok=True)
    with (root / 'CASE_LOCK').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _freeze(root / 'CASE_PLAN.json', dict(row=row, model_plan=plan, key=key,
            prompt_adoption=prompt_adoption, stage_generation_attempts=3,
            stage_network_retries=3, stage_physical_cap=12, behavior_admission=False,
            **(dict(inherited_definition=str(Path(inherited_definition).resolve()), inherited_stages=list(inherited_stages)) if inherited_definition else {})))
        if inherited_definition and not (root/'INHERITED_DEFINITION.json').exists():
            import shutil
            source = Path(inherited_definition).resolve()
            old = read(source.parent/'CASE_PLAN.json')['row']
            require(old['case_id'] == row['case_id'] and all(old[k] == row[k]
                    for k in ('packet','idea','review_obligations')), 'Inherited definition authority differs')
            require(set(inherited_stages) <= {'definition','environment','package_direct','assembly'}
                    and 'definition' in inherited_stages,'Invalid inherited stage scope')
            total=0; skipped={}
            for stage in inherited_stages:
                origin=source.parent/stage
                if not origin.exists():continue
                attempts=sorted(origin.glob('attempt_*'))
                unsubmitted={a.name for a in attempts if {p.name for p in a.iterdir()}=={'RETRY_INPUT.json'}}
                require(attempts and all((a/'RETRY_INPUT.json').exists() and
                    ((a/'RETRY_RESULT.json').exists() or a.name in unsubmitted) for a in attempts),
                    'Inherited stage has an unresolved request')
                require(not unsubmitted or unsubmitted=={attempts[-1].name},'Only final pre-worker intent may be unsubmitted')
                omitted={a.parent.relative_to(origin) for a in origin.rglob('RETRY_INPUT.json')
                    if {p.name for p in a.parent.iterdir()}=={'RETRY_INPUT.json'}}
                require(all((a.parent/'RETRY_RESULT.json').exists() or a.parent.relative_to(origin) in omitted
                    for a in origin.rglob('RETRY_INPUT.json')),'Inherited checker request unresolved')
                require(not (root/stage).exists(),'Interrupted inheritance requires reconciliation')
                shutil.copytree(origin,root/stage,ignore=lambda directory,names:
                    [name for name in names if (Path(directory)/name).relative_to(origin) in omitted])
                for original in origin.rglob('*'):
                    relative=original.relative_to(origin)
                    if original.is_file() and not any(relative==x or x in relative.parents for x in omitted):
                        require((root/stage/relative).read_bytes()==original.read_bytes(),'Inherited file changed during copy')
                total+=len(list((root/stage).rglob('RETRY_RESULT.json')))
                skipped[stage]=sorted(str(x) for x in omitted)
            _freeze(root/'INHERITED_DEFINITION.json',dict(source=str(source),stages=list(inherited_stages),
                physical_calls=total,originals_preserved=True,unsubmitted_pre_worker_intents=skipped,
                automatic_checks_required=False))
        require(not (root / 'STOP_DISPATCH.json').exists(), 'Case stop requires reconciliation')
        rows = []
        def one(kind, original):
            if plan.get('output_language') == 'en':
                original = english_spec(original)
            inherited = read(root/'INHERITED_DEFINITION.json') if (root/'INHERITED_DEFINITION.json').exists() else {}
            reused = None
            prior_input = root/kind/'attempt_001/RETRY_INPUT.json'
            if kind in inherited.get('stages', []) and prior_input.exists():
                # Valid inherited stages retain their actual frozen request even
                # when a later recovery prompt changes. Reuse never changes the
                # original packet, idea, definition or fixed parent environment.
                prior = read(prior_input)
                require(all(prior.get(k) == original.get(k) for k in
                    ('packet', 'idea', 'source_definition', 'definition', 'fixed_environment', 'source_environment')),
                    'Inherited stage changes original authority or parent material')
                original = prior
                source_case = Path(inherited['source']).parent
                receipt = read(source_case/'FINISHED.json')
                reused = deepcopy(next(r for r in receipt['rows'] if r['stage'] == kind and r['valid']))
                reused['last_attempt'] = str(root/kind/Path(reused['last_attempt']).name)
                cached = read(Path(reused['last_attempt'])/'RETRY_RESULT.json')['result']
                require(cached.get('valid') is True and cached == reused['attempts'][-1],
                        'Inherited successful stage differs from its original terminal response')
            feedback_path=plan.get('stage_feedback_paths',{}).get(row['case_id'],{}).get(kind)
            if feedback_path:
                feedback=read(feedback_path)
                require(feedback['case_id']==row['case_id'] and feedback['stage']==kind and
                        feedback['original_spec']==original, 'Repair feedback changes original stage authority')
                _freeze(root/(kind+'_RECOVERY_FEEDBACK.json'),feedback)
                from generation_stage_retry import retry_spec
                original,_=retry_spec(original,dict(valid=False,failure_class='repair_postcondition',errors=feedback['errors']),
                    feedback['previous_body'],1,3)
            if prompt_adoption is not None and kind != 'definition':
                from generation_global_prompt_adoption import apply_global_prompt
                original, _ = apply_global_prompt(original, prompt_adoption['edits'],
                    require_all=kind in ('assembly', 'package_direct'))
            if reused is None and kind in ('assembly', 'package_direct'):
                from runtime_delivery_v1 import extend_assembly_request
                original = extend_assembly_request(original)

            def artifact(folder):
                value, actual, trial = checked_stage_value(engine, folder, kind, original, revalidate=False)
                raw_definition = None
                if kind == 'definition' and actual.get('definition_transport') == 'source_ids_v1':
                    from definition_source_ids_v1 import resolve
                    raw_definition = deepcopy(value)
                    value, prior_definition_spec = resolve(value, actual)
                    _freeze(folder / 'DEFINITION_SOURCE_EXPANSION.json', dict(raw=raw_definition,
                        resolved=value, original_schema_spec=prior_definition_spec, actual_spec=actual))
                return dict(original_spec=original, actual_spec=actual, value=value,
                    **(dict(raw_definition=raw_definition) if raw_definition is not None else {}))

            # Successful inherited stage receipts are read-only. Do not rebuild
            # their historical retry prompts with a newly corrected retry policy.
            result = reused if reused is not None else run_stage(original,
                lambda spec, folder: invoke_stage(engine, spec, folder, kind, plan, key, capacity,
                                                  stage_worker=stage_worker),
                root / kind, max_attempts=3, network_retries=3, max_calls=12,
                failure_router=failure_router, sleep=sleep)
            rows.append(dict(result, stage=kind))
            if result['terminal_reason'] in ('configuration_stop', 'reconcile_stop', 'network_exhausted'):
                save(root / 'STOP_DISPATCH.json', dict(stage=kind, reason=result['terminal_reason']))
            save(root / 'PROGRESS.json', dict(rows=rows, constructed=False))
            data = artifact(Path(result['last_attempt'])) if result['valid'] else None
            return result, data

        def finish(constructed=False, folder=None):
            result = dict(case_id=row['case_id'], rows=rows, constructed=constructed,
                package_folder=str(folder) if folder else None,
                physical_calls=sum(x['physical_calls'] for x in rows),
                terminal_reason=rows[-1]['terminal_reason'], review='pending_final_acceptance',
                stage_behavior_admitted=False, full_package_accepted=False,
                runtime_validated=False, fresh=bool(plan.get('validation_scope','').startswith('fresh675')))
            save(root / 'FINISHED.json', result)
            return result

        definition, data = one('definition', engine.definition_call(row['packet'], row['idea']))
        if not definition['valid']: return finish()
        kind, spec = engine.construction_call(row['packet'], row['idea'], deepcopy(data['value']))
        require(kind in ('environment', 'package_direct'), 'Unsupported construction stage')
        result, data = one(kind, spec)
        if not result['valid']: return finish()
        if kind == 'environment':
            child = engine.downstream(deepcopy(data['value']), deepcopy(data['actual_spec']))
            resolved, prior = engine.candidate_v5.resolve(deepcopy(data['value']), deepcopy(data['actual_spec']))
            fixed = engine.candidate_v3.environment_view(resolved, prior)
            require(child.get('source_definition') == spec.get('source_definition')
                and child.get('packet') == spec.get('packet') and child.get('idea') == spec.get('idea')
                and child.get('fixed_environment') == fixed and child.get('source_environment') == prior['id']
                and child.get('controller_network_plan') == spec.get('controller_network_plan'),
                'Downstream changed original authority or private deployment plan')
            result, data = one('assembly', child)
            if not result['valid']: return finish()
            kind = 'assembly'
        trial = Path(result['last_attempt']) / 'stages' / kind / 'trials' / data['actual_spec']['id']
        require(all((trial / name).is_file() and (trial/name).stat().st_size for name in
            ('HOST_ASSEMBLED_PACKAGE.json', 'PUBLIC_PACKAGE.json', 'PUBLICATION_AUDIT.json')),
            'Constructed package missing publication artifacts')
        return finish(True, trial)
