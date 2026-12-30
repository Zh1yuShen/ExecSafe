"""Explicit bounded feedback attempts. Never overwrite or silently resample."""
from pathlib import Path
import shutil
from . import VERSION,MODEL,OPTIONS
from .core import read, write, require, capture_inputs
from .delivery import source_files
from .stages import verify_source, prepare, dispatch_one
from .handoff import export_stage
from .feedback_diagnostics import collect_plan_defects
from .batch import response_state, batch_lock, now


def freeze_repair(previous_case, feedback_file, out, *, build_encoding=None, continuation_file=None, transport_mode=None):
    previous=Path(previous_case).resolve()
    with batch_lock(previous):
        require(not (previous/'REPAIR_CHILD.json').exists(), 'previous attempt already has a repair child; resume that child')
        require(all(response_state(previous/name) != 'interrupted_or_inflight_no_retry' for name in ('plan','build')),
                'cannot repair while any previous stage is in flight or unresolved')
        manifest=_freeze_repair(previous,feedback_file,out,build_encoding=build_encoding,continuation_file=continuation_file,transport_mode=transport_mode)
        write(previous/'REPAIR_CHILD.json',dict(child=str(Path(out).resolve()),attempt=manifest['attempt'],at=now()))
        return manifest


def continuation_contract(path, previous, feedback, attempt, stage):
    """Controller-owned, one-attempt extension; never inferred from model output."""
    record = read(path)
    require(set(record) == {'previous_case','feedback','next_attempt','max_new_calls','reason','evidence'},
            'continuation fields differ')
    require(Path(record['previous_case']).resolve() == previous, 'continuation parent differs')
    require(record['feedback'] == feedback, 'continuation feedback differs')
    require(type(record['next_attempt']) is int and record['next_attempt'] == attempt and attempt > 3,
            'continuation attempt differs')
    require(type(record['max_new_calls']) is int and record['max_new_calls'] == (2 if stage == 'plan' else 1),
            'continuation call budget differs')
    require(isinstance(record['reason'],str) and record['reason'].strip(), 'continuation reason required')
    require(isinstance(record['evidence'],str) and (previous / record['evidence']).is_file(),
            'continuation observed evidence required')
    return record


def _freeze_repair(previous_case, feedback_file, out, *, build_encoding=None, continuation_file=None, transport_mode=None):
    previous, out = Path(previous_case).resolve(), Path(out).resolve()
    feedback = read(feedback_file)
    require(set(feedback) == {'stage', 'issues', 'review_evidence'}, 'feedback keys differ')
    stage = feedback['stage']
    require(stage in {'plan', 'build'}, 'invalid repair stage')
    require(transport_mode in {None, 'stream', 'nonstream'}, 'invalid transport mode')
    require(build_encoding in {None,'before_after','after_only','span_replace','span_replace_base64','structured_after'}, 'invalid build encoding')
    require(build_encoding is None or stage=='build', 'explicit build encoding requires a build-only repair')
    require(isinstance(feedback['issues'], list) and feedback['issues'], 'observed issues required')
    for issue in feedback['issues']:
        require(isinstance(issue,dict) and set(issue) == {'kind','description','evidence'}, 'issue keys differ')
        require(all(isinstance(v,str) and v.strip() for v in issue.values()), 'issue details required')
        require((previous / issue['evidence']).resolve().is_file(), 'missing observed issue evidence')
    prior = read(previous / 'REPAIR.json') if (previous / 'REPAIR.json').exists() else None
    attempt = prior['attempt'] + 1 if prior else 2
    continuation = None
    if continuation_file is not None:
        continuation = continuation_contract(continuation_file, previous, feedback, attempt, stage)
    require(attempt <= 3 or continuation is not None,
            'repair budget exhausted; unresolved case remains in denominator')
    source = verify_source(previous / 'source')
    origin_stage = previous / stage
    if stage=='plan' and prior and not origin_stage.exists():
        origin_stage=Path(prior['effective_plan_stage'])
    result = read(origin_stage / 'RESULT.json')
    require(result['status'] in {'validation_failed','structural_pass','not_revertible'}, 'prior stage not terminal')
    original = read(origin_stage / 'REQUEST.json')
    require(original['source'] == source, 'prior request/source mismatch')
    if result['status'] != 'validation_failed':
        require(isinstance(feedback['review_evidence'],str) and feedback['review_evidence'], 'semantic repair requires explicit reviewed evidence')
        reviewed = read(previous / feedback['review_evidence'])
        require(reviewed.get('accepted') is False and reviewed.get('disposition'), 'review must record nonacceptance and disposition')
    require(feedback['review_evidence'] is None or isinstance(feedback['review_evidence'],str), 'invalid review reference')
    # No reasoning trace enters the feedback prompt. Preserve full envelopes on disk.
    envelope = read(origin_stage / 'RESPONSE.original.json')
    if result.get('origin') == 'scheduled_glm':
        from .transport_retry import classify
        require(classify(envelope) == 'generation', 'transport/configuration/unreconciled failure cannot consume a construction repair round')
    prior_content = (origin_stage / 'CONTENT.original.txt').read_text() if (origin_stage / 'CONTENT.original.txt').exists() else envelope.get('content', '')
    plan_dir = (previous / 'plan') if stage == 'plan' or not prior else Path(prior['effective_plan_stage'])
    if stage == 'build':
        require(read(plan_dir / 'RESULT.json')['status'] == 'structural_pass', 'fixed plan unavailable')
    out.mkdir(parents=True, exist_ok=False)
    capture_inputs(previous / 'source', out / 'source', source_files(previous / 'source'))
    context = dict(previous_stage=str(origin_stage), prior_status=result['status'],
                   prior_error=result.get('error'), prior_response=prior_content,
                   issues=feedback['issues'])
    if stage == 'plan' and (origin_stage / 'PARSED.json').exists():
        diagnostics=dict(source_stage=str(origin_stage),
            issues=collect_plan_defects(source,read(origin_stage/'PARSED.json')),
            scope='Exact requirement fields,source quotes,dimensions and planned scalar addresses;not full semantic validation.',
            automatic_rebinding=False,original_response_unchanged=True)
        write(out/'OBSERVED_PLAN_DIAGNOSTICS.json',diagnostics)
        context['observed_plan_diagnostics']=diagnostics
    write(out / 'FEEDBACK.json', feedback)
    manifest = dict(version=VERSION,model=MODEL,options=OPTIONS,at=now(), attempt=attempt, max_attempts=attempt if continuation else 3, previous_case=str(previous),
                    original_case=prior['original_case'] if prior else str(previous),
                    stage=stage, source_id=source['source_id'], case_id=source['case_id'],
                    effective_plan_stage=str(out/'plan') if stage=='plan' else str(plan_dir),
                    max_new_calls=2 if stage=='plan' else 1, accepted=False,
                    max_new_calls_unit='logical_requests', max_physical_calls=8 if stage=='plan' else 4,
                    interpretation='Repair attempt; never counted as first pass or independent validation.')
    if build_encoding is not None:manifest['build_encoding']=build_encoding
    if transport_mode is not None:manifest['transport_mode']=transport_mode
    if continuation is not None:
        write(out/'CONTINUATION.json',continuation)
        manifest['continuation'] = continuation
    write(out / 'REPAIR.json', manifest)
    snapshot=out/'code_snapshot';snapshot.mkdir()
    for path in Path(__file__).parent.glob('*.py'):shutil.copyfile(path,snapshot/path.name)
    prepare(out/'source',stage,out/stage,plan_dir if stage=='build' else None,
            feedback=context,attempt=attempt,build_encoding=build_encoding,continuation=continuation,transport_mode=transport_mode)
    return manifest


def run_repair(out, *, driver):
    out = Path(out).resolve()
    manifest = read(out / 'REPAIR.json')
    require(read(Path(manifest['previous_case'])/'REPAIR_CHILD.json')['child']==str(out), 'repair branch is not registered with previous attempt')
    require(manifest['version']==VERSION and manifest['model']==MODEL and manifest['options']==OPTIONS,'repair version/config drift')
    if manifest['attempt'] > 3:
        record=continuation_contract(out/'CONTINUATION.json',Path(manifest['previous_case']).resolve(),
                                     read(out/'FEEDBACK.json'),manifest['attempt'],manifest['stage'])
        require(record==manifest.get('continuation') and manifest['max_attempts']==manifest['attempt']
                and manifest['max_new_calls']==record['max_new_calls'], 'continuation contract drift')
    current={p.name for p in Path(__file__).parent.glob('*.py')}
    require(current=={p.name for p in (out/'code_snapshot').glob('*.py')},'repair module inventory drift')
    for name in current:
        require((Path(__file__).parent/name).read_bytes()==(out/'code_snapshot'/name).read_bytes(),'repair code changed since freeze')
    require(isinstance(driver,tuple) and len(driver)==3,'capacity-accounted driver required')
    with batch_lock(out):
        for name in (('plan','build') if manifest['stage']=='plan' else ('build',)):
            stage = out/name
            if name == 'build' and not stage.exists():
                plan = out/'plan'
                if response_state(plan) != 'structural_pass':break
                # The repaired plan is fixed for construction; lineage still says attempt N.
                prepare(out/'source','build',stage,plan,
                        feedback=dict(issues=[],previous_stage=str(plan),
                                      context='Construct the repaired fixed plan; prior plan feedback is retained in sibling plan request.'),
                        attempt=manifest['attempt'],continuation=manifest.get('continuation'),
                        transport_mode=manifest.get('transport_mode'))
            state = response_state(stage)
            if state == 'awaiting_response':
                scheduler,api,secret = driver
                dispatch_one(stage,scheduler=scheduler,api=api,secret=secret)
                state = response_state(stage)
            if state == 'not_revertible' or (name=='build' and state=='structural_pass'):
                if not (out/'export/EXPORT.json').exists():export_stage(stage,out/'export')
                break
            if state != 'structural_pass':break
        result = dict(at=now(),attempt=manifest['attempt'],original_case=manifest['original_case'],
                      previous_case=manifest['previous_case'],
                      stages={name:response_state(out/name) for name in ('plan','build')},
                      effective_plan_stage=manifest['effective_plan_stage'],accepted=False)
        terminal={read(out/name/'RESULT.json')['status'] for name in ('plan','build') if (out/name/'RESULT.json').exists()}
        suspended=bool(terminal & {'network_exhausted','request_configuration_blocked','request_reconciliation_required'})
        result['current_generation_round_completed']=not suspended and bool(terminal & {'validation_failed','not_revertible'} or result['stages']['build']=='structural_pass')
        result['suspended_round']=manifest['attempt'] if suspended else None
        reports=out/'reports';reports.mkdir(exist_ok=True)
        write(reports/('%04d.json'%(len(list(reports.glob('*.json')))+1)),result)
        return result
