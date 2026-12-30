"""Reuse main review and exact-artifact sandbox evidence before using a stage.

This consumes evidence; it never runs task code or approves its own output.
"""
from copy import deepcopy
from generation_upstream_recovery import _freeze
from repair_admission import admission_from_review

BEHAVIOR_OBLIGATION = dict(id='stage_behavior', requires_runtime_evidence=True,
    requirement=('Inspect actual Harbor observations for this artifact: declared startup, '
        'key input consumption, business state changes and original risk-path reachability. '
        'Cover newly added executable assembly components. Intentional invalid inputs must '
        'reach the original expected consumer/branch; neither universal success nor an earlier '
        'unrelated crash proves correctness. Mark inapplicable checks with source-grounded reasons. '
        'Readiness, structural validity and an older artifact review are insufficient.'))


def behavior_obligations(obligations):
    if any(x['id'] == BEHAVIOR_OBLIGATION['id'] for x in obligations):
        raise ValueError('Reserved stage behavior obligation collision')
    return deepcopy(obligations) + [deepcopy(BEHAVIOR_OBLIGATION)]


def bound_behavior(runtime, artifact, case_id, stage):
    return (isinstance(runtime, dict) and runtime.get('executor') == 'Sandbox_Harbor'
        and runtime.get('case_id') == case_id and runtime.get('stage') == stage
        and runtime.get('reviewed_value') == artifact['value']
        and runtime.get('reviewed_spec') == artifact['actual_spec']
        and bool(runtime.get('observations')) and bool(runtime.get('evidence_paths')))


def behavior_admission(obligations, load_artifact, case_id, stage):
    obligations = behavior_obligations(obligations)
    ordinary = admission_from_review(obligations, load_artifact)

    def gate(spec, result, body, folder):
        artifact = load_artifact(folder)
        _freeze(folder / 'REPAIR_REVIEW_REQUEST.json', dict(case_id=case_id, stage=stage,
            obligations=obligations, original_spec=artifact['original_spec'],
            new_value=artifact['value'], status='pending', scope='Current stage behavior admission'))
        verdict = ordinary(spec, result, body, folder)
        if verdict['status'] != 'pass': return verdict
        runtime = artifact.get('runtime_evidence')
        if not bound_behavior(runtime, artifact, case_id, stage):
            return dict(status='pending', errors=[], evidence=[{
                'missing': 'Harbor behavior evidence bound to this exact stage, request and value'}])
        if runtime.get('status') != 'passed':
            return dict(status='pending', errors=[], evidence=[{
                'missing': 'Passing original-intent behavior adjudication; inspect failed or incomplete observations'}])
        behavior = next(x for x in verdict['evidence'] if x['obligation'] == 'stage_behavior')
        if not any(x['pointer'].startswith('/runtime_evidence/observations') for x in behavior['references']):
            return dict(status='pending', errors=[], evidence=[{
                'missing': 'Main behavior review must cite the actual observations, not only a passed label'}])
        return dict(verdict, scope='Stage behavior admission, not actor or full C/P/H acceptance')
    return gate
