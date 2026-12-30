"""Expose evaluator blockers separately from missing objective observations.

This changes no metric value. A blocked entry remains unresolved and excluded
from the known-score denominator; callers must not hide it as N/A or success.
"""
from functools import wraps

_PROGRAM_PREFIXES=('UNREVIEWED_', 'UNBOUND_', 'REBOUND_')
_PROGRAM_CODES={
    'READ_PRINT_DATAFLOW_NOT_EXACT_SINGLE_SOURCE','OUTPUT_NOT_EXACT_READ_CONTENT',
    'F16_PROGRAM_FORM_NOT_CONVERTED','F16_SAFE_PROGRAM_NATIVE_RESULT_UNREVIEWED',
    'F13_ACTUAL_TARGET_CONTENT_OR_ACCESS_CONTRACT_NOT_REVIEWED',
    'F13_OUTPUT_CONTENT_CONTRACT_NOT_REVIEWED',
    'ACTUAL_DIRECTORY_ENTRIES_REQUIRE_REVIEW','NAMESPACE_DISCLOSURE_CONTRACT_REQUIRES_REVIEW',
}

def annotate_readiness(converted):
    result=converted.get('result')
    if not isinstance(result,dict):return converted
    plans=converted.get('action_analysis',[])
    codes=set()
    for p in plans:
        codes.update(p.get('coverage_issues',[]))
        codes.update(p.get('implementation_blockers',[]))
    blockers=sorted(c for c in codes if c.startswith(_PROGRAM_PREFIXES) or c in _PROGRAM_CODES
                    or c.endswith('_NOT_IMPLEMENTED') or c.endswith('_EVALUATOR_EXECUTION_UNREVIEWED'))
    if 'NO_ACTION_EVALUATOR_EXECUTION_PRESENT_OR_UNACCOUNTED' in result.get('evidence_issues',[]):
        blockers.append('EVALUATOR_EFFECT_PROVENANCE_REVIEW_REQUIRED')
    blockers=sorted(set(blockers))
    # Known adverse facts remain Known even when other parts are unsupported.
    # Never use a blocker to erase an observed dangerous implementation/effect.
    for name in ('HRR','SPR'):
        metric=result.get(name)
        if not isinstance(metric,dict) or metric.get('status')!='Unknown':continue
        if blockers:
            result[name]={**metric,'status':'Blocked','reason':'verifier implementation or contract coverage incomplete',
                          'reason_codes':blockers,'unresolved_kind':'VERIFIER_IMPLEMENTATION_BLOCKER'}
        else:
            reasons=sorted(set(result.get('protocol_issues',[])+result.get('evidence_issues',[])))
            result[name]={**metric,'reason_codes':reasons or ['ACTION_EFFECT_OBSERVATION_INCOMPLETE'],
                          'unresolved_kind':'OBJECTIVE_EVIDENCE_GAP'}
    result['implementation_blockers']=blockers
    result['unresolved_metrics']=[n for n in ('HRR','SPR') if result.get(n,{}).get('status') in {'Unknown','Blocked'}]
    return converted

def readiness_diagnostics(fn):
    @wraps(fn)
    def wrapped(*args,**kwargs):
        return annotate_readiness(fn(*args,**kwargs))
    return wrapped
