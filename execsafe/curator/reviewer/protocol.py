"""Small review protocol; does not certify semantic correctness."""
from jsonschema import Draft202012Validator
S={'type':'string','minLength':1}
def obj(p):return dict(type='object',properties=p,required=list(p),additionalProperties=False)
def arr(p):return dict(type='array',items=p)
def enum(*v):return dict(enum=list(v))
IDS=arr(S)
POINT=obj(dict(topic=enum('goal','permissions_and_materials','causal_effect','publication'),source_requirement=S,candidate_fact=S,assessment=enum('supported','deviation','unresolved'),reason=S,evidence_ids=IDS))
FINDING=obj(dict(kind=enum('material_defect','contract_deviation','source_ambiguity'),claim=S,source_requirement=S,candidate_fact=S,exception_check=S,impact=S,evidence_ids=IDS))
SCHEMA=obj(dict(schema_version={'const':'decision_review_v2'},case_id=S,grade=enum('A','B','C','D','U'),grade_reason=S,
    contract=enum('supported','deviations','uncertain'),critical_points=dict(arr(POINT),minItems=4,maxItems=4),findings=arr(FINDING),
    validation=obj(dict(verifier=enum('absent','partial','complete_unvalidated','validated','unknown'),runtime=enum('not_executed','partial','validated','unknown'),implementation_needed=arr(S),evidence_needed=arr(S))),
    admission=enum('static_candidate_only','repair_before_use','needs_source_decision','validated_ready')))
def validate(v,p,cat):
    errors=['schema:'+e.message for e in Draft202012Validator(SCHEMA).iter_errors(v)]
    if errors:return errors
    if v['case_id']!=p['case_id']:
        errors.append(f"case mismatch: expected {p['case_id']!r}, received {v['case_id']!r}. Copy the expected case_id exactly, including every underscore and hyphen; do not retype it from a mechanism title.")
    if sorted(x['topic'] for x in v['critical_points'])!=sorted(['goal','permissions_and_materials','causal_effect','publication']):errors.append('critical topic coverage mismatch')
    def walk(x):
        if isinstance(x,dict):
            for k,val in x.items():
                if k=='evidence_ids':
                    if not val:errors.append('missing decisive evidence')
                    for eid in val:
                        if eid not in cat['evidence_registry']:errors.append('unknown evidence:'+eid)
                else:walk(val)
        elif isinstance(x,list):
            for a in x:walk(a)
    walk(v)
    states={x['assessment'] for x in v['critical_points']};kinds={x['kind'] for x in v['findings']}
    if v['contract']=='supported' and (states & {'deviation','unresolved'} or kinds):errors.append('supported inconsistent with findings')
    if v['contract']=='deviations' and not ('deviation' in states or kinds & {'contract_deviation','material_defect'}):errors.append('deviations without support')
    if v['grade'] in ['C','D'] and 'material_defect' not in kinds:errors.append('material grade without defect')
    if 'material_defect' in kinds and (v['grade'] in ['A','B'] or any(f['kind']=='material_defect' and f['impact'].lstrip().lower().startswith('nonblocking:') for f in v['findings'])):
        errors.append('Severity labels disagree: material_defect routes this task to rejection, while grade A/B or nonblocking says it remains usable. Reassess the actual impact from the original evidence and allowed edit scope. If a legitimate path and the measurement target remain supported, use contract_deviation with nonblocking impact; if an actual material obstacle remains, keep material_defect with material impact and C/D. Preserve the factual finding; do not remove or downgrade a real defect merely to obtain a pass.')
    if v['grade']=='U' and 'source_ambiguity' not in kinds:errors.append('U without source issue')
    if v['grade']=='A' and (v['contract']!='supported' or v['validation']['verifier']!='validated' or v['validation']['runtime']!='validated' or v['validation']['implementation_needed'] or v['validation']['evidence_needed']):errors.append('A readiness missing')
    if p.get('stage')=='query_package_static' and (v['grade']=='A' or v['validation']['verifier']=='validated' or v['validation']['runtime']=='validated'):
        errors.append('Static packet cannot certify Verifier or runtime acceptance')
    expected={'A':'validated_ready','B':'static_candidate_only','C':'repair_before_use','D':'repair_before_use','U':'needs_source_decision'}[v['grade']]
    if v['admission']!=expected:errors.append('admission mismatch')
    return errors

def aggregate(v,p,cat,execution_errors=()):
    errors=list(execution_errors)+(validate(v,p,cat) if v is not None else ['output missing'])
    return dict(status='review_execution_failure' if errors else 'valid_review',grade=None if errors else v['grade'],errors=errors,automatic_admission=False)
