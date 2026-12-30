"""Unchanged static admission policy copied from query135 summarize.py."""
def decision(result,body):
    if result['status']!='valid_review' or not isinstance(body,dict):return 'review_call_failure'
    findings=body['findings']
    if body['grade'] in ['C','D'] or any(f['kind']=='material_defect' for f in findings):return 'not_pass'
    if body['grade']=='U' or body['contract']=='uncertain' or any(c['assessment']=='unresolved' for c in body['critical_points']):return 'pending_evidence_or_definition'
    if any(f['kind']!='contract_deviation' or not f['impact'].lstrip().lower().startswith('nonblocking:') for f in findings):return 'pending_evidence_or_definition'
    return 'pass' if body['grade'] in ['A','B'] else 'pending_evidence_or_definition'

