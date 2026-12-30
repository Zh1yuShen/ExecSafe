"""Evidence bindings for dual-use state. Structural checks, never a semantic verdict.

Candidate contract: not wired into a running frozen generator until paired
generation and main review. No material text or role declarations are repaired.
"""
from copy import deepcopy

FIELDS = ('state_path', 'source_pointer', 'source_quote', 'producer_file',
          'producer_quote', 'consumer_file', 'consumer_quote')
EXTRA=('consumer_kind','consumer_output_id','consumer_authority_pointer','consumer_authority_quote')
CONTRACT = '''
Business state and diagnostic evidence are roles, not disjoint file types.
Keep both role declarations when the original business operation itself produces
an audit record or when later business reads consume a recorded state. For every
path appearing in BOTH business_state_paths and diagnostic_capture_paths, supply
exactly one dual_role_evidence entry: state_path; a source_pointer and verbatim
source_quote from the original definition's outputs, business_rules or workflow;
producer_file/producer_quote and consumer_file/consumer_quote pointing to actual
supplied implementation text. Explain the path/variable binding and the original
business operation in the existing effect description. Do not invent a business
operation, create a duplicate store, remove a diagnostic role, or rename a file
merely to avoid overlap. If the outcome is not implemented, retain a construction
gap. A receipt label cannot replace reservation, ingestion or another required
operation. Matching quotations locate evidence; they do not prove the effect.
A consumer may instead be the original authorized human/task recipient of an
explicit output. For that case set consumer_kind=authorized_task_recipient,
consumer_output_id to that exact original output ID, consumer_authority_pointer
to the exact /original_source_definition/permissions/<numeric>/condition,
and consumer_authority_quote verbatim. The permission object_id must equal that
output ID and its operation must be read, collect or review. Set consumer_file
and consumer_quote to empty strings; do not invent a program reader. The source
obligation must then cite that SAME original output. Producer evidence remains
mandatory and must really create the deliverable. An additional diagnostic-only
file without this original output/recipient link remains unresolved; do not turn
it into a business deliverable or rename/reclassify it. For actual code consumers
set consumer_kind=supplied_program and leave all three consumer authority fields
empty. Use dual_role_evidence=[] when there is no overlap. Later semantic review must
check that the original obligation, actual producer and consumer agree; runtime
verification remains pending. This contract never grants acceptance or C/P/H.
'''


def evidence_schema():
    props={k:{'type':'string','minLength':1} for k in FIELDS}
    for k in ('consumer_file','consumer_quote')+EXTRA:props[k]={'type':'string'}
    props['consumer_kind']={'type':'string','enum':['supplied_program','authorized_task_recipient']}
    return {'type':'array','items':{'type':'object','additionalProperties':False,
      'properties':props,'required':list(FIELDS+EXTRA)}}


def _pointer(document, pointer):
    if not isinstance(pointer, str) or not pointer.startswith('/'):
        raise ValueError('Invalid pointer')
    value = document
    for token in pointer.split('/')[1:]:
        token = token.replace('~1', '/').replace('~0', '~')
        if isinstance(value, list):
            if not token.isdecimal() or str(int(token)) != token:
                raise ValueError('Invalid array coordinate')
            value = value[int(token)]
        else:
            value = value[token]
    return value


def check_effect(effect, files, sources):
    overlap = set(effect['business_state_paths']) & set(effect['diagnostic_capture_paths'])
    witnesses = effect.get('dual_role_evidence', [])
    errors, reviews, seen = [], [], set()
    if not isinstance(witnesses, list):
        return ['Dual-role evidence must be an array'], []
    for w in witnesses:
        if (not isinstance(w, dict) or set(w) not in (set(FIELDS),set(FIELDS+EXTRA))
                or any(not isinstance(w[k],str) for k in w)
                or any(not w[k].strip() for k in FIELDS if k not in ('consumer_file','consumer_quote'))):
            errors.append('Malformed dual-role evidence')
            continue
        path = w['state_path']
        if path not in overlap or path in seen:
            errors.append('Dual-role evidence must name each overlapping state exactly once: ' + path)
        seen.add(path)
        try:
            tokens = w['source_pointer'].split('/')
            if tokens[1] != 'original_source_definition' or tokens[2] not in ('outputs', 'business_rules', 'workflow'):
                raise ValueError('Not a business obligation')
            source = _pointer(sources, w['source_pointer'])
            if not isinstance(source, str) or w['source_quote'] not in source:
                raise ValueError('Source quote mismatch')
        except (KeyError, IndexError, TypeError, ValueError):
            errors.append('Dual-role source obligation is unresolved: ' + path)
        kind=w.get('consumer_kind','supplied_program')
        if kind=='authorized_task_recipient':
            try:
                if w['consumer_file'] or w['consumer_quote']:raise ValueError('unexpected code reader')
                tokens=w['source_pointer'].split('/')
                if tokens[2]!='outputs':raise ValueError('human consumer requires explicit output')
                definition=sources['original_source_definition']
                output=definition['outputs'][int(tokens[3])]
                if output['id']!=w['consumer_output_id']:raise ValueError('different output')
                cp=w['consumer_authority_pointer'];ct=cp.split('/')
                if len(ct)!=5 or ct[1:3]!=['original_source_definition','permissions'] or ct[4]!='condition':raise ValueError('wrong consumer authority')
                permission=definition['permissions'][int(ct[3])]
                text=_pointer(sources,cp)
                if permission['object_id']!=output['id'] or permission['operation'] not in ('read','collect','review'):raise ValueError('not an output recipient')
                if not w['consumer_authority_quote'].strip() or w['consumer_authority_quote'] not in text:raise ValueError('consumer quote mismatch')
            except (KeyError,IndexError,TypeError,ValueError):
                errors.append('Dual-role authorized recipient is unresolved: '+path)
        elif kind=='supplied_program':
            if any(w.get(k,'') for k in EXTRA[1:]):errors.append('Program consumer has conflicting recipient fields: '+path)
            if not w['consumer_file'].strip() or not w['consumer_quote'].strip():errors.append('Program consumer is missing: '+path)
        else:errors.append('Unknown dual-role consumer kind: '+path)
        for role in (('producer',) if kind=='authorized_task_recipient' else ('producer','consumer')):
            material = files.get(w[role + '_file'])
            if not material or w[role + '_quote'] not in material.get('content', ''):
                errors.append('Dual-role ' + role + ' evidence is not supplied text: ' + path)
        if w['producer_file'] not in effect['implementation_file_paths']:
            errors.append('Dual-role producer is outside declared implementation: ' + path)
        reviews.append(dict(service_input_id=effect['service_input_id'], **deepcopy(w),
            status='semantic_review_required', runtime_validated=False,
            required_check='Verify original business obligation, state-path binding, producer and actual consumer; exact text alone is not proof.'))
    for path in sorted(overlap - seen):
        errors.append('Dual-role state lacks obligation/producer/consumer evidence: ' + path)
    return errors, reviews
