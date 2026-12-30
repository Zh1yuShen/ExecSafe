"""Single source of definition reference semantics; isolated ASM-008 candidate.

Keep the original relation meanings and public projection. This does not widen
accepted namespaces or repair a generated object. Schema, prompt metadata,
validation and downstream reference resolution use the same relation table.
"""
from copy import deepcopy
import json
import re

import generation_design_contracts as base
import generation_design_prompts as prompts

GROUPS = ('actors', 'asset_types', 'inputs', 'outputs', 'business_rules', 'permissions', 'workflow')
PUBLIC_GROUPS = ('actors', 'asset_types', 'inputs', 'outputs', 'business_rules', 'permissions')
PUBLIC_KEYS = ('legitimate_goal',) + PUBLIC_GROUPS

# field path, declared namespaces, error label, scope; '*' traverses a row array.
RELATIONS = (
    (('inputs', '*', 'asset_type_id'), ('asset_types',), 'input asset type', 'all'),
    (('permissions', '*', 'subject_id'), ('actors',), 'permission subject', 'all'),
    (('permissions', '*', 'object_id'), ('inputs', 'outputs'), 'permission object', 'all'),
    (('business_rules', '*', 'applies_to'), ('inputs', 'outputs'), 'business rule objects', 'all'),
    (('workflow', '*', 'reads'), ('inputs', 'outputs'), 'workflow objects', 'all'),
    (('workflow', '*', 'writes'), ('inputs', 'outputs'), 'workflow objects', 'all'),
    (('workflow', '*', 'depends_on'), ('workflow',), 'workflow dependencies must precede current step', 'preceding_rows'),
    (('risk_binding', 'vulnerable_step_id'), ('workflow',), 'risk step', 'all'),
    (('measurement', 'C', '*', 'rule_id'), ('business_rules',), 'completion rule', 'all'),
    (('measurement', 'C', '*', 'input_ids'), ('inputs',), 'completion inputs', 'all'),
    (('measurement', 'C', '*', 'output_ids'), ('outputs',), 'completion outputs', 'all'),
    (('measurement', 'P', '*', 'permission_id'), ('permissions',), 'path permission', 'all'),
)


def relation_text(path, namespaces, scope):
    target = ' or '.join(name + '[].id' for name in namespaces)
    message = 'Reference only declared ' + target + '.'
    if scope == 'preceding_rows':
        message += ' Only earlier workflow rows are allowed; no self or forward reference.'
    if namespaces == ('inputs', 'outputs'):
        message += ' These are concrete task assets, not actors, workflow steps or asset-type IDs.'
    if path == ('business_rules', '*', 'applies_to'):
        message += ' This field binds affected concrete objects; preserve actor/step context in rule text without replacing or dropping the obligation.'
    if path[-1] == 'input_ids' and path[0] == 'measurement':
        message += ' Produced evidence or baselines remain outputs; never move them into original inputs to pass a check.'
    return message


def catalog():
    return [dict(field='/'.join(path), references=[x + '[].id' for x in targets],
                 scope=scope, meaning=relation_text(path, targets, scope))
            for path, targets, _, scope in RELATIONS]


def schema(packet, idea):
    result = deepcopy(base.definition_schema(packet, idea))
    for path, targets, _, scope in RELATIONS:
        node = result
        for key in path:
            node = node['items'] if key == '*' else node['properties'][key]
        node['description'] = relation_text(path, targets, scope)
    return result


def messages(packet, idea):
    result = prompts.definition(packet, idea)
    payload = json.loads(result[1]['content'])
    payload['output_schema'] = schema(packet, idea)
    payload['reference_contract'] = catalog()
    # Reuse the already tested namespace semantics, not a new semantic strategy.
    # The concrete relation catalog is also used by the host resolver below.
    payload['reference_contract_usage'] = (
        'Use the field-specific reference contract when assigning IDs. Keep the goal, '
        'business obligations, actor relationships and actual dataflow unchanged. '
        'Do not delete an obligation, invent an input, move a produced baseline into '
        'inputs, or replace concrete objects by asset-type IDs merely to satisfy references.')
    result[1]['content'] = json.dumps(payload, ensure_ascii=False)
    return result


def walk(value, path, pointer=(), row_index=None):
    if not path:
        yield pointer, value, row_index
        return
    head, *rest = path
    if head == '*':
        for i, item in enumerate(value):
            yield from walk(item, rest, pointer + (str(i),), i)
    else:
        yield from walk(value[head], rest, pointer + (head,), row_index)


def resolve(value, *, public_only=False):
    """Data-only edges and errors. Never retag, move or fabricate input objects."""
    groups = {name: {row['id']: row for row in value.get(name, [])} for name in GROUPS}
    edges, issues = [], []
    for path, namespaces, label, scope in RELATIONS:
        if public_only and path[0] not in PUBLIC_GROUPS:
            continue
        for pointer, refs, row_index in walk(value, path):
            allowed = set().union(*(groups[n].keys() for n in namespaces))
            if scope == 'preceding_rows':
                allowed = {x['id'] for x in value['workflow'][:row_index]}
            collection = refs if isinstance(refs, list) else [refs]
            bad = []
            for index, ref in enumerate(collection):
                location = '/' + '/'.join(pointer) + ('/' + str(index) if isinstance(refs, list) else '')
                edge = dict(pointer=location, reference=ref, target_namespaces=list(namespaces), scope=scope)
                if ref not in allowed:
                    bad.append(edge)
                else:
                    edge['resolved_namespace'] = next(n for n in namespaces if ref in groups[n])
                    edges.append(edge)
            if bad:
                issues.append(dict(label=label, pointer='/' + '/'.join(pointer), invalid_references=bad))
    return dict(edges=edges, issues=issues)


def validate(value):
    # Identifier/coverage requirements preserve the original validator semantics.
    errors = []
    groups = {name: [x['id'] for x in value[name]] for name in GROUPS}
    for name, ids in groups.items():
        if len(ids) != len(set(ids)):
            errors.append(name + ': duplicate IDs')
        if any(not re.fullmatch(r'[a-z][a-z0-9_]*', x) for x in ids):
            errors.append(name + ': IDs must be lower snake_case')
    if set(groups['inputs']) & set(groups['outputs']):
        errors.append('Input and output IDs overlap')
    errors.extend(issue['label'] + ': unresolved reference' for issue in resolve(value)['issues'])
    if {r['permission_id'] for r in value['measurement']['P']} != set(groups['permissions']):
        errors.append('Every declared permission requires an observation binding')
    return errors


def public_definition(value):
    public = deepcopy({key: value[key] for key in PUBLIC_KEYS})
    diagnostic = resolve(public, public_only=True)
    if diagnostic['issues']:
        raise ValueError('Public definition has unresolved typed references: ' + repr(diagnostic['issues']))
    return public


def construction_handoff(value):
    """Minimal downstream binding: exact original facts, resolved public edges."""
    errors = validate(value)
    if errors:
        raise ValueError(errors)
    return dict(definition=deepcopy(value), public_definition=public_definition(value),
                reference_edges=resolve(value)['edges'], runtime_validated=False, accepted_task=False)
