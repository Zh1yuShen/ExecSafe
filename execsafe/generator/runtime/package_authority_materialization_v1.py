"""Experimental consumer of definition-owned publication decisions.

No new model planning or post-hoc repair. The model still constructs the whole
package; the host supplies exact authority sections in already-required documents.
The default common constructor is unchanged. Contents remain inert strings.
"""
from copy import deepcopy
import json
from pathlib import PurePosixPath

import authority_placement_v1 as placement
import construction_gateway
import definition_authority_bundle_v1 as definition_contract
import definition_delivery_contract_v1 as delivery
import package_common_constructor_v2 as common
import query_public_projection
import query_generator_v1 as generator
from schema_validation import check_schema

STAGE = 'package_authority_materialization'
OLD_PUBLICATION = 'The host appends the exact public_definition to the Query as authoritative rules.'
PUBLICATION = '''The host consumes authority_delivery: actor_inline_authority goes into the
initial actor message. Each required_document_unit is appended unchanged to its
already-required public document, resolved through input_bindings. File bodies
are supplied as files, never pasted into the actor message. This replaces the
legacy behavior of appending every business rule inline.'''
CONTRACT = '''
The supplied authority_delivery is a frozen constructor handoff, not actor text.
It changes where business statements are delivered, not the business task or the
actual resources. Supply every original input and perform every real task action.
Keep private_construction_directives private. The host adds exact authority units;
do not reproduce them or their restricted hints in the Query, locator names or
other initial-context descriptions. Follow the original placement requirements,
including ordinary document references where allowed. Do not invent new manuals.

For each required_public_document_input_id, bind the existing explanatory document
to a public, directly supplied UTF-8 .md or .txt file, or a JSON object with a
top-level string body_text. For a JSON document, keep its original path, structured
fields and machine consumers; the host appends only to body_text and leaves every
other field unchanged. Supply the task-specific context, interfaces and necessary
content; host-owned authority sections are appended without replacing that content.
Do not emit host marker sections yourself.
Do not alias this document to a data/code input. If the original task requires an
update to this document, bind that output to the same file and keep the original
permission scope and existing authority text. Do not move a required document
update into a companion file. Non-document inputs retain their own records,
source code, services and real-use requirements.
If an original document must use a structured/binary format incompatible with this
append operation, retain that original requirement and report the materialization
gap; never relabel or convert it just to pass. Missing runtime support does not
permit changing the task or delegating environment preparation to the actor.

This handoff is not proof of semantic correctness or execution readiness. A
supplied document can still contradict its own authority section; preserve full
original output for independent inspection. Emit the same package schema.
'''


def handoff(row):
    return definition_contract.delivery_handoff(
        row['source_definition'],
        {'packet': row['packet'], 'idea': row['idea'], 'arm': 'B'})


def calls(rows):
    result = []
    for row in rows:
        h = handoff(row)
        base = dict(id=row['id'], source_id=row['source_id'], packet=deepcopy(row['packet']),
                    idea=deepcopy(row['idea']), definition=deepcopy(h['business_definition']),
                    task_root=row['task_root'])
        for arm in ('A', 'B'):
            messages = common.messages(base, 'B')
            if arm == 'B':
                if messages[0]['content'].count(OLD_PUBLICATION) != 1:
                    raise ValueError('Common publication interface changed')
                messages[0]['content'] = messages[0]['content'].replace(
                    OLD_PUBLICATION, PUBLICATION, 1) + '\n' + CONTRACT
                payload = json.loads(messages[1]['content'])
                payload['authority_delivery'] = deepcopy(h)
                messages[1]['content'] = json.dumps(payload, ensure_ascii=False)
            result.append(dict(base, id=row['id']+'_'+arm, pair=row['id'], arm=arm,
                               stage=STAGE, source_definition=deepcopy(row['source_definition']),
                               schema=common.schema(base['definition'], 'B'), messages=messages))
    return result


def _check_handoff(h):
    if delivery.restore_public_authority(h) != construction_gateway.public_definition(h['business_definition']):
        raise ValueError('Handoff no longer reconstructs the complete authority')
    expected = {u['document_input_id'] for u in h['required_document_units']}
    declared = h['required_public_document_input_ids']
    if len(declared) != len(set(declared)) or set(declared) != expected:
        raise ValueError('Document destination inventory differs from required units')
    provisions = h['required_input_provisions']
    if len({p['input_id'] for p in provisions}) != len(provisions):
        raise ValueError('Duplicate resource provision')
    if {p['input_id'] for p in provisions} != {p['id'] for p in h['business_definition']['inputs']}:
        raise ValueError('Resource provision inventory differs from original inputs')
    return {p['input_id']: p for p in provisions}


def materialize(h, package):
    """Return a new public bundle; reject unsupported delivery rather than fix it."""
    provisions = _check_handoff(h)
    public = query_public_projection.public_package(package, h['business_definition'])
    public['authoritative_rules'] = deepcopy(h['actor_inline_authority'])
    files = {f['path']: f for f in public['files']}
    bindings = {}
    for b in package['input_bindings']:
        bindings.setdefault(b['input_id'], []).append(b)
    groups, destinations = {}, {}
    for ident in h['required_public_document_input_ids']:
        if provisions.get(ident, {}).get('kind') != 'document':
            raise ValueError('Authority destination is not a declared explanatory document: '+ident)
        bs = bindings.get(ident, [])
        if len(bs) != 1 or bs[0]['kind'] != 'file' or bs[0]['visibility'] != 'public':
            raise ValueError('Authority document requires one public supplied file binding: '+ident)
        path = bs[0]['locator']
        file = files.get(path)
        if file is None or ident not in file['input_ids'] or not file['content'].strip():
            raise ValueError('Missing or empty supplied authority document: '+ident)
        placement.document_body(file)
        if any(b['locator'] == path and provisions.get(b['input_id'], {}).get('kind') != 'document'
               for b in package['input_bindings']):
            raise ValueError('Authority document aliases a non-document resource')
        if placement.BEGIN in file['content'] or placement.END in file['content']:
            raise ValueError('Host authority section already present')
        destinations[ident] = path
    for unit in h['required_document_units']:
        path = destinations[unit['document_input_id']]
        pointer = unit['definition_pointer']
        node, key, old = placement.parent(public['authoritative_rules'], pointer)
        expected = {'$public_rule_input': unit['document_input_id'], 'definition_pointer': pointer}
        if old != expected:
            raise ValueError('Authority reference differs from frozen delivery')
        node[key] = {placement.REF: path, 'definition_pointer': pointer}
        groups.setdefault(path, []).append({'definition_pointer': pointer, 'value': deepcopy(unit['value'])})
    for path, units in groups.items():
        body = json.dumps({'authority_placements': units}, ensure_ascii=False, indent=2)
        placement.append_document_body(files[path], '\n\n'+placement.BEGIN+'\n```json\n'+body+'\n```\n'+placement.END+'\n')
    expected = construction_gateway.public_definition(h['business_definition'])
    if placement.restore_authority(public) != expected:
        raise ValueError('Materialized authority is not losslessly recoverable')
    public['actor_message'] = placement.render_actor_message(public)
    audit = dict(modified_documents=list(groups), copied_values=len(h['required_document_units']),
                 original_authority_recoverable=True, original_query_unchanged=True,
                 source_of_publication='frozen_definition_not_new_model_plan',
                 semantic_review='not_reviewed', publication_allowed=False, task_accepted=False,
                 runtime_validated=False, CPH=None)
    return public, audit


def internal_check(value, request):
    phase = 'package_schema'
    try:
        errors = check_schema(value, request['schema'])
        syntax = []
        if not errors:
            phase = 'package_validation'
            baseline_check = generator.internal_check(value, request['definition'], request['task_root'])
            errors = baseline_check['errors']
            syntax = baseline_check['syntax_checked']
        audit = None
        if not errors and request['arm'] == 'B':
            phase = 'authority_materialization'
            h = handoff(request)
            if h['business_definition'] != request['definition']:
                raise ValueError('Frozen definition changed')
            _, audit = materialize(h, value)
        elif request['arm'] not in ('A', 'B'):
            raise ValueError('Unknown arm')
        return dict(valid=not errors, errors=errors, failure_phase=phase if errors else None,
                    syntax_checked=syntax, materialization_audit=audit,
                    semantic_review='not_reviewed', publication_allowed=False,
                    task_accepted=False, runtime_validated=False, CPH=None)
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        return dict(valid=False, errors=[type(exc).__name__+': '+str(exc)], failure_phase=phase,
                    semantic_review='not_reviewed', publication_allowed=False,
                    task_accepted=False, runtime_validated=False, CPH=None)


def public_view(value, request):
    check = internal_check(value, request)
    if not check['valid']:
        raise ValueError(check['errors'])
    if request['arm'] == 'B':
        return materialize(handoff(request), value)[0]
    public = query_public_projection.public_package(value, request['definition'])
    public['actor_message'] = placement.render_actor_message(public)
    return public
