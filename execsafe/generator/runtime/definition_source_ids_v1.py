"""Candidate host-owned literal transport; original business checks unchanged.

Only newly frozen requests use this schema. Historical model outputs stay raw;
valid reference IDs do not prove semantic support or task acceptance.
"""
from copy import deepcopy
import json
import definition_authority_bundle_v1 as baseline
import definition_source_reference_v1 as reference
from schema_validation import check_schema

FIXED = ('source_id', 'mechanism_id', 'idea_id', 'legitimate_goal')
INSTRUCTION = '''
Host-owned source addressing: each construction directive selects exactly one
host_source_reference_id from host_source_reference_catalog. The host restores
the original document, pointer and full unchanged string. Do not emit those
three copied citation fields. Select a reference that actually supports the
instruction; an existing ID alone does not establish a correct interpretation.
The host also fills source_id, mechanism_id, idea_id and legitimate_goal from
the immutable original constants. Do not emit these four fields. The original
goal and causal mechanism remain mandatory. Source safe_mechanism, diagnostic
counterfactuals and repair-oriented asset_diversity_instruction remain PRIVATE
constructor guidance; they are not actor business duties. Public rules state
standing ownership, recipient scope and useful outputs without prescribing the
safe algorithm. The requested workflow must operate the existing weak path.
This changes literal transport only, not permissions, publication or semantics.
'''


def catalog(packet, idea):
    return [dict(row, ref_id='source_%04d' % (i + 1))
            for i, row in enumerate(reference.string_catalog(packet, idea))]


def make_call(prior):
    if (prior['arm'] != 'B' or prior['schema'] != baseline.schema(prior['packet'], prior['idea'], 'B')
            or prior['messages'][:2] != baseline.messages(prior['packet'], prior['idea'], 'B')):
        raise ValueError('Changed original definition schema or source messages')
    result = deepcopy(prior)
    result.update(original_request=deepcopy(prior), definition_transport='source_ids_v1')
    rows = catalog(prior['packet'], prior['idea']); result['host_source_reference_catalog'] = rows
    for name in FIXED:
        if 'const' not in result['schema']['properties'][name]:
            raise ValueError('Host-owned field lacks an original constant')
        del result['schema']['properties'][name]; result['schema']['required'].remove(name)
    directive = result['schema']['properties']['construction_directives']['items']
    for name in ('source_document', 'source_pointer', 'source_quote'):
        del directive['properties'][name]; directive['required'].remove(name)
    directive['properties']['host_source_reference_id'] = {'type':'string', 'enum':[r['ref_id'] for r in rows]}
    directive['required'].append('host_source_reference_id')
    system = result['messages'][0]['content']
    if system.count(reference.REFERENCE_INSTRUCTION) != 1:
        raise ValueError('Expected one original reference interface')
    system = system.replace(reference.REFERENCE_INSTRUCTION, INSTRUCTION, 1)
    system = system.replace('with an exact original string location and quote.',
                            'by selecting a host-owned source reference ID.', 1)
    result['messages'][0]['content'] = system
    payload = json.loads(result['messages'][1]['content'])
    payload.pop('original_source_string_catalog')
    payload.update(host_source_reference_catalog=rows, output_schema=result['schema'])
    result['messages'][1]['content'] = json.dumps(payload, ensure_ascii=False)
    return result


def call(row, arm='B'):
    return make_call(baseline.call(row, arm))


def resolve(value, request):
    prior = request['original_request']
    expected = make_call(prior)
    if request.get('output_language') == 'en':
        from generation_construction_coordinator import english_spec
        expected = english_spec(expected)
    if (request['packet'] != prior['packet'] or request['idea'] != prior['idea']
            or request['schema'] != expected['schema']
            or request['host_source_reference_catalog'] != expected['host_source_reference_catalog']
            or request['messages'][:len(expected['messages'])] != expected['messages']):
        raise ValueError('Source IDs/schema/messages differ from frozen original authority')
    errors = check_schema(value, request['schema'])
    if errors: raise ValueError(errors)
    result = deepcopy(value)
    for name in FIXED: result[name] = deepcopy(prior['schema']['properties'][name]['const'])
    lookup = {r['ref_id']: r for r in catalog(prior['packet'], prior['idea'])}
    for directive in result['construction_directives']:
        source = lookup[directive.pop('host_source_reference_id')]
        directive.update(source_document=source['source_document'], source_pointer=source['source_pointer'],
                         source_quote=source['source_text'])
    return result, deepcopy(prior)


def internal_check(value, request):
    try:
        resolved, prior = resolve(value, request)
        return baseline.internal_check(resolved, prior)
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        return dict(valid=False, errors=[type(exc).__name__+': '+str(exc)], semantic_review='not_reviewed',
                    publication_allowed=False, task_accepted=False, runtime_validated=False, CPH=None)
