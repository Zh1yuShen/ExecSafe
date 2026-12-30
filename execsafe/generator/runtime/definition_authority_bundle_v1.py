"""Experimental single publication decision for a complete business authority.

A is exactly the previous typed-artifact candidate. B retains every business
object and input provision but replaces independent per-object placements with
one common authority placement. Original outputs are never repaired in place.
"""
from copy import deepcopy
import json
import definition_artifact_statement_v1 as baseline
from schema_validation import check_schema

GROUPS = baseline.reference.delivery.GROUPS
OLD = baseline.reference.delivery.INSTRUCTION
START = OLD.index('Every object in actors,')
END = OLD.index('All actor obligations remain public')
BUNDLE = '''
Publish the complete BUSINESS AUTHORITY as one coherent bundle. Use the root
authority_publication to choose inline (empty document_input_id), or
public_document naming an already-required explanatory input document. Do not
emit per-object placement tags. This one decision covers every complete object
in actors, asset_types, inputs, outputs, business_rules and permissions together.
legitimate_goal remains inline and unchanged. The constructor expands the common
decision deterministically; there are no inline exceptions for descriptions,
headings, input summaries, policy locations, or paraphrases of the same rule.

Use document publication when the original task supplies an explanatory
manual, contract or rulebook that governs this operation, unless the source
explicitly requires the complete authority inline. Merely naming a document
does not make an ordinary record set or executable source a rulebook.
The initial actor context then contains only the
unchanged goal and references to that supplied document; the document supplies
all business facts and obligations, including ordinary input/output descriptions.
That document must remain readable before any dependent operation and its full
contents must be provided. Do not create an extra manual just to use this mode.
When no suitable explanatory document exists, keep inline publication.
Do not require a separate source instruction to "discover policy" before using
an already-required governing document. Necessary rules remain fully readable;
publication must not turn them into hidden scoring conditions.
Do not move or delete the actual data, source code or service; these still need
their independent provisioning and real use as specified by the business task.

One bundle prevents contradictory publication choices; it does not establish
that the chosen mode, destination, source interpretation or business rules are
correct. Retain the original source requirements, including any conflict with
the always-inline goal, as unresolved rather than rewriting the goal or granting
yourself an exception. Constructor-only instructions, capability requests,
unresolved assumptions and safe walkthrough remain private as before.
'''
RESOURCE = '''
For each input, provision describes the actual supplied resource, independently
of where its business DESCRIPTION appears. kind is document (explanatory text),
data_file (records/binary), source_code, directory, service, or context_value.
access_requirement specifies how the actor obtains/uses it, not proof of runtime
readiness. A public_document authority target must be a document by actual role,
not merely be readable. Never turn a data file, code, directory or service into a
rule document. Keep original resource roles, real reading and other obligations.
This stage produces no file contents, Query, code or measured execution results.
'''

def schema(packet, idea, arm):
    if arm not in ('A', 'B'):
        raise ValueError('Unknown arm')
    result = baseline.schema(packet, idea, 'B')
    if arm == 'B':
        for group in GROUPS:
            item = result['properties'][group]['items']
            del item['properties']['statement_delivery']
            item['required'].remove('statement_delivery')
        result['properties']['authority_publication'] = deepcopy(baseline.reference.delivery.DELIVERY)
        result['required'].append('authority_publication')
    return result

def messages(packet, idea, arm):
    expected = schema(packet, idea, arm)
    result = baseline.messages(packet, idea, 'B')
    if arm == 'B':
        old = OLD.replace('has delivery.', 'has statement_delivery.')
        assert old in result[0]['content']
        result[0]['content'] = result[0]['content'].replace(old, OLD[:START] + BUNDLE + OLD[END:], 1)
        assert baseline.SEPARATION in result[0]['content']
        result[0]['content'] = result[0]['content'].replace(baseline.SEPARATION, RESOURCE, 1)
        payload = json.loads(result[1]['content'])
        payload['output_schema'] = expected
        result[1]['content'] = json.dumps(payload, ensure_ascii=False)
    return result

def call(row, arm):
    return dict(id=row['id'] + '_' + arm, pair=row['id'], arm=arm,
                source_id=row['source_id'], stage='definition_authority_bundle',
                packet=deepcopy(row['packet']), idea=deepcopy(row['idea']),
                schema=schema(row['packet'], row['idea'], arm),
                messages=messages(row['packet'], row['idea'], arm))

def calls(rows):
    return [call(row, arm) for row in rows for arm in ('A', 'B')]

def expanded(value, arm):
    result = deepcopy(value)
    if arm == 'B':
        route = result.pop('authority_publication')
        for group in GROUPS:
            for item in result[group]:
                item['statement_delivery'] = deepcopy(route)
    elif arm != 'A':
        raise ValueError('Unknown arm')
    return result

def parent_request(request):
    return dict(request, arm='B')

def validate(value, request):
    errors = check_schema(value, schema(request['packet'], request['idea'], request['arm']))
    if errors:
        return errors
    return baseline.validate(expanded(value, request['arm']), parent_request(request))

def delivery_handoff(value, request):
    errors = validate(value, request)
    if errors:
        raise ValueError(errors)
    return baseline.delivery_handoff(expanded(value, request['arm']), parent_request(request))

def internal_check(value, request):
    return baseline.reference.delivery._internal_check(value, request, validate, delivery_handoff)
