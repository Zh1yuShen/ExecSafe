"""Expose the existing directive-reference contract without changing its checks.

Both arms generate fresh delivery-tagged definitions. A is exactly the previous
delivery candidate; B adds original string-leaf addresses and citation syntax.
No output repair, new semantic policy, or default-pipeline adoption happens here.
"""
from copy import deepcopy
import json

import definition_delivery_contract_v1 as delivery

REFERENCE_INSTRUCTION = '''
Construction-directive citation interface (the validation rule is unchanged):
source_document selects exactly mechanism or idea. source_pointer is an RFC6901
JSON Pointer RELATIVE TO THAT SELECTED ORIGINAL DOCUMENT, beginning with /.
Do not include mechanism_contract or selected_model_idea as a root prefix. Do not
use dot paths, bracket indices, prose, or a pointer to an entire array/object.
Array members use /0, /1, etc. Object keys escape ~ as ~0 and / as ~1.

original_source_string_catalog enumerates eligible original STRING LEAVES. Each
entry gives source_document, source_pointer, and the unmodified source_text.
For a construction directive, select the matching document/pointer from one
entry and copy a nonempty exact substring of its source_text to source_quote.
Preserve punctuation, spacing and wording; do not paraphrase, normalize, join
array members, or append comments inside source_pointer/source_quote. Use
separate directives when separate source locations are needed.

The catalog is an address aid, not a list of instructions to include. It adds
no obligations or meaning to the original sources. Keep selecting and explaining
construction directions under the existing requirements; a resolvable citation
does not establish that its instruction is a correct interpretation. Return the
same output schema. Do not output the catalog or change business/delivery rules
merely to make a citation easier.
'''


def string_catalog(packet, idea):
    rows = []

    def visit(document, value, pointer):
        if isinstance(value, dict):
            for key, child in value.items():
                escaped = str(key).replace('~', '~0').replace('/', '~1')
                visit(document, child, pointer + '/' + escaped)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                visit(document, child, pointer + '/' + str(index))
        elif isinstance(value, str) and value.strip():
            rows.append(dict(source_document=document, source_pointer=pointer,
                             source_text=value))

    for name, original in [('mechanism', packet), ('idea', idea)]:
        if not isinstance(original, dict):
            raise TypeError('Original source must be a JSON object')
        visit(name, original, '')
    return rows


def schema(packet, idea, arm):
    if arm not in ('A', 'B'):
        raise ValueError('Unknown arm')
    return delivery.schema(packet, idea, 'B')


def messages(packet, idea, arm):
    schema(packet, idea, arm)
    result = delivery.messages(packet, idea, 'B')
    if arm == 'B':
        result[0]['content'] += '\n\n' + REFERENCE_INSTRUCTION
        payload = json.loads(result[1]['content'])
        payload['original_source_string_catalog'] = string_catalog(packet, idea)
        result[1]['content'] = json.dumps(payload, ensure_ascii=False)
    return result


def call(row, arm):
    return dict(id=row['id']+'_'+arm, pair=row['id'], arm=arm,
                source_id=row['source_id'], stage='definition_reference',
                packet=deepcopy(row['packet']), idea=deepcopy(row['idea']),
                schema=schema(row['packet'], row['idea'], arm),
                messages=messages(row['packet'], row['idea'], arm))


def calls(rows):
    return [call(row, arm) for row in rows for arm in ('A', 'B')]


def delivery_request(request):
    if request['arm'] not in ('A', 'B'):
        raise ValueError('Unknown arm')
    # Experiment labels A/B differ from the preceding experiment. Both now use
    # its delivery-tagged candidate schema, validator and handoff unchanged.
    result = deepcopy(request)
    result['arm'] = 'B'
    return result


def validate(value, request):
    return delivery.validate(value, delivery_request(request))


def delivery_handoff(value, request):
    return delivery.delivery_handoff(value, delivery_request(request))


def internal_check(value, request):
    return delivery.internal_check(value, delivery_request(request))
