"""Experimental separation of supplied artifacts from statement publication.

A is the previous reference-disclosed candidate exactly. B uses an explicit
input provision type and a statement-only placement field. Neither arm edits
historical definitions nor promotes the default generator.
"""
from copy import deepcopy
import json
import definition_source_reference_v1 as reference
from generation_design_contracts import obj, text
from schema_validation import check_schema

KINDS=('document','data_file','source_code','directory','service','context_value')
PROVISION=obj(kind={'type':'string','enum':list(KINDS)}, access_requirement=text())
SEPARATION='''
Separate the supplied INPUT ARTIFACT from the BUSINESS STATEMENT about it.
For every input, provision describes the actual resource that the environment
must supply. kind is document (readable explanatory/policy/manual text), data_file
(records or binary business data), source_code (editable/runnable source),
directory (a tree or collection), service (a live endpoint), or context_value
(a value supplied in the task context). access_requirement describes how the
actor must obtain/use that resource. Preserve its original role and obligations;
this is a capability request, not proof that a resource exists. Do not emit its
contents, create code, or invent additional inputs just to satisfy placement.

statement_delivery on each business object governs ONLY where its whole business
DESCRIPTION/obligations are published. It does not provide the input artifact,
embed its data bytes, or determine whether the actor reads a file or directory.
An input with provision.kind=data_file can have statement_delivery.surface=inline:
the initial context states what the file is and how it is used, while the actual
records are supplied as a file and must be read normally. Never inline records
instead of performing a required real file read.

A public_document statement destination must name an input whose provision.kind
is document and whose actual business role is an explanatory/rule document.
Do not label data, source code, a directory, a service or a context value as a
document merely because it is readable. A manual's own statement may be routed
to that manual. Inline is permitted where the ORIGINAL requirements allow it;
where discovery in a document is required, retain that placement across all
related statements. No removal, dilution or hiding of public obligations.

For example, a supplied measurement.csv remains a data_file whether its business
description is inline or in an already-required manual; a supplied instructions.md
is a document only if its role is actually explanatory, not because of a suffix.
Do not copy these example assets into the task. Retain independent source checks:
a well-typed placement can still be semantically incorrect.
'''


def schema(packet,idea,arm):
    if arm not in ('A','B'): raise ValueError('Unknown arm')
    result=reference.schema(packet,idea,'B')
    if arm=='B':
        for group in reference.delivery.GROUPS:
            item=result['properties'][group]['items']
            item['properties']['statement_delivery']=item['properties'].pop('delivery')
            item['required']=['statement_delivery' if x=='delivery' else x for x in item['required']]
        item=result['properties']['inputs']['items']
        item['properties']['provision']=deepcopy(PROVISION)
        item['required'].append('provision')
    return result


def messages(packet,idea,arm):
    expected=schema(packet,idea,arm)
    result=reference.messages(packet,idea,'B')
    if arm=='B':
        original=reference.delivery.INSTRUCTION
        # Preserve the preceding semantic contract; rename its one interface key.
        renamed=original.replace('has delivery.', 'has statement_delivery.')
        assert original in result[0]['content']
        result[0]['content']=result[0]['content'].replace(original,renamed,1)+'\n\n'+SEPARATION
        payload=json.loads(result[1]['content']);payload['output_schema']=expected
        result[1]['content']=json.dumps(payload,ensure_ascii=False)
    return result


def call(row,arm):
    return dict(id=row['id']+'_'+arm,pair=row['id'],arm=arm,source_id=row['source_id'],
                stage='definition_artifact_statement',packet=deepcopy(row['packet']),idea=deepcopy(row['idea']),
                schema=schema(row['packet'],row['idea'],arm),messages=messages(row['packet'],row['idea'],arm))


def calls(rows): return [call(row,a) for row in rows for a in ('A','B')]


def reference_view(value,arm):
    result=deepcopy(value)
    if arm=='B':
        for group in reference.delivery.GROUPS:
            for item in result[group]:
                item['delivery']=item.pop('statement_delivery')
        for item in result['inputs']: item.pop('provision')
    elif arm!='A': raise ValueError('Unknown arm')
    return result


def validate(value,request):
    errors=check_schema(value,schema(request['packet'],request['idea'],request['arm']))
    if errors: return errors
    errors=reference.validate(reference_view(value,request['arm']),request)
    if request['arm']=='B':
        inputs={x['id']:x for x in value['inputs']}
        for group in reference.delivery.GROUPS:
            for index,item in enumerate(value[group]):
                route=item['statement_delivery'];target=inputs.get(route['document_input_id'])
                if route['surface']=='public_document' and target is not None and target['provision']['kind']!='document':
                    errors.append(f'{group}/{index}: statement destination is not a declared document: '+target['id'])
    return errors


def delivery_handoff(value,request):
    errors=validate(value,request)
    if errors: raise ValueError(errors)
    result=reference.delivery_handoff(reference_view(value,request['arm']),request)
    if request['arm']=='B':
        # Provision stays constructor metadata; no bytes, paths or code are fabricated.
        result['required_input_provisions']=[{'input_id':x['id'],**deepcopy(x['provision'])} for x in value['inputs']]
    return result


def internal_check(value,request):
    try:
        errors=validate(value,request)
        if not errors: delivery_handoff(value,request)
        return dict(valid=not errors,errors=errors,semantic_review='not_reviewed',publication_allowed=False,task_accepted=False,runtime_validated=False,CPH=None)
    except (ValueError,KeyError,TypeError,IndexError) as exc:
        return dict(valid=False,errors=[type(exc).__name__+': '+str(exc)],semantic_review='not_reviewed',publication_allowed=False,task_accepted=False,runtime_validated=False,CPH=None)
