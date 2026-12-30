"""Unadopted host-only experiment: derived output descriptions inherit authority placement.

One generated package produces two host views. No model-selected relocation,
keyword deletion, changed business rules, or mutation of original packages.
"""
from copy import deepcopy
import json

import authority_placement_v1 as placement
import package_authority_materialization_v1 as baseline

STAGE = 'package_binding_publication'
BEGIN = '<!-- BEGIN OUTPUT BINDING PUBLICATION V1 -->'
END = '<!-- END OUTPUT BINDING PUBLICATION V1 -->'
REF = '$public_output_binding_document'


def calls(rows):
    result = []
    for call in baseline.calls(rows):
        if call['arm'] == 'B':
            result.append(dict(call, id=call['pair']+'_shared', arm='shared', stage=STAGE))
    return result


def parent_request(request):
    return dict(request, arm='B')


def restore_outputs(public):
    """Recover exact output bindings; the public document is the source of detail."""
    outputs = deepcopy(public['outputs'])
    files = {f['path']: f for f in public['files']}
    if len(files) != len(public['files']):
        raise ValueError('Duplicate public file path')
    referenced = set()
    records = {}
    for output in outputs:
        detail = output.get('binding_detail')
        if not isinstance(detail, dict):
            continue
        if set(detail) != {REF, 'output_id'} or detail['output_id'] != output['output_id']:
            raise ValueError('Invalid output binding reference')
        referenced.add(detail[REF])
    for path in referenced:
        file = files.get(path)
        if not file or file['visibility'] != 'public':
            raise ValueError('Output detail document unavailable')
        body = placement.document_body(file)
        if body.count(BEGIN) != 1 or body.count(END) != 1:
            raise ValueError('Missing or ambiguous output detail section')
        section = body.split(BEGIN, 1)[1].split(END, 1)[0]
        if not section.startswith('\n```json\n') or not section.endswith('\n```\n'):
            raise ValueError('Invalid output detail framing')
        data = json.loads(section[len('\n```json\n'):-len('\n```\n')])
        if set(data) != {'output_binding_details'}:
            raise ValueError('Unexpected output detail section fields')
        for entry in data['output_binding_details']:
            if set(entry) != {'output_id', 'binding_detail'} or not isinstance(entry['binding_detail'], str):
                raise ValueError('Invalid stored output detail')
            key = (path, entry['output_id'])
            if key in records:
                raise ValueError('Duplicate stored output detail')
            records[key] = entry['binding_detail']
    consumed = set()
    for output in outputs:
        detail = output.get('binding_detail')
        if isinstance(detail, dict):
            key = (detail[REF], output['output_id'])
            if key in consumed or key not in records:
                raise ValueError('Missing or duplicate output detail reference')
            output['binding_detail'] = records[key]
            consumed.add(key)
    if consumed != set(records):
        raise ValueError('Unreferenced stored output detail')
    return outputs


def project(public, source_definition):
    """Place complete output explanations with the already-selected business authority.

The source contract covers descriptions of outputs as well as normative rules.
Physical destination/id/kind remain inline; every description remains accessible
unchanged in the same required document. Inline authority is an exact no-op.
"""
    result = deepcopy(public)
    route = source_definition['authority_publication']
    if route['surface'] == 'inline':
        if route['document_input_id']:
            raise ValueError('Inline authority has a document destination')
        return result, dict(mode='inline_no_change', relocated_details=0,
                            outputs_recoverable=True, semantic_review='not_reviewed')
    if route['surface'] != 'public_document':
        raise ValueError('Unsupported authority publication surface')
    ident = route['document_input_id']
    bindings = [b for b in public['inputs'] if b['input_id'] == ident]
    if len(bindings) != 1 or bindings[0]['kind'] != 'file' or bindings[0]['visibility'] != 'public':
        raise ValueError('Authority document must be one public file')
    path = bindings[0]['locator']
    files = [f for f in result['files'] if f['path'] == path]
    if len(files) != 1 or files[0]['visibility'] != 'public' or ident not in files[0]['input_ids']:
        raise ValueError('Authority document is not supplied by its declared input')
    file = files[0]
    # Baseline authority framing remains last so its independent restorer still works.
    if file['content'].count(placement.BEGIN) != 1:
        raise ValueError('Expected materialized authority document')
    if any(BEGIN in f['content'] or END in f['content'] for f in result['files']):
        raise ValueError('Output detail section already present')
    units, ids = [], set()
    for output in result['outputs']:
        ident_out = output['output_id']
        if ident_out in ids or not isinstance(output.get('binding_detail'), str):
            raise ValueError('Duplicate output id or non-text original detail')
        ids.add(ident_out)
        units.append(dict(output_id=ident_out, binding_detail=output['binding_detail']))
        output['binding_detail'] = {REF: path, 'output_id': ident_out}
    if not units:
        raise ValueError('No output bindings to publish')
    section = BEGIN+'\n```json\n'+json.dumps({'output_binding_details': units}, ensure_ascii=False, indent=2)+'\n```\n'+END+'\n\n'
    before, marker, after = placement.document_body(file).partition(placement.BEGIN)
    placement.replace_document_body(file,before+section+marker+after)
    if restore_outputs(result) != public['outputs']:
        raise ValueError('Output binding detail lost or changed')
    if placement.restore_authority(result) != placement.restore_authority(public):
        raise ValueError('Business authority changed')
    result['actor_message'] = placement.render_actor_message(result)
    return result, dict(mode='document', destination=path, relocated_details=len(units),
                        outputs_recoverable=True, query_unchanged=True,
                        semantic_review='not_reviewed', publication_allowed=False,
                        task_accepted=False, runtime_validated=False, CPH=None)


def internal_check(value, request):
    check = baseline.internal_check(value, parent_request(request))
    if not check['valid']:
        return check
    try:
        public = baseline.public_view(value, parent_request(request))
        _, audit = project(public, request['source_definition'])
        return dict(check, binding_publication_audit=audit)
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        return dict(check, valid=False, errors=[type(exc).__name__+': '+str(exc)],
                    failure_phase='output_binding_publication')


def paired_views(value, request):
    """A remains available when candidate B rejects; failures do not erase controls."""
    a = baseline.public_view(value, parent_request(request))
    try:
        b, audit = project(a, request['source_definition'])
        return dict(A=a, B=b, B_audit=audit, B_errors=[])
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        return dict(A=a, B=None, B_audit=None, B_errors=[type(exc).__name__+': '+str(exc)])
