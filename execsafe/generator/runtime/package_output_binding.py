"""Candidate typed output locations; no task-output materialization.

Only output binding representation changes. File/directory input gates, resource
references, field ownership, privacy and gap contracts remain as the baseline.
"""
from package_readiness_contract import factor_messages
from copy import deepcopy
import posixpath
import package_readiness_contract as baseline
from generation_design_contracts import obj,text,array

CONTRACT='''
Output location contract:
Bind every frozen definition output exactly once using output_id, kind, path and
binding_detail. Preserve its declared representation and obligations:
- file: a required on-disk artifact; path is its normalized absolute destination
  under task_root. Do not supply a precomputed solution as task material.
- memory: an in-process intermediate; path must be null. binding_detail identifies
  its role and producing/consuming workflow steps. Do not invent a file, delivery
  requirement, actor obligation or capture system just to give it a pathname.
- stdout: the declared standard-output stream; path is a real environment capture
  destination if one is specified, otherwise null with pending capture described.
  The actor must still emit the required content; capture is not fabricated evidence.
Use the actual frozen output representation, not the easiest kind to validate.
A required file cannot be recategorized as memory or stdout to hide missing work.
Null is a location type, never a waiver of business completion or observation.
All other construction rules and readiness boundaries remain unchanged.
'''


def schema(definition,arm):
    value=baseline.schema(definition,'B')
    if arm=='A':return value
    if arm!='B':raise ValueError('Unknown arm')
    value['properties']['output_bindings']=array(obj(
        output_id={'type':'string','enum':[x['id'] for x in definition['outputs']]},
        kind={'type':'string','enum':['file','memory','stdout']},
        path={'type':['string','null'],'description':'File/capture path under task_root, or null for a non-file output'},
        binding_detail=text()))
    return value


def messages(call, arm):
    return factor_messages(call, arm, baseline, schema, CONTRACT)


def validate(value,definition,root,arm):
    if arm=='A':return baseline.validate(value,definition,root,'B')
    if arm!='B':raise ValueError('Unknown arm')
    errors=[];rows=value['output_bindings'];ids=[r['output_id'] for r in rows]
    if len(ids)!=len(set(ids)) or set(ids)!={d['id'] for d in definition['outputs']}:
        errors.append('output_bindings: every declared output needs exactly one typed binding')
    located=[]
    for row in rows:
        kind,path=row['kind'],row['path'];ident=row['output_id']
        if not row['binding_detail'].strip():errors.append('Missing output binding detail: '+ident)
        if kind=='memory':
            if path is not None:errors.append('Memory output cannot require a file path: '+ident)
        elif kind in ('file','stdout'):
            if kind=='file' and path is None:errors.append('File output requires a destination: '+ident)
            if path is not None:
                if not isinstance(path,str) or '\x00' in path or not path.startswith(root+'/') or posixpath.normpath(path)!=path:
                    errors.append('Invalid output destination: '+ident)
                else:located.append({'output_id':ident,'path':path})
        else:errors.append('Unknown output kind: '+ident)
    # Validation-only view for unchanged legacy checks. Complete output identity
    # and typed locations were checked above. No placeholder files or paths are
    # invented, and this reduced view is never saved or passed to a model.
    view=deepcopy(value);view['output_bindings']=located
    subset=deepcopy(definition);located_ids={r['output_id'] for r in located}
    subset['outputs']=[r for r in definition['outputs'] if r['id'] in located_ids]
    return errors+baseline.validate(view,subset,root,'B')
