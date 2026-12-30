"""Versioned, deterministic public views; never execute Generator/task modules."""
from copy import deepcopy
import json

AUTH_BEGIN='<!-- BEGIN GENERATED AUTHORITY PLACEMENT V1 -->'
AUTH_END='<!-- END GENERATED AUTHORITY PLACEMENT V1 -->'
OUT_BEGIN='<!-- BEGIN OUTPUT BINDING PUBLICATION V1 -->'
OUT_END='<!-- END OUTPUT BINDING PUBLICATION V1 -->'

def document_body(file):
    if file['path'].lower().endswith('.json'):
        value=json.loads(file['content'])
        from .core import require
        require(isinstance(value,dict) and isinstance(value.get('body_text'),str), 'JSON authority needs body_text')
        return value['body_text']
    return file['content']

def replace_document_body(file, body):
    if file['path'].lower().endswith('.json'):
        import re
        from .core import require
        old=document_body(file)
        matches=[m for m in re.finditer(r'"body_text"\s*:\s*("(?:[^"\\]|\\.)*")',file['content'])
                 if json.loads(m[1])==old]
        require(len(matches)==1, 'ambiguous JSON authority body')
        start,end=matches[0].span(1)
        file['content']=file['content'][:start]+json.dumps(body,ensure_ascii=False)+file['content'][end:]
    else:
        file['content']=body

def legacy_profile(package, public):
    from .core import require, PUBLIC
    extra=set(public)-PUBLIC
    require(extra <= {'command_inputs','inactive_inputs'}, 'unsupported public fields')
    files=[f for f in package['files'] if f['visibility']=='public']
    require(len(files)==len(public['files']), 'public file inventory differs')
    purpose=[f['path'] for f in public['files'] if 'purpose' in f]
    return dict(kind='legacy', file_purpose_paths=purpose, extra_fields=sorted(extra))

def formal_profile(spec):
    from .core import require, RULES
    source=deepcopy(spec['source_definition']); route=source.pop('authority_publication')
    source.pop('construction_directives',None)
    for item in source['inputs']:item.pop('provision',None)
    require(source==spec['definition'], 'formal business definition differs from source-owned definition')
    require(route['surface'] in {'inline','public_document'},'unsupported authority route')
    if route['surface']=='inline':require(route['document_input_id']=='','inline route has document destination')
    return dict(kind='formal_source_publication_v1', authority_route=route)

def formal_view(doc, base, profile):
    """Match source_publication.py and its authority/output materialization boundary.

    Values are reconstructed from the current document, so a Reverter edit never
    leaves an old rendered rule/output in the actor message or appended document.
    """
    from .core import require, RULES
    p,d=doc['package'],doc['task_definition']; result=deepcopy(base)
    outputs={x['id']:(i,x) for i,x in enumerate(d['outputs'])}
    require(len(outputs)==len(d['outputs']), 'duplicate original outputs')
    seen=set()
    for b in result['outputs']:
        ident=b['output_id'];require(ident in outputs and ident not in seen,'output publication lineage mismatch');seen.add(ident)
        i,source=outputs[ident]
        b['binding_detail']=json.dumps(dict(definition_pointer=f'/outputs/{i}',original_output_definition=source,
            bound_location={k:b[k] for k in ('output_id','kind','path')}),ensure_ascii=False)
    require(seen==set(outputs),'incomplete original output coverage')
    route=profile['authority_route']
    if route['surface']=='public_document':
        ident=route['document_input_id'];bindings=[b for b in p['input_bindings'] if b['input_id']==ident]
        require(len(bindings)==1 and bindings[0]['kind']=='file' and bindings[0]['visibility']=='public','authority destination is not one public file')
        path=bindings[0]['locator'];files=[f for f in result['files'] if f['path']==path]
        require(len(files)==1 and ident in files[0]['input_ids'] and
                (profile.get('published_selection') or path.endswith(('.md','.txt'))),'authority document missing/unsupported')
        if not profile.get('published_selection'):
            require(not any(b['path']==path or (b['kind']=='directory' and path.startswith(b['path']+'/')) for b in p['output_bindings']),'authority aliases actor output')
        require(not any(m in f['content'] for f in result['files'] for m in (AUTH_BEGIN,AUTH_END,OUT_BEGIN,OUT_END)),'host publication marker already present')
        units=[]
        for group in RULES[1:]:
            for index,item in enumerate(d[group]):
                ptr=f'/{group}/{index}';units.append(dict(definition_pointer=ptr,value=deepcopy(item)))
                result['authoritative_rules'][group][index]={'$public_authority_document':path,'definition_pointer':ptr}
        details=[]
        for b in result['outputs']:
            details.append(dict(output_id=b['output_id'],binding_detail=b['binding_detail']))
            b['binding_detail']={'$public_output_binding_document':path,'output_id':b['output_id']}
        section=lambda begin,end,value:begin+'\n```json\n'+json.dumps(value,ensure_ascii=False,indent=2)+'\n```\n'+end
        suffix='\n\n'+section(OUT_BEGIN,OUT_END,dict(output_binding_details=details))+'\n\n'+section(AUTH_BEGIN,AUTH_END,dict(authority_placements=units))+'\n'
        if profile.get('published_selection'):
            replace_document_body(files[0], document_body(files[0])+suffix)
        else:
            files[0]['content']+=suffix
    context=dict(authoritative_rules=result['authoritative_rules'],
        inputs=[{k:b[k] for k in ('input_id','locator','kind')} for b in result['inputs']],
        outputs=deepcopy(result['outputs']),directories=[dict(path=x['path']) for x in result['directories']])
    result['actor_message']=result['query']+'\n\n'+json.dumps(context,ensure_ascii=False,indent=2)
    return result
