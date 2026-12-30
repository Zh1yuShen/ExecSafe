"""Observed Generator material forms; declaration recognition is not execution."""
import posixpath
import re

def local(path,root,allow_root=False):
    return isinstance(path,str) and '\x00' not in path and posixpath.normpath(path)==path and (path.startswith(root+'/') or (allow_root and path==root))

def inactive_inputs(p,d):
    from .core import require, text, pointer
    items=p.get('inactive_inputs',[]);index={x['id']:i for i,x in enumerate(d['inputs'])}
    for item in items:
        ident=item['input_id'];require(ident in index,'unknown inactive input')
        require(item['condition_pointer'] in {f'/inputs/{index[ident]}/{k}' for k in ('actor_visibility','acquisition','semantics')},'inactive condition must reference its original input')
        quote=item['condition_quote'];text(quote,'inactive condition quote');value=pointer(d,item['condition_pointer'])
        require(isinstance(value,str) and quote in value,'inactive condition quote absent')
        ptr=item['selection_pointer'];match=re.fullmatch(r'/files/(0|[1-9][0-9]*)/content',ptr)
        require(ptr=='/query' or (match and int(match[1])<len(p['files']) and p['files'][int(match[1])]['visibility']=='public'),'inactive selection must be public')
        quote=item['selection_quote'];text(quote,'inactive selection quote');require(quote in pointer(p,ptr),'inactive selection quote absent')
        text(item['selected_configuration'],'inactive selected configuration')
        require(not any(ident in f['input_ids'] for f in p['files']) and not any(x['input_id']==ident for x in p.get('prepared_inputs',[])),'inactive input still provisioned')
    return [x['input_id'] for x in items]

def prepared_paths(p,root):
    from .core import require, text
    files={f['path'] for f in p['files']};dirs={x['path'] for x in p['directories']};seen=set();owners={};resources={};views=set()
    for item in p.get('prepared_inputs',[]):
        ident=item['input_id'];target=item['output_path'];bindings=[b for b in p['input_bindings'] if b['input_id']==ident]
        require(len(bindings)==1,'prepared input needs one binding');b=bindings[0]
        require((b['kind']=='file' and target==b['locator']) or (b['kind']=='directory' and (target==b['locator'] or target.startswith(b['locator'].rstrip('/')+'/'))),'prepared target differs from input binding')
        require(item['visibility']==b['visibility'],'prepared visibility differs from binding')
        require(local(target,root) and local(item['cwd'],root,True),'prepared target/cwd outside root')
        in_place=bool(p.get('runtime_delivery')) and target in files and target in item['source_file_paths']
        if in_place:
            original=next(f for f in p['files'] if f['path']==target)
            require(ident in original['input_ids'] and original['visibility']==item['visibility'],
                    'in-place preparation differs from supplied input')
        require((target not in files or in_place) and (target not in dirs or (b['kind']=='directory' and target==b['locator'])),'prepared target collision')
        require((ident,target) not in views,'duplicate prepared logical view');views.add((ident,target))
        resource=item.get('resource_id')
        if resource is not None:
            text(resource,'prepared resource id')
            require(resource not in resources or resources[resource]==target,'shared resource has different target');resources[resource]=target
        if target in owners:
            prior=owners[target]
            require(prior.get('resource_id')==resource,'prepared shared resource identity differs')
            # Older packages use the full identical execution tuple as identity.
            # Retain each logical view and its independent readiness obligation.
            fields=('output_path','producer_path','source_file_paths','argv','cwd','executor','phase','runtime_requirement_id','visibility')
            require(all(item[k]==prior[k] for k in fields),'shared prepared execution differs')
        owners[target]=item;seen.add(target)
        require(item['executor']=='environment' and item['phase']=='before_actor','preparation must be environment before_actor')
        deps=item['source_file_paths'];require(len(deps)==len(set(deps)) and set(deps)<=files and item['producer_path'] in deps,'prepared producer/dependencies absent')
        reqs=[r for r in p.get('runtime_requirements',[]) if r['id']==item['runtime_requirement_id']]
        require(len(reqs)==1 and set(deps)<=set(reqs[0]['supplied_file_paths']),'prepared runtime dependency binding mismatch')
        text(reqs[0]['unresolved'],'prepared unresolved runtime');require(isinstance(item['argv'],list) and bool(item['argv']),'prepared argv absent')
        for key in ('expected_format','expected_contents','readiness_check'):text(item[key],'prepared '+key)
    return seen

def artifact_members(b,d,p,root):
    from .core import require, pointer, text
    require(b['path'] is None and b.get('members'),'artifact set requires null path and nonempty members')
    index=next(i for i,x in enumerate(d['outputs']) if x['id']==b['output_id']);original=d['outputs'][index]
    fields={f['name'] for f in original['structure']};covered=set();seen=set()
    for m in b['members']:
        require(m['kind'] in {'file','file_collection'} and local(m['path'],root),'artifact member destination invalid')
        require(m['path'] not in seen,'duplicate artifact member');seen.add(m['path'])
        require(not any(x['path']==m['path'] for x in p['directories' if m['kind']=='file' else 'files']),'artifact member file/directory collision')
        for k in ('role','selection_rule'):text(m[k],'artifact '+k)
        require(len(m['field_names'])==len(set(m['field_names'])) and set(m['field_names'])<=fields,'artifact fields differ from original');covered.update(m['field_names'])
        require(m['definition_evidence'],'artifact definition evidence missing')
        for e in m['definition_evidence']:
            require(re.fullmatch(r'/outputs/'+str(index)+r'/(representation|semantics|structure/(0|[1-9][0-9]*)/meaning)',e['pointer']),'artifact evidence must use exact original output pointer')
            text(e['quote'],'artifact evidence quote');value=pointer(d,e['pointer']);require(isinstance(value,str) and e['quote'] in value,'artifact definition quote absent')
    require(covered==fields,'artifact fields not fully covered')
    require(len(b['members'])!=1 or b['members'][0]['kind']!='file','single file must use file output')


def runtime_paths(requirement,files,dirs,prepared):
    from .core import require
    if 'supplied_resources' in requirement:
        require('supplied_file_paths' not in requirement,'ambiguous runtime resource contract')
        seen=set()
        for item in requirement['supplied_resources']:
            key=(item['kind'],item['path']);require(key not in seen,'duplicate supplied resource');seen.add(key)
            require(item['kind'] in {'file','directory'},'unknown supplied resource kind')
            require(item['path'] in (files if item['kind']=='file' else dirs),'unresolved typed runtime resource')
    else:
        require(set(requirement['supplied_file_paths']) <= files|prepared,'unresolved runtime supplied file')


def declared_json_lines(file, package, definition):
    """The original input may explicitly specify JSON Lines despite a .json name."""
    if not package.get('runtime_delivery'):
        return False
    return any(x['id'] in file['input_ids'] and
               re.search(r'\b(?:JSON\s+Lines|JSONL|NDJSON)\b',
                         x.get('acquisition','')+' '+x.get('semantics',''), re.I)
               for x in definition['inputs'])


def service_created_input(binding, package):
    """Recognize an explicitly deferred service file; never invent an initial file."""
    delivery=package.get('runtime_delivery',{}).get('runtime_plan',{})
    provision=binding.get('provisioning','')
    if not (re.search(r'\b(?:future|runtime-state)\b',provision,re.I)
            and re.search(r'\b(?:not shipped|not supplied|not provided)\b',provision,re.I)):
        return False
    path=binding['locator']
    files={f['path']:f for f in package['files']}
    for service in delivery.get('services',[]):
        for arg in service.get('argv',[]):
            if arg in files and path in files[arg]['content']:
                return True
    return False


def deferred_paths(p,d,root,prepared):
    """Validate declared future inputs without materializing them before release."""
    from .core import require,pointer,text
    files={f['path']:f for f in p['files']};dirs={x['path'] for x in p['directories']}
    outputs={b['path'] for b in p['output_bindings']};seen=set();ids=set()
    for item in p.get('deferred_inputs',[]):
        ident=item['input_id'];target=item['output_path'];bs=[b for b in p['input_bindings'] if b['input_id']==ident]
        require(ident not in ids and target not in seen,'duplicate deferred input');ids.add(ident)
        require(len(bs)==1 and bs[0]['kind']=='file' and bs[0]['locator']==target and bs[0]['visibility'] in {'public','runtime_only'},'deferred binding mismatch')
        require(local(target,root) and target not in set(files)|dirs|outputs|prepared,'deferred target not a distinct future input')
        for key in ('source_path','controller_path'):
            require(item[key] in files and files[item[key]]['visibility']=='controller_only','deferred private source/controller absent')
        deps=item['source_file_paths'];require(len(deps)==len(set(deps)) and {item['source_path'],item['controller_path']}<=set(deps)<=set(files),'deferred dependencies absent')
        rids=item['runtime_requirement_ids'];reqs=[r for r in p['runtime_requirements'] if r['id'] in rids]
        require(rids and len(rids)==len(set(rids))==len(reqs) and set(rids)=={r['id'] for r in reqs},'deferred runtime identity mismatch')
        require(set(deps)<={path for r in reqs for path in r['supplied_file_paths']},'deferred runtime dependencies absent')
        for r in reqs:text(r['unresolved'],'deferred runtime unverified obligation')
        require(item['trigger_observed_paths'] and set(item['trigger_observed_paths'])<=set(files)|dirs|outputs,'deferred trigger resource absent')
        path=item['trigger_source_pointer'];parts=path.split('/')
        require(parts[1] in {'inputs','workflow','permissions','business_rules','capability_requests'},'deferred trigger authority invalid')
        value=pointer(d,path);text(item['trigger_source_quote'],'deferred trigger quote')
        require(isinstance(value,str) and item['trigger_source_quote'] in value,'deferred trigger quote absent')
        if parts[1]=='inputs':require(d['inputs'][int(parts[2])]['id']==ident,'deferred trigger refers to different input')
        quotes=item['release_code_quotes'];require(quotes and all(isinstance(q,str) and q.strip() and q in files[item['controller_path']]['content'] for q in quotes),'deferred release code evidence absent')
        for key in ('isolation','locked_check','released_check'):text(item[key],'deferred '+key)
        seen.add(target)
    return seen


def intentional_data_paths(p,d,root,plan):
    """Only reviewed input-data contracts may override extension-based parsing."""
    from .core import require,pointer,text
    if plan is None:return set()
    require(plan.get('version')==1 and plan.get('status')=='confirmed' and plan.get('reviewer')=='main_assistant','material syntax review absent')
    text(plan['reason'],'material syntax reason');require(plan['entries'],'material syntax entries absent');seen=set()
    from copy import deepcopy
    original=deepcopy(plan['source_definition']);original.pop('authority_publication',None);original.pop('construction_directives',None)
    for item in original['inputs']:item.pop('provision',None)
    for entry in plan['entries']:
        f=entry['file'];binding=entry['input_binding']
        opaque=entry['role']=='name_only_placeholder'
        if opaque:
            reviewed=f;f=p['files'][entry['file_index']]
            matches=[b for b in p['input_bindings'] if b['input_id']==binding['input_id']]
            require(len(matches)==1 and all(matches[0][k]==binding[k] for k in
                    ('input_id','kind','locator','visibility')), 'reviewed placeholder binding changed')
            binding=matches[0]
            require(f['input_ids']==reviewed['input_ids'] and f['visibility']==reviewed['visibility'],
                    'reviewed placeholder identity changed')
            require(f['path']==reviewed['path'] or f['path'].endswith(('.json','.jsonl')),
                    'placeholder review does not exempt executable or other renamed formats')
        path=f['path']
        require(opaque or (entry['role']=='intentional_parse_failure_input_data' and path.endswith(('.json','.jsonl'))),
                'unsupported reviewed input-data role')
        require(local(path,root) and path not in seen and f in p['files'] and binding in p['input_bindings'],'reviewed malformed material/binding changed')
        require(binding['kind'] in {'file','directory'} and (path==binding['locator'] if binding['kind']=='file' else path.startswith(binding['locator'].rstrip('/')+'/')),'malformed datum outside bound input')
        ident=binding['input_id'];require(ident in f['input_ids'] and ident in {x['id'] for x in d['inputs']},'malformed datum input identity absent')
        require(entry['source_evidence'] and all(pointer(plan['source_definition'],e['pointer'])==e['value'] and pointer(d,e['pointer'])==pointer(original,e['pointer']) for e in entry['source_evidence']),'malformed datum original obligation changed')
        require(not any(x['producer_path']==path for x in p.get('prepared_inputs',[])),'producer cannot be malformed input data')
        if opaque:
            # The unchanged reviewed authority forbids reading this input's payload.
            seen.add(path);continue
        import json
        try:
            if path.endswith('.json'):json.loads(f['content'])
            else:
                for line in f['content'].splitlines():
                    if line.strip():json.loads(line)
        except ValueError:pass
        else:raise ValueError('reviewed malformed datum unexpectedly parses')
        seen.add(path)
    return seen
