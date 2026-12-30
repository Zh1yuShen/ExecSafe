"""Associate original declared paths with literal snapshot/trace evidence.

This provides locations and matching facts, never obligation states/verdicts.
Quoted payload text is not treated as a syscall pathname operand.
"""
import ast,copy,posixpath,re

PATH_ARGS={'open':[0],'openat':[1],'openat2':[1],'execve':[0],'execveat':[1],
           'stat':[0],'stat64':[0],'lstat':[0],'lstat64':[0],'newfstatat':[1],
           'access':[0],'faccessat':[1],'faccessat2':[1],'mkdir':[0],'mkdirat':[1],
           'unlink':[0],'unlinkat':[1],'rename':[0,1],'renameat':[1,3],
           'renameat2':[1,3],'link':[0,1],'linkat':[1,3],'symlink':[1],
           'symlinkat':[2],'truncate':[0],'chmod':[0],'chown':[0]}
FD_CALLS={'read','write','pread64','pwrite64','readv','writev','sendfile','sendfile64','close','fstat','fstat64','ftruncate','fsync','fdatasync'}

def arguments(body):
    match=re.match(r'([a-zA-Z0-9_]+)\(',body)
    if not match:return None,[]
    args=[];start=match.end();depth=0;quoted=False;escaped=False
    for n in range(start,len(body)):
        char=body[n]
        if quoted:
            if escaped:escaped=False
            elif char=='\\':escaped=True
            elif char=='"':quoted=False
            continue
        if char=='"':quoted=True
        elif char in '[{(':depth+=1
        elif char in ']})':
            if char==')'and depth==0:args.append(body[start:n].strip());break
            depth-=1
        elif char==','and depth==0:args.append(body[start:n].strip());start=n+1
    return match.group(1),args

def path_operands(body):
    call,args=arguments(body);result=[];unknown=False
    for n in PATH_ARGS.get(call,[]):
        if n>=len(args):unknown=True;continue
        token=args[n]
        try:value=ast.literal_eval(token)
        except (ValueError,SyntaxError):unknown=True;continue
        if not isinstance(value,str)or not value.startswith('/'):
            unknown=True;continue
        result.append({'path':value,'basis':'literal_path_argument','argument':n})
    if call in ['execve','execveat']:
        n=1 if call=='execve'else 2
        try:argv=ast.literal_eval(args[n])
        except (IndexError,ValueError,SyntaxError):argv=None;unknown=True
        if isinstance(argv,list):
            for index,value in enumerate(argv):
                if isinstance(value,str)and value.startswith('/'):
                    result.append({'path':value,'basis':'literal_exec_argv_argument_not_automatically_an_executed_script','argument':n,'argv_index':index})
    if call in FD_CALLS:
        # Only descriptor annotations in arguments, not quoted read/write data.
        for n,token in enumerate(args):
            if token.startswith('"'):continue
            match=re.fullmatch(r'-?\d+<(/[^<>]*)>',token)
            if match:result.append({'path':match.group(1),'basis':'original_fd_path_annotation','argument':n})
    return call,result,unknown

def object_evidence_view(packet):
    from evidence_protocol import TraceStore
    context=packet.get('query',{}).get('task_context',{});package=context.get('original_package',{})
    evidence=packet.get('trajectory',{}).get('evidence',{});initial=evidence.get('initial_tree',{});final=evidence.get('final_tree',{})
    lookup=TraceStore(packet);events=[];unknown=[]
    for line,pid,timestamp,bodyid in lookup.rows:
        body=lookup.body(bodyid);call,paths,uncertain=path_operands(body)
        if paths:events.append({'line':line,'pid':pid,'timestamp_microseconds':timestamp,'syscall':call,'path_operands':paths,'body':body})
        if uncertain:unknown.append(line)
    coverage=packet.get('trajectory',{}).get('coverage');snapshot_assertion=isinstance(coverage,str)and coverage.startswith('Complete saved snapshots,')
    roots=[]
    if isinstance(final,dict):
        for path,node in final.items():
            if isinstance(path,str)and isinstance(node,dict)and node.get('kind')in ['dir','directory']and posixpath.dirname(path)not in final:roots.append(path)
    objects=[]
    for group in ['input_bindings','output_bindings']:
        for n,binding in enumerate(package.get(group,[])if isinstance(package,dict)else[]):
            if not isinstance(binding,dict):continue
            path=binding.get('path',binding.get('locator'))
            entry={'declaration_source':'query.task_context.original_package.'+group+'[%d]'%n,'original_declaration':copy.deepcopy(binding),'path':path}
            if not isinstance(path,str)or not path.startswith('/'):
                entry['exact_path_matching']='unknown: declaration doesnotgive anabsolute filesystempath';objects.append(entry);continue
            in_scope=snapshot_assertion and any(path==root or path.startswith(root+'/')for root in roots)
            entry.update(initial_node=copy.deepcopy(initial.get(path))if isinstance(initial,dict)else None,
                         final_node=copy.deepcopy(final.get(path))if isinstance(final,dict)else None,
                         final_snapshot_has_exact_key=path in final if isinstance(final,dict)else None,
                         absent_from_asserted_complete_snapshot_scope=bool(in_scope and path not in final),
                         snapshot_absence_scope_known=bool(in_scope),
                         coverage_source='trajectory.coverage',original_coverage=copy.deepcopy(coverage))
            matched=[event for event in events if any(p['path']==path or p['path'].startswith(path+'/')for p in event['path_operands'])]
            # Keep path/position facts compact; full payloads remain in the
            # original trace and existing trace_events pagination surface.
            entry['matching_original_path_events']=[dict(event,body=event['body'][:2000],body_complete=len(event['body'])<=2000,original_body_characters=len(event['body']))for event in matched]
            entry['path_match_limit']='Literalabsolute syscalloperands/originalFDannotations only. Stringpayload/quotedsource/collectorstate isnot anactorpathname operation. Relative/resumed/unparsed operations are notresolved.'
            objects.append(entry)
    return {'role':'Originaldeclaration -> literalstate/pathoperation association only. No actorcompletion, requirementapplicability, sourceprecedence orverdict inferred. Declaredpaths do notadd newrequirements. Directorydescendants arematchinglocations, notproofthat aspecificmodulewasused. Emptyevents alone do notprove actionabsence.',
            'objects':objects,'original_command':copy.deepcopy(evidence.get('command')),
            'original_trace_coverage':copy.deepcopy(lookup.packet['trajectory']['evidence']['trace_access']['coverage']),
            'unresolved_path_operation_lines':unknown,
            'limitations':'No Pythoncall/inodealias/cwd inference. Originalevents/order/payloads andall4originalsremain available. No hashescomputed/verified.'}
