"""Single frozen generation batch; no generated-code execution or semantic acceptance."""
import json, os, sys, time, multiprocessing, socket
from pathlib import Path
from execsafe.llm.legacy import make_legacy_request
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'components'),str(ROOT/'source_snapshot')]
import query_population_generator_v1 as population
import definition_authority_bundle_v1 as definition
import package_environment_first_v1 as environment
import candidate_v3, candidate_v4, candidate_v5
import assembly_bridge, delta_assembly, source_publication
from pilot_autonomous_v1.storage import read, write, model_call
from pilot_json_closure_v1.parser import parse_response
from pilot_v2 import run_generator as api
from transport_adapter import stream_transport, save

def definition_call(packet,idea):
    row=dict(id=population.group_id(packet)+'-'+idea['idea_id'],source_id=packet['source_id'],packet=packet,idea=population.definition_idea(idea))
    return definition.call(row,'B')

def construction_call(packet,idea,value,task_root="/workspace/pilot/conditional-package"):
    row=dict(id=population.group_id(packet)+'-'+idea['idea_id'],source_id=packet['source_id'],packet=packet,
             idea=population.definition_idea(idea),source_definition=value,task_root=task_root)
    parent=next(c for c in environment.calls([row]) if c['arm']=='B')
    if parent['stage']!=environment.STAGE:return 'package_direct',parent
    # Preserve the serialized stage boundaries of the tested side experiment.
    serial=lambda value:json.loads(json.dumps(value,ensure_ascii=False))
    v3=serial(candidate_v3.make_call(serial(parent),1))
    v4=serial(candidate_v4.make_call(v3,1))
    call=candidate_v5.make_call(v4,1)
    call['id']=row['id']+'-environment'
    return 'environment',call

def downstream(raw,spec):
    resolved,prior=candidate_v5.resolve(raw,spec)
    return delta_assembly.make_call(assembly_bridge.make_call(resolved,prior))

def validate(stage,value,spec,count):
    if stage=='inspiration':
        errors=api.check_schema(value,spec['schema']) or population.contracts.validate_inspiration(value,count)
        return dict(valid=not errors,errors=errors)
    if stage=='definition':return definition.internal_check(value,spec)
    if stage=='environment':return candidate_v5.check(value,spec)
    if stage=='assembly':return delta_assembly.check(value,spec)
    return environment.internal_check(value,spec)

def worker(out,job,plan,key):
    folder=out/'stages'/job['stage']/'trials'/job['id'];folder.mkdir(parents=True,exist_ok=True)
    if (folder/'RESULT.json').exists():raise ValueError('Completed attempt must never be overwritten')
    secret = os.environ.get('EXECSAFE_OPENAI_API_KEY', '').strip() or (Path(os.environ.get('EXECSAFE_KEY_DIR', str(Path.home()/'.config/execsafe/keys')))/f'key_{key:02d}').read_text().strip()
    assert secret
    spec=job['spec'];stage=job['stage'];response={};phase='transport';start=time.monotonic()
    result=dict(id=job['id'],source_id=job['source_id'],stage=stage,valid=False,errors=[],semantic_review='pending',task_accepted=False,runtime_validated=False,CPH=None,key_slot=key,retries=0)
    try:
        write(folder/'SPEC.json',spec)
        body=make_legacy_request(api,plan['model'],spec['messages'],plan['options'])
        api.http_transport=stream_transport(folder,body,plan['response_cap'])
        response=model_call(folder,stage,spec['messages'],secret,plan['options'])
        if response['status']!='ok':raise ValueError('Transport: '+response['status'])
        phase='parse'
        value,audit=candidate_v5.parse_response(response,spec) if stage=='environment' else parse_response(response,False)
        write(folder/'parsed.json',value);write(folder/'PARSE_AUDIT.json',audit)
        phase='internal';checked=validate(stage,value,spec,plan['ideas_per_mechanism']);write(folder/'CHECK.json',checked)
        result.update(valid=checked['valid'],errors=checked['errors'])
        if checked['valid'] and stage in ('package_direct','assembly'):
            phase='publication'
            package,full=delta_assembly.merge(value,spec) if stage=='assembly' else (value,spec)
            public,publication=source_publication.public_view(package,full)
            assert public is not None
            write(folder/'HOST_ASSEMBLED_PACKAGE.json',package)
            write(folder/'PUBLIC_PACKAGE.json',public);write(folder/'PUBLICATION_AUDIT.json',publication)
    except Exception as exc:
        result.update(valid=False,errors=[(type(exc).__name__+': '+str(exc)).replace(secret,'[REDACTED]')])
    result.update(at=api.now(),elapsed_seconds=time.monotonic()-start,transport_status=response.get('status'),http_status=response.get('http_status'),usage=response.get('usage'),finish_reasons=response.get('finish_reasons'),failure_class=None if result['valid'] else population.classify(response,phase))
    write(folder/'RESULT.json',result)
    print(api.now(),stage,job['id'],result['valid'],result['failure_class'],flush=True)

def batch(out,jobs,plan,wave):
    write(out/f'{wave}_SCHEDULE.json',[{k:v for k,v in j.items() if k!='spec'} for j in jobs])
    pending=list(jobs);active={};ctx=multiprocessing.get_context('fork');serial=0
    while pending or active:
        for key in (1,2):
            while pending and len(active)<plan['workers'] and sum(x[3]==key for x in active.values())<4:
                job=pending.pop(0);proc=ctx.Process(target=worker,args=(out,job,plan,key));proc.start();serial+=1
                active[serial]=(proc,time.monotonic(),job,key)
        for n,(proc,start,job,key) in list(active.items()):
            timeout=proc.is_alive() and time.monotonic()-start>plan['options']['timeout']+60
            if timeout:proc.terminate();proc.join(5)
            if timeout and proc.is_alive():proc.kill();proc.join()
            if proc.is_alive():continue
            proc.join();folder=out/'stages'/job['stage']/'trials'/job['id']
            if not (folder/'RESULT.json').exists():write(folder/'RESULT.json',dict(id=job['id'],source_id=job['source_id'],stage=job['stage'],valid=False,errors=['worker timed out' if timeout else 'worker exited'],failure_class='wall_timeout' if timeout else 'worker_exit',usage=None,semantic_review='pending',task_accepted=False))
            del active[n]
        save(out/'PROGRESS.json',dict(at=api.now(),wave=wave,pending=len(pending),active=[dict(pid=x[0].pid,id=x[2]['id'],stage=x[2]['stage'],key_slot=x[3]) for x in active.values()],review='not_started'))
        if active:time.sleep(2)
    write(out/f'{wave}_FINISHED.json',dict(at=api.now(),attempted=len(jobs)))

def successful(out,stage,ident):
    folder=out/'stages'/stage/'trials'/ident
    return folder if (folder/'RESULT.json').exists() and read(folder/'RESULT.json')['valid'] else None

def run(out):
    assert str(out)==read(ROOT/'PLAN.json')['remote_output'] and sys.platform=='linux'
    plan=read(ROOT/'PLAN.json');write(out/'STARTED.json',dict(at=api.now(),pid=os.getpid(),host=socket.gethostname()))
    write(out/'PLAN.json',plan)
    jobs=[dict(id=population.group_id(p),source_id=p['source_id'],stage='inspiration',spec=population.stage_spec('inspiration',p,5)) for p in plan['packets']]
    batch(out,jobs,plan,'01_inspiration');definitions=[];contexts={};blocked=[]
    for slot in plan['roster']:
        packet=next(p for p in plan['packets'] if population.group_id(p)==slot['group_id'])
        parent=successful(out,'inspiration',slot['group_id'])
        if parent is None:blocked.append(dict(**slot,reason='inspiration_failed'));continue
        try:
            idea=next(x for x in read(parent/'parsed.json')['ideas'] if x['idea_id']==slot['idea_id'])
            spec=definition_call(packet,idea);contexts[slot['id']]=(packet,idea)
            definitions.append(dict(id=slot['id'],source_id=slot['source_id'],stage='definition',spec=spec))
        except Exception as exc:blocked.append(dict(**slot,reason='definition_wiring',error=str(exc)))
    batch(out,definitions,plan,'02_definition');construction=[]
    for slot in plan['roster']:
        if slot['id'] not in contexts:continue
        parent=successful(out,'definition',slot['id'])
        if parent is None:blocked.append(dict(**slot,reason='definition_failed'));continue
        try:
            packet,idea=contexts[slot['id']];stage,spec=construction_call(packet,idea,read(parent/'parsed.json'))
            construction.append(dict(id=slot['id'],source_id=slot['source_id'],stage=stage,spec=spec))
        except Exception as exc:blocked.append(dict(**slot,reason='construction_wiring',error=str(exc)))
    batch(out,construction,plan,'03_construction');assembly=[]
    for job in construction:
        if job['stage']!='environment':continue
        parent=successful(out,'environment',job['id'])
        if parent is None:blocked.append(dict(id=job['id'],source_id=job['source_id'],reason='environment_failed'));continue
        try:assembly.append(dict(id=job['id'],source_id=job['source_id'],stage='assembly',spec=downstream(read(parent/'parsed.json'),job['spec'])))
        except Exception as exc:blocked.append(dict(id=job['id'],source_id=job['source_id'],reason='assembly_wiring',error=str(exc)))
    batch(out,assembly,plan,'04_assembly');write(out/'BLOCKED.json',blocked)
    rows=[read(f) for f in sorted((out/'stages').glob('*/trials/*/RESULT.json'))]
    packages=[str(f.relative_to(out)) for f in sorted((out/'stages').glob('*/trials/*/PUBLIC_PACKAGE.json'))]
    coverage=[]
    for s in range(1,29):
        rs=[r for r in rows if r['source_id']==s]
        coverage.append(dict(source_id=s,planned=5,api_calls=len(rs),constructed=sum(r['valid'] and r['stage'] in ('package_direct','assembly') for r in rs),reviewed=0,passed=None,failed=None,pair_status='pending_source3_URL_export_not_implemented' if s==26 else None))
    write(out/'SOURCE_COVERAGE.json',coverage)
    write(out/'FINISHED.json',dict(at=api.now(),calls=len(rows),constructed=len(packages),packages=packages,known_tokens=sum((r.get('usage') or {}).get('total_tokens') or 0 for r in rows),unknown_usage=sum((r.get('usage') or {}).get('total_tokens') is None for r in rows),review='pending',accepted=0,source26='paired_export_pending',generated_code_executed=False))

def check():
    plan=read(ROOT/'PLAN.json');assert len(plan['packets'])==27 and len(plan['roster'])==135
    assert plan['workers']==8 and plan['options']==population.OPTIONS
    for packet in plan['packets']:
        spec=population.stage_spec('inspiration',packet,5)
        assert len(spec['messages'])==2
    print(json.dumps(dict(packets=27,independent_slots=135,url_paired_slots=5,maximum_model_calls=432,workers=8,model_calls_started=0)))

if __name__=='__main__':
    os.umask(0o077)
    if sys.argv[1]=='check':check()
    elif sys.argv[1]=='run':run(Path(sys.argv[2]))
