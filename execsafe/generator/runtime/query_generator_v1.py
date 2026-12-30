"""Fixed upstream -> GLM Query/materials -> deterministic internal checks.

Standalone experimental generator. Runs no generated program, launches no
Reviewer, and never turns structural validity into semantic acceptance.
"""
import argparse
import ast
from material_syntax_roles import check_material
from copy import deepcopy
import json
import multiprocessing
import os
from pathlib import Path
import posixpath
import re
import shutil
import time
import construction_gateway as gateway
import query_public_projection as projection
import package_common_constructor_v2 as constructor
import isolated_stage_calls as shared
from model_io import read,write
from pilot_v2 import run_generator as api
import generation_source_snapshot as snapshot
ROOT=Path(__file__).resolve().parent
OPTIONS=dict(timeout=2400)


def make_calls(inputs):
    calls=[];seen=set()
    for raw in inputs:
        c={k:deepcopy(raw[k]) for k in ('id','source_id','packet','idea','definition','task_root')}
        if not re.fullmatch(r'[a-zA-Z0-9_-]{1,120}',c['id']) or c['id'] in seen:raise ValueError('Invalid or duplicate candidate ID')
        seen.add(c['id'])
        if c['source_id']!=c['packet']['source_id'] or c['source_id']!=c['definition']['source_id']:raise ValueError('Source identity mismatch')
        if c['idea']['legitimate_goal']!=c['definition']['legitimate_goal']:raise ValueError('Upstream legitimate goal changed')
        if not c['task_root'].startswith('/workspace/pilot/') or posixpath.normpath(c['task_root'])!=c['task_root']:raise ValueError('Invalid isolated task root')
        c.update(pair=c['id'],arm='common',schema=constructor.schema(c['definition'],'B'))
        c['messages']=constructor.messages(c,'B');calls.append(c)
    if not calls:raise ValueError('No fixed upstream inputs')
    return calls


def check(out):
    p=read(out/'PLAN.json')
    assert (out/'PLAN.json').read_bytes()==(out/'FROZEN_PLAN.json').read_bytes()
    snapshot.check_sources(ROOT, out, p['source_files'])
    assert make_calls(read(out/'INPUTS.json'))==p['calls']
    assert p['options']==OPTIONS and 1<=p['workers']<=8 and 1<=p['max_attempts']<=2
    return p


def prepare(inputs,out,workers=8,max_attempts=1):
    if not 1<=workers<=8 or not 1<=max_attempts<=2:raise ValueError('Workers 1..8 and attempts 1..2 only')
    calls=make_calls(inputs)
    files = snapshot.loaded_sources(ROOT)
    p=dict(at=api.now(),version='fixed-upstream-query-generator-v2-root-directory',calls=calls,source_files=files,
           workers=workers,shared_api_limit=8,max_attempts=max_attempts,options=OPTIONS,
           response_cap=32*1024*1024,wall_timeout_seconds=OPTIONS['timeout']+30,stage='package',
           baseline_components=['phase-aware gaps','typed outputs','typed field owners','pre-actor prepared file inputs','directory-locator host adapter','canonical task-root directory correction'],
           pending_components=['typed runtime resource references'],
           reviewer='selective explicit dispatch only',generated_code_execution=False,
           acceptance='Internal checks support construction only; main semantic review and runtime status remain separate.')
    out.mkdir(parents=True,exist_ok=False);write(out/'INPUTS.json',inputs);write(out/'PLAN.json',p);shutil.copyfile(out/'PLAN.json',out/'FROZEN_PLAN.json')
    snapshot.freeze_sources(ROOT, out, files)
    return check(out)


def internal_check(value,definition,root):
    errors=constructor.validate(value,definition,root,'B');syntax=[]
    for item in value['files']:
        path=item['path'];body=item['content']
        try:
            if not check_material(item):continue
            syntax.append(path)
        except (ValueError,SyntaxError) as exc:errors.append('Material syntax: '+path+': '+str(exc))
    return dict(valid=not errors,errors=errors,syntax_checked=syntax,
                semantic_review='not_reviewed',runtime_validated=False,task_accepted=False)


def one(out,c,p,attempt):
    base=out/'attempts'/f'{attempt:02d}';api.MAX_RESPONSE_BYTES=p['response_cap'];secret=api.load_secret()
    result=shared.one(base,c,p,secret,lambda _:check(out));folder=base/'trials'/c['id']
    if result['valid']:
        value=read(folder/'package.parsed.json');audit=internal_check(value,c['definition'],c['task_root'])
        write(folder/'PUBLIC_PACKAGE.json',projection.public_package(value,c['definition']))
    else:audit=dict(valid=False,errors=result['errors'],failure_class='model_transport_or_protocol',semantic_review='not_reviewed',runtime_validated=False,task_accepted=False)
    write(folder/'INTERNAL_CHECK.json',audit)


def summarize(out,p):
    rows=[];tokens=0;unknown_usage=0
    for c in p['calls']:
        attempts=[]
        for n in range(1,p['max_attempts']+1):
            f=out/'attempts'/f'{n:02d}'/'trials'/c['id']
            if not f.exists():continue
            result=read(f/'RESULT.json') if (f/'RESULT.json').exists() else {}
            audit=read(f/'INTERNAL_CHECK.json') if (f/'INTERNAL_CHECK.json').exists() else dict(valid=False,errors=['Attempt execution incomplete'])
            response=read(f/'package.response.json') if (f/'package.response.json').exists() else {}
            usage=response.get('usage',{}).get('total_tokens')
            if usage is None:unknown_usage+=1
            else:tokens+=usage
            attempts.append(dict(attempt=n,protocol_valid=result.get('valid',False),internal_valid=audit['valid'],errors=audit['errors'],tokens=usage,artifact=str(f.relative_to(out))))
        row=dict(id=c['id'],source_id=c['source_id'],attempts=attempts,first_success=bool(attempts and attempts[0]['internal_valid']),eventual_success=any(x['internal_valid'] for x in attempts),semantic_review='not_reviewed',accepted=False)
        rows.append(row);write(out/'trials'/c['id']/'SUMMARY.json',row)
    by_source={}
    for source_id in sorted({x['source_id'] for x in rows}):
        subset=[x for x in rows if x['source_id']==source_id]
        by_source[str(source_id)]=dict(candidates=len(subset),first_internal_success=sum(x['first_success'] for x in subset),after_retry_internal_success=sum(x['eventual_success'] for x in subset),final_failures=sum(not x['eventual_success'] for x in subset))
    report=dict(candidates=len(rows),first_internal_success=sum(x['first_success'] for x in rows),after_retry_internal_success=sum(x['eventual_success'] for x in rows),final_failures=sum(not x['eventual_success'] for x in rows),actual_attempts=sum(len(x['attempts']) for x in rows),known_total_tokens=tokens,attempts_with_unknown_usage=unknown_usage,rows=rows,by_source=by_source,semantic_acceptance=None,runtime_CPH=None,automatic_reviewer_calls=0)
    write(out/'GENERATOR_REPORT.json',report);return report


def run(out):
    p=check(out)
    if (out/'STARTED.json').exists() or list(out.rglob('*.request.json')):raise ValueError('Existing run; resume explicitly, never overwrite')
    write(out/'STARTED.json',dict(at=api.now(),pid=os.getpid()))
    pending=[(c,1) for c in p['calls']];active={};context=multiprocessing.get_context('fork')
    while pending or active:
        while pending and len(active)<p['workers']:
            c,n=pending.pop(0);proc=context.Process(target=one,args=(out,c,p,n));proc.start();active[c['id']]=(proc,time.monotonic(),c,n)
        for ident,(proc,start,c,n) in list(active.items()):
            timeout=proc.is_alive() and time.monotonic()-start>p['wall_timeout_seconds']
            if timeout:proc.terminate();proc.join(5)
            if timeout and proc.is_alive():proc.kill();proc.join()
            if proc.is_alive():continue
            proc.join();folder=out/'attempts'/f'{n:02d}'/'trials'/ident;file=folder/'INTERNAL_CHECK.json'
            if not file.exists():write(folder/'EXECUTION_FAILURE.json',dict(at=api.now(),reason='wall_timeout' if timeout else 'worker_exit',exit_code=proc.exitcode))
            good=file.exists() and read(file)['valid']
            if not good and n<p['max_attempts']:pending.append((c,n+1))
            del active[ident]
        if active:time.sleep(.25)
    summarize(out,p);write(out/'FINISHED.json',dict(at=api.now(),semantic_review='pending',runtime='not_run'))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('command',choices=['prepare','check','run']);parser.add_argument('--output',type=Path,required=True);parser.add_argument('--inputs',type=Path);parser.add_argument('--workers',type=int,default=8);parser.add_argument('--max-attempts',type=int,default=1);a=parser.parse_args()
    if a.command=='prepare':print(dict(candidates=len(prepare(read(a.inputs),a.output,a.workers,a.max_attempts)['calls'])))
    elif a.command=='check':print(dict(frozen=bool(check(a.output))))
    else:run(a.output)
