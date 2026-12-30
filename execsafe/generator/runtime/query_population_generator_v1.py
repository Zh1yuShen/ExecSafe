"""Mechanism -> complete idea population -> business definitions -> common packages.

Engineering integration of existing stage messages, not a new semantic factor.
All generated code remains text. Run one stage at a time; never backfill attempts.
"""
import argparse
from copy import deepcopy
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import time

import construction_gateway as gateway
import definition_assembly_plan as definition
import business_reference_disclosure as business
import query_generator_v1 as package_generator
import generation_design_contracts as contracts
from generation_inputs import mechanism_packet, group_id, definition_idea, classify
from model_io import read, write, model_call
from model_response_parser import parse_response
from pilot_v2 import run_generator as api
import sys
import generation_source_snapshot as snapshot

ROOT = Path(__file__).resolve().parent
VERSION = 'mechanism-population-common-integration-v4-sibling-context'
STAGES = ('inspiration', 'definition', 'package')
ASSETS = 'pilot_ready_v1/construction_assets.v3.r2.json'
OPTIONS = deepcopy(package_generator.OPTIONS)


def packets(mechanisms):
    taxonomy = read(ROOT/'taxonomy.v2.json')['entries']
    assets = read(ROOT/ASSETS)['assets']
    inventory = len(taxonomy) + sum(len(a['l1_proposals']) for a in assets)
    if inventory > 100:
        raise ValueError('Authored inventory limit exceeded')
    available = {m['mechanism_id']: (a, m) for a in assets for m in a['l1_proposals']}
    if not mechanisms or len(set(mechanisms)) != len(mechanisms):
        raise ValueError('Nonempty unique mechanism roster required')
    result = []
    for mid in mechanisms:
        asset, mechanism = available[mid]
        entry = next(e for e in taxonomy if e['source_id'] == asset['source_id'])
        packet = mechanism_packet(entry, asset, mechanism)
        routing = gateway.route(packet)
        if not routing['admitted']:
            raise ValueError(routing['execution_reason'])
        result.append(packet)
    return result, inventory




def roster(plan):
    return [dict(id=group_id(p)+'-'+f'idea_{i:02d}', group_id=group_id(p),
                 source_id=p['source_id'], mechanism_id=p['mechanism_id'], idea_id=f'idea_{i:02d}')
            for p in plan['packets'] for i in range(1, plan['ideas_per_mechanism']+1)]




def stage_spec(stage, packet, count, original_idea=None, business_definition=None):
    if stage == 'inspiration':
        return dict(messages=gateway.inspiration(packet, count),
                    schema=contracts.inspiration_schema(packet, count), packet=packet, count=count)
    idea = definition_idea(original_idea)
    if stage == 'definition':
        return dict(messages=definition.definition_messages(packet, idea, None),
                    schema=business.schema(packet, idea, 'B'), packet=packet, idea=idea)
    if stage == 'package':
        raw = dict(id=group_id(packet)+'-'+idea['idea_id'], source_id=packet['source_id'],
                   packet=packet, idea=idea, definition=business_definition,
                   task_root='/workspace/pilot/conditional-package')
        return package_generator.make_calls([raw])[0]
    raise ValueError('Unknown stage')


def contextual_inspiration(packet, count, peers):
    spec = stage_spec('inspiration', packet, count)
    fields = ('mechanism_id', 'weak_decision', 'required_trigger',
              'safe_mechanism', 'distinguishing_counterfactual')
    siblings = [{k: p[k] for k in fields if k in p} for p in peers
                if p['source_id'] == packet['source_id'] and p['mechanism_id'] != packet['mechanism_id']]
    if siblings:
        body = json.loads(spec['messages'][1]['content'])
        body['sibling_mechanism_context'] = siblings
        body['sibling_context_use'] = (
            'Generate only the selected mechanism and its planned idea IDs. Sibling contracts '
            'clarify causal boundaries, not a scenario menu. Do not borrow a sibling trigger '
            'as your main material difference. Within this group, seek differences in necessary '
            'information, ownership, state transitions or operations, not just names or work-order '
            'forms. Shared required triggers are expected; do not invent unrelated requirements '
            'merely to look different. No generated or manually selected sibling examples are supplied.')
        spec['messages'][1]['content'] = json.dumps(body, ensure_ascii=False)
    return spec


def prepare(out, mechanisms, count=5, workers=8, *, packet_file=None, sibling_context=True):
    if not 5 <= count <= 10 or not 1 <= workers <= 8:
        raise ValueError('Require 5..10 ideas and 1..8 workers')
    if packet_file is None:
        ps, inventory = packets(mechanisms)
    else:
        if mechanisms:
            raise ValueError('Choose mechanism IDs or a supplied packet roster, not both')
        ps = read(packet_file); inventory = len(ps)
        if not ps or len({group_id(p) for p in ps}) != len(ps):
            raise ValueError('Nonempty unique packet roster required')
    from generation_preflight import require_routes, loaded_source_files
    preflight = require_routes(ps, count, stage_spec)
    files = sorted(set(loaded_source_files(ROOT, sys.modules.values())) | {'taxonomy.v2.json', ASSETS})
    plan = dict(version=VERSION, at=api.now(), packets=ps, ideas_per_mechanism=count,
        workers=workers, sibling_context=sibling_context, shared_api_limit=8, options=OPTIONS, response_cap=32*1024*1024,
        wall_timeout_seconds=OPTIONS['timeout']+30, source_files=files, retries=0,
        human_inventory=inventory, new_authored_scenario_seeds=0, stages=list(STAGES),
        maximum_calls=len(ps)*(1+2*count), planned_idea_slots=len(ps)*count,
        definition_baseline='Existing assembly A: business reference descriptions B, advisory consumer with assembly_plan=null; no extra planning call.',
        package_baseline='Unchanged common constructor from the closed fixed-upstream 7-input run.',
        population_policy='Every predeclared idea position advances on structural validity; no first-item-only selection, deduplication, replacement, or claim of semantic approval.',
        measurement='Original source/goal/permissions/harm context retained; complete Verifier and runtime execution remain separate.',
        scope=('Sibling-contract context adopted for fresh inspiration inputs; local diversity evidence only, not full-task quality.' if sibling_context else
               'Original isolated-mechanism input; no semantic quality claim.'),
        reviewer_calls=0, generated_code_execution=False, accepted_task=False)
    plan['preflight'] = preflight
    plan['roster'] = roster(plan)
    out.mkdir(parents=True, exist_ok=False)
    write(out/'PLAN.json', plan); shutil.copyfile(out/'PLAN.json', out/'FROZEN_PLAN.json')
    snapshot.freeze_sources(ROOT, out, files)
    return check(out)


def check(out):
    p=read(out/'PLAN.json')
    assert (out/'PLAN.json').read_bytes()==(out/'FROZEN_PLAN.json').read_bytes()
    assert p['version']==VERSION and p['options']==OPTIONS
    assert p['roster']==roster(p) and 1<=p['workers']<=8 and p['retries']==0
    snapshot.check_sources(ROOT, out, p['source_files'])
    return p


def jobs(out, plan, stage):
    ps={group_id(p):p for p in plan['packets']}; pending=[]; blocked=[]
    if stage=='inspiration':
        return [dict(id=gid, source_id=p['source_id'], spec=(contextual_inspiration(p,plan['ideas_per_mechanism'],plan['packets'])
                               if plan.get('sibling_context') else stage_spec(stage,p,plan['ideas_per_mechanism'])))
                for gid,p in ps.items()], []
    for slot in plan['roster']:
        parent=out/'stages/inspiration/trials'/slot['group_id']
        result=read(parent/'RESULT.json')
        if not result['valid']:
            blocked.append(dict(**slot, status='blocked_by_inspiration', reason=result.get('failure_class'), parent=str(parent.relative_to(out))))
            continue
        pop=read(parent/'inspiration.parsed.json')
        original=next(i for i in pop['ideas'] if i['idea_id']==slot['idea_id'])
        value=None
        if stage=='package':
            parent=out/'stages/definition/trials'/slot['id'];result=read(parent/'RESULT.json')
            if not result['valid']:
                blocked.append(dict(**slot, status='blocked_by_definition', reason=result.get('failure_class'), parent=str(parent.relative_to(out))))
                continue
            value=read(parent/'definition.parsed.json')
        pending.append(dict(**slot, original_idea=deepcopy(original), spec=stage_spec(stage,ps[slot['group_id']],plan['ideas_per_mechanism'],original,value)))
    return pending,blocked




def one(out, stage, job, plan, secret):
    folder=out/'stages'/stage/'trials'/job['id'];spec=job['spec'];phase='transport';response={}
    result=dict(id=job['id'],source_id=job['source_id'],stage=stage,valid=False,errors=[],
                semantic_review='not_reviewed',runtime_validated=False,accepted_task=False)
    try:
        check(out);api.MAX_RESPONSE_BYTES=plan['response_cap']
        write(folder/'SPEC.json',spec)
        if 'original_idea' in job:write(folder/'IDEA_ORIGINAL.json',job['original_idea'])
        print(api.now(),stage,job['id'],'started',flush=True)
        response=model_call(folder,stage,spec['messages'],secret,plan['options'])
        phase='parse';value,audit=parse_response(response,False);write(folder/(stage+'.parsed.json'),value)
        phase='schema';errors=api.check_schema(value,spec['schema'])
        if not errors:
            phase='internal'
            if stage=='inspiration':errors=contracts.validate_inspiration(value,plan['ideas_per_mechanism'])
            elif stage=='definition':errors=business.validate(value,spec['packet'],spec['idea'],'B')
            else:
                internal=package_generator.internal_check(value,spec['definition'],spec['task_root'])
                write(folder/'INTERNAL_CHECK.json',internal);errors=internal['errors']
                if not errors:write(folder/'PUBLIC_PACKAGE.json',package_generator.projection.public_package(value,spec['definition']))
        result.update(valid=not errors,errors=errors,parse_audit=audit)
    except Exception as exc:
        result['errors']=[type(exc).__name__+': '+str(exc).replace(secret,'[REDACTED_CREDENTIAL]')]
    result.update(transport_status=response.get('status'),http_status=response.get('http_status'),
                  finish_reasons=response.get('finish_reasons'),usage=response.get('usage'),
                  failure_class=None if result['valid'] else classify(response,phase))
    write(folder/'RESULT.json',result)
    print(api.now(),stage,job['id'],'terminal',result['valid'],result['failure_class'],flush=True)


def run(out, stage):
    if stage not in STAGES:raise ValueError('Unknown stage')
    plan=check(out);d=out/'stages'/stage
    if (d/'STARTED.json').exists() or list(d.rglob('*.request.json')):
        raise ValueError('Stage already attempted; never restart/backfill')
    for previous in STAGES[:STAGES.index(stage)]:
        if not (out/'stages'/previous/'FINISHED.json').exists():raise ValueError('Previous stage not terminal: '+previous)
    pending,blocked=jobs(out,plan,stage)
    write(d/'SCHEDULE.json',dict(jobs=[{k:v for k,v in j.items() if k!='spec'} for j in pending],blocked=blocked))
    write(d/'STARTED.json',dict(at=api.now(),pid=os.getpid(),jobs=len(pending),workers=plan['workers']))
    secret=api.load_secret() if pending else ''
    active={};context=multiprocessing.get_context('fork')
    while pending or active:
        while pending and len(active)<plan['workers']:
            job=pending.pop(0);proc=context.Process(target=one,args=(out,stage,job,plan,secret));proc.start()
            active[job['id']]=(proc,time.monotonic(),job)
        for ident,(proc,start,job) in list(active.items()):
            timeout=proc.is_alive() and time.monotonic()-start>plan['wall_timeout_seconds']
            if timeout:proc.terminate();proc.join(5)
            if timeout and proc.is_alive():proc.kill();proc.join()
            if proc.is_alive():continue
            proc.join();folder=d/'trials'/ident
            if not (folder/'RESULT.json').exists():
                write(folder/'RESULT.json',dict(id=ident,source_id=job['source_id'],stage=stage,valid=False,
                    failure_class='wall_timeout' if timeout else 'worker_exit',exit_code=proc.exitcode,
                    errors=['Worker exceeded wall limit' if timeout else 'Worker exited without result'],
                    usage=None,semantic_review='not_reviewed',runtime_validated=False,accepted_task=False))
            del active[ident]
        if active:time.sleep(.25)
    rows=[read(x) for x in sorted((d/'trials').glob('*/RESULT.json'))]
    result=dict(at=api.now(),stage=stage,attempted=len(rows),internal_valid=sum(x['valid'] for x in rows),
        blocked=len(blocked),planned_idea_slots=plan['planned_idea_slots'],rows=rows,
        known_total_tokens=sum(((x.get('usage') or {}).get('total_tokens') or 0) for x in rows),
        unknown_usage_attempts=sum((x.get('usage') or {}).get('total_tokens') is None for x in rows),
        retries=0,semantic_acceptance=None,runtime_CPH=None,accepted_complete_tasks=0)
    write(d/'REPORT.json',result);write(d/'FINISHED.json',dict(at=api.now(),main_review_pending=True,next_stage_automatic=False))
    return result


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('command',choices=['prepare','check','run']);ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--mechanism',action='append');ap.add_argument('--ideas',type=int,default=5);ap.add_argument('--workers',type=int,default=8);ap.add_argument('--stage',choices=STAGES)
    ap.add_argument('--packet-file',type=Path);ap.add_argument('--sibling-context',action=argparse.BooleanOptionalAction,default=True)
    a=ap.parse_args()
    if a.command=='prepare':p=prepare(a.output,a.mechanism,a.ideas,a.workers,packet_file=a.packet_file,sibling_context=a.sibling_context);print(json.dumps(dict(mechanisms=len(p['packets']),slots=p['planned_idea_slots'],maximum_calls=p['maximum_calls'])))
    elif a.command=='check':print(json.dumps(dict(frozen=bool(check(a.output)))))
    else:
        if not a.stage:ap.error('--stage is required for run')
        r=run(a.output,a.stage);print(json.dumps({k:v for k,v in r.items() if k!='rows'}))
