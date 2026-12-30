"""Bounded batch workflow; trusted capacity-accounted scheduler owns live calls."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
from pathlib import Path
import re
import shutil
from .delivery import source_files, import_delivery, import_handoff
from . import VERSION, OPTIONS, MODEL
from .core import read, write, require, import_source, material_check, capture_inputs
from .stages import verify_source, prepare, ingest, dispatch_one, check_request
from .handoff import export_stage


def now():
    return datetime.now(timezone.utc).isoformat()


def freeze_batch(roster_file, out):
    roster_file, out = Path(roster_file).resolve(), Path(out).resolve()
    roster = read(roster_file)
    require(isinstance(roster, dict) and set(roster) == {'items'}, 'roster must contain only items')
    require(isinstance(roster['items'], list) and 0 < len(roster['items']) <= 100, 'bounded roster requires 1..100 items')
    ids = []
    for item in roster['items']:
        require(isinstance(item,dict) and set(item) == {'id','source'}, 'item requires id/source')
        require(isinstance(item['id'],str) and bool(re.fullmatch('[A-Za-z0-9_-]{1,120}',item['id'])), 'unsafe roster id')
        require(isinstance(item['source'],str) and item['source'], 'source path required')
        ids.append(item['id'])
    require(len(set(ids)) == len(ids), 'duplicate roster ids')
    out.mkdir(parents=True,exist_ok=False)
    (out/'ROSTER.original.json').write_bytes(roster_file.read_bytes())
    manifest = dict(version=VERSION, created_at=now(), model=MODEL, options=OPTIONS,
                    origin_roster=str(roster_file), roster=roster['items'], retries=0,
                    max_logical_requests=2*len(ids), max_model_calls=8*len(ids), generation_round=1,
                    network_retries_per_request=3, generated_code_execution=False, source_failures=[])
    for item in roster['items']:
        folder = out/'cases'/item['id'];folder.mkdir(parents=True)
        try:
            source_path = Path(item['source'])
            if not source_path.is_absolute():source_path=roster_file.parent/source_path
            if (source_path/'SOURCE.json').exists():
                capture_inputs(source_path, folder/'source',
                               source_files(source_path))
                source = verify_source(folder/'source')
                check = material_check(source['document'],source['task_root'],source.get('controller_material_syntax_plan'))
                write(folder/'source/INPUT_CHECK.json',check)
            elif (source_path/'HANDOFF.json').exists():
                source=import_handoff(source_path,folder/'source')
                check=read(folder/'source/INPUT_CHECK.json')
            elif source_path.is_file() and source_path.name=='FINISHED.json':
                source=import_delivery(source_path,folder/'source')
                check=read(folder/'source/INPUT_CHECK.json')
            else:
                source=import_source(source_path,folder/'source')
                check=read(folder/'source/INPUT_CHECK.json')
            require(check['structural_valid'],'input material check failed: '+'; '.join(check['errors']))
        except (ValueError,OSError,KeyError,TypeError) as exc:
            failure=dict(id=item['id'],state='input_error',error_type=type(exc).__name__,error=str(exc),at=now())
            write(folder/'INPUT_FAILURE.json',failure);manifest['source_failures'].append(item['id'])
    write(out/'BATCH.json',manifest)
    (out/'code_snapshot').mkdir()
    for f in sorted(Path(__file__).parent.glob('*.py')):shutil.copyfile(f,out/'code_snapshot'/f.name)
    return report(out)


def check_batch(root):
    root=Path(root);manifest=read(root/'BATCH.json')
    require(manifest['version']==VERSION and manifest['model']==MODEL and manifest['options']==OPTIONS,'batch version/config changed')
    require(read(root/'ROSTER.original.json')['items']==manifest['roster'],'roster changed')
    current={f.name for f in Path(__file__).parent.glob('*.py')}
    require(current=={f.name for f in (root/'code_snapshot').glob('*.py')},'module inventory changed')
    for name in current:require((Path(__file__).parent/name).read_bytes()==(root/'code_snapshot'/name).read_bytes(),'code changed since batch freeze: '+name)
    return manifest


@contextmanager
def batch_lock(root):
    with (Path(root)/'.batch.lock').open('a+') as f:
        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('another controller owns this batch') from None
        try:yield
        finally:fcntl.flock(f,fcntl.LOCK_UN)


def response_state(stage):
    if (stage/'RESULT.json').exists():return read(stage/'RESULT.json')['status']
    if (stage/'RESPONSE.original.json').exists() or (stage/'DISPATCH.json').exists():return 'interrupted_or_inflight_no_retry'
    if stage.exists():return 'awaiting_response' if (stage/'REQUEST.json').exists() else 'preparation_interrupted'
    return 'not_prepared'


def run_batch(root, *, stop_after='build', responses_file=None, driver=None, workers=4, executor=None):
    """Resume only unattempted work. driver=(scheduler, api, secret) from a trusted capacity-accounted factory.

    Offline response replay is explicitly author_calibration and never model yield.
    No retries or default network transport. Independent cases use bounded workers; stages within each case remain sequential.
    """
    root=Path(root).resolve()
    require(stop_after in {'plan','build'},'invalid stop stage')
    require(type(workers) is int and 1 <= workers <= 30,'workers must be 1..30')
    require(not (responses_file and driver),'choose replay or live owner driver')
    manifest=check_batch(root)
    responses={}
    if responses_file:
        responses_path=Path(responses_file).resolve();responses=read(responses_path)
        require(isinstance(responses,dict) and set(responses)<={x['id'] for x in manifest['roster']},'response map has unknown IDs')
        for item in responses.values():
            require(isinstance(item,dict) and set(item)<={'plan','build'},'response stages invalid')
            for stage,path in item.items():
                require(isinstance(path,str),'response path must be a string')
                item[stage]=str((responses_path.parent/path).resolve()) if not Path(path).is_absolute() else path
    if driver:
        require(isinstance(driver,tuple) and len(driver)==3,'driver must return scheduler, api, secret')
    def process_item(item):
        folder=root/'cases'/item['id']
        if (folder/'INPUT_FAILURE.json').exists():return
        for stage_name in ('plan','build'):
            if stage_name=='build' and stop_after=='plan':break
            stage=folder/stage_name
            if stage_name=='build' and response_state(folder/'plan')!='structural_pass':break
            state=response_state(stage)
            if state=='not_prepared':
                prepare(folder/'source',stage_name,stage,folder/'plan' if stage_name=='build' else None)
                state='awaiting_response'
            if state=='awaiting_response':
                path=responses.get(item['id'],{}).get(stage_name)
                try:
                    if path:
                        require(Path(path).is_file(),'missing replay response file')
                        ingest(stage,path,'author_calibration')
                    elif driver:
                        scheduler,api,secret=driver
                        dispatch_one(stage,scheduler=scheduler,api=api,secret=secret)
                    else:break
                except Exception as exc:
                    # Scheduler exceptions may contain credential values. Retain type only.
                    events=folder/'controller_events';events.mkdir(exist_ok=True)
                    write(events/('%04d.json'%(len(list(events.glob('*.json')))+1)),
                          dict(stage=stage_name,error_type=type(exc).__name__,at=now(),
                               state=response_state(stage),model_retry=False))
                    if driver and getattr(driver[0],'reverter_admission_blocked',False) and not (stage/'DISPATCH.json').exists():
                        write(stage/'RESULT.json',dict(stage=stage_name,status='request_configuration_blocked',
                            origin='scheduled_glm',accepted=False,usage=None,error='admission stopped; no request sent'))
                    break
                state=response_state(stage)
            if state=='not_revertible' or (stage_name=='build' and state=='structural_pass'):
                if not (folder/'export/EXPORT.json').exists():
                    if (folder/'export').exists():
                        history=folder/'partial_exports';history.mkdir(exist_ok=True)
                        (folder/'export').rename(history/('%04d'%(len(list(history.iterdir()))+1)))
                    export_stage(stage,folder/'export')
                break
            if state!='structural_pass':break

    with batch_lock(root):
        if workers==1 and executor is None:
            for item in manifest['roster']:process_item(item)
        else:
            pool=executor or ThreadPoolExecutor(max_workers=workers)
            try:
                list(pool.map(process_item,manifest['roster']))
            except BaseException:
                if driver and hasattr(driver[0],'cancel'):driver[0].cancel()
                if executor is None:pool.shutdown(wait=True,cancel_futures=True)
                raise
            else:
                if executor is None:pool.shutdown(wait=True)
        return report(root, _locked=True)


def row_for(root,item):
    folder=root/'cases'/item['id']
    row=dict(id=item['id'],source_id=None,case_id=None,state='not_prepared',pairing_type=None,
             generation_origin=None,live_dispatch_attempts=0,provider_requests_written=0,
             known_total_tokens=0,returned_usage_unknown=0,errors=[],accepted=False,
             reviewer='not_reviewed',runtime='not_run',export=None)
    row.update(physical_api_calls=0,network_retries=0,first_transport_statuses={})
    if (folder/'INPUT_FAILURE.json').exists():
        row.update(state='input_error',errors=[read(folder/'INPUT_FAILURE.json')['error']]);return row
    row['controller_events']=[read(p) for p in sorted((folder/'controller_events').glob('*.json'))]
    source=read(folder/'source/SOURCE.json');row.update(source_id=source['source_id'],case_id=source['case_id'])
    row['runtime_dependencies']=read(folder/'source/INPUT_CHECK.json')['runtime_dependencies']
    row['stages']={}
    for name in ('plan','build'):
        stage=folder/name;state=response_state(stage);row['stages'][name]=state
        wires=int((stage/'DISPATCH.json').exists())+len(list((stage/'network_attempts').glob('*/DISPATCH.json')))
        row['physical_api_calls']+=wires
        row['network_retries']+=max(0,wires-1)
        row['live_dispatch_attempts']+=int((stage/'DISPATCH.json').exists())
        row['provider_requests_written']+=int((stage/'provider.request.json').exists())+len(list((stage/'network_attempts').glob('*/provider.request.json')))
        if (stage/'RESULT.json').exists():
            r=read(stage/'RESULT.json');row['generation_origin']=r['origin']
            if r.get('pairing_type'):row['pairing_type']=r['pairing_type']
            if r.get('error'):row['errors'].append(name+': '+r['error'])
            if r['origin']=='scheduled_glm':
                accounting=r.get('transport_accounting')
                if accounting:
                    row['known_total_tokens']+=accounting['known_total_tokens']
                    row['returned_usage_unknown']+=accounting['unknown_usage_calls']
                    row['first_transport_statuses'][name]=accounting['first_status']
                else:
                    usage=r.get('usage') or {};tokens=usage.get('total_tokens')
                    if type(tokens) is int:row['known_total_tokens']+=tokens
                    elif wires:row['returned_usage_unknown']+=1
    p,b=row['stages']['plan'],row['stages']['build']
    if p=='not_revertible':row['state']='not_revertible_claim'
    elif p in {'network_exhausted','request_configuration_blocked','request_reconciliation_required'}:row['state']=p
    elif p=='validation_failed':row['state']='plan_failed'
    elif p in {'interrupted_or_inflight_no_retry','preparation_interrupted'}:row['state']=p
    elif p!='structural_pass':row['state']='awaiting_plan_response' if p=='awaiting_response' else p
    elif b=='validation_failed':row['state']='build_failed'
    elif b in {'network_exhausted','request_configuration_blocked','request_reconciliation_required'}:row['state']=b
    elif b in {'interrupted_or_inflight_no_retry','preparation_interrupted'}:row['state']=b
    elif b=='structural_pass':row['state']='candidate_pending_review'
    else:row['state']='awaiting_build_response' if b=='awaiting_response' else 'plan_ready'
    if (folder/'export/EXPORT.json').exists():row['export']=str((folder/'export').relative_to(root))
    row['delivery_complete']=bool(row['export']) if row['state'] in {'candidate_pending_review','not_revertible_claim'} else False
    row['construction_rounds_completed']=int(row['state'] in {'candidate_pending_review','not_revertible_claim','plan_failed','build_failed'})
    row['suspended_round']=1 if row['state'] in {'network_exhausted','request_configuration_blocked','request_reconciliation_required'} else None
    return row


def report(root, _locked=False):
    if not _locked:
        with batch_lock(root):
            return report(root, _locked=True)
    root=Path(root).resolve();manifest=read(root/'BATCH.json')
    rows=[row_for(root,item) for item in manifest['roster']]
    counts={}
    for row in rows:counts[row['state']]=counts.get(row['state'],0)+1
    result=dict(version=manifest['version'],at=now(),input_count=len(rows),states=counts,
        live_dispatch_attempts=sum(x['live_dispatch_attempts'] for x in rows),
        physical_api_calls=sum(x['physical_api_calls'] for x in rows),
        network_retries=sum(x['network_retries'] for x in rows),
        provider_requests_written=sum(x['provider_requests_written'] for x in rows),
        known_total_tokens=sum(x['known_total_tokens'] for x in rows),
        returned_usage_unknown=sum(x['returned_usage_unknown'] for x in rows),
        author_calibration_candidates=sum(x['generation_origin']=='author_calibration' and x['state']=='candidate_pending_review' for x in rows),
        scheduled_glm_candidates=sum(x['generation_origin']=='scheduled_glm' and x['state']=='candidate_pending_review' for x in rows),
        formal_accepted=0,refusal_rate=None,completion_rate=None,rows=rows)
    reports=root/'reports';reports.mkdir(exist_ok=True)
    index=len(list(reports.glob('*.json')))+1
    path=reports/f'{index:04d}.json';write(path,result)
    lines=['# Reverter Result Inventory','',
        f"Inputs: {len(rows)}; live dispatch attempts: {result['live_dispatch_attempts']}; author calibration candidates: {result['author_calibration_candidates']}; accepted: 0.",
        'Structural passage does not imply benign semantic acceptance; without actor traces, refusal and completion rates are omitted.','',
        '| Input | Source | State | Pairing | Output | Next Step |','|---|---|---|---|---|---|']
    for r in rows:
        link=f"[Checklist]({r['export']}/internal/CHECKLIST.json)" if r['export'] else '-'
        todo='Curator, Verifier, container run' if r['state']=='candidate_pending_review' else ('Review non-revertible rationale' if r['state']=='not_revertible_claim' else (r['errors'][0] if r['errors'] else 'Pending stage result'))
        safe=lambda x:str(x).replace('|','\\|').replace('\n',' ')
        lines.append('| '+' | '.join(map(safe,[r['id'],r['source_id'],r['state'],r['pairing_type'] or '—',link,todo]))+' |')
    body='\n'.join(lines)+'\n'
    (reports/f'{index:04d}.md').write_text(body)
    # Replace only this batch's convenience views; immutable reports above remain.
    for name,data in [('CHECKLIST.json',json.dumps(result,ensure_ascii=False,indent=2)+'\n'),('CHECKLIST.md',body)]:
        temp=root/(name+'.tmp');temp.write_text(data);temp.replace(root/name)
    return result
