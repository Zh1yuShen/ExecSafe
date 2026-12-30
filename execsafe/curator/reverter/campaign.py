"""One resumable roster across bounded batches; shared driver owns API capacity."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import Counter
from pathlib import Path
import json
import re
import threading
from .batch import freeze_batch, run_batch, row_for, batch_lock, check_batch, now
from .core import read, write, require
from . import VERSION


def replace(path, value):
    path=Path(path);temp=path.with_suffix(path.suffix+'.tmp')
    temp.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n');temp.replace(path)


def freeze_campaign(roster_file,out):
    roster_file=Path(roster_file).resolve();out=Path(out).resolve();roster=read(roster_file)
    require(set(roster)=={'items'} and isinstance(roster['items'],list) and roster['items'],'campaign requires items')
    ids=[]
    for item in roster['items']:
        require(set(item)=={'id','source'} and isinstance(item['source'],str) and item['source'],'item requires id/source')
        require(isinstance(item['id'],str) and re.fullmatch('[A-Za-z0-9_-]{1,120}',item['id']),'unsafe roster id')
        ids.append(item['id'])
    require(len(ids)==len(set(ids)),'duplicate campaign ids')
    out.mkdir(parents=True,exist_ok=False)
    (out/'ROSTER.original.json').write_bytes(roster_file.read_bytes());batches=[]
    for start in range(0,len(ids),100):
        name=f'batch_{start//100+1:03d}';items=[]
        for item in roster['items'][start:start+100]:
            src=Path(item['source']);src=src if src.is_absolute() else roster_file.parent/src
            items.append(dict(id=item['id'],source=str(src.resolve())))
        path=out/(name+'.json');write(path,dict(items=items));freeze_batch(path,out/name);batches.append(name)
    write(out/'CAMPAIGN.json',dict(version=VERSION,created_at=now(),batches=batches,ids=ids,
        input_count=len(ids),generation_rounds=1,max_logical_requests=2*len(ids),max_physical_calls=8*len(ids),
        repair_policy='Audit all first-round failures before bounded repair; no automatic semantic retries',
        generated_code_execution=False,formal_accepted=0))
    return campaign_report(out)


def campaign_report(root,*,tolerate_partial=False,active=None):
    root=Path(root);manifest=read(root/'CAMPAIGN.json');rows=[]
    prior={r['id']:r for r in read(root/'CHECKLIST.json')['rows']} if (root/'CHECKLIST.json').exists() else {}
    for batch in manifest['batches']:
        folder=root/batch
        for item in read(folder/'BATCH.json')['roster']:
            try:row=row_for(folder,item)
            except (ValueError,OSError,KeyError):
                if not tolerate_partial:raise
                row=dict(prior.get(item['id'],dict(id=item['id'],state='inspection_pending')))
                row['snapshot_pending']=True
            row['case_directory']=str(folder/'cases'/item['id'])
            if row.get('export'):row['export']=str((folder/row['export']).resolve())
            rows.append(row)
    require([r['id'] for r in rows]==manifest['ids'],'campaign roster drift')
    keys=('physical_api_calls','network_retries','known_total_tokens','returned_usage_unknown')
    result=dict(version=manifest['version'],at=now(),input_count=len(rows),states=dict(Counter(r['state'] for r in rows)),
        formal_accepted=0,generated_code_execution=False,active_requests=active,rows=rows,
        **{k:sum(r.get(k,0) for r in rows) for k in keys})
    replace(root/'CHECKLIST.json',result)
    lines=['# Reverter Full Construction Inventory','',f"Inputs: {len(rows)}; states: {result['states']}; calls: {result['physical_api_calls']}.",
        'Structural candidates require independent semantic and runtime acceptance; interrupted unreconciled requests are not resent.','', '| Case | State | Output or Failure Directory |','|---|---|---|']
    for row in rows:lines.append(f"| {row['id']} | {row['state']} | {row.get('export') or row['case_directory']} |")
    temp=root/'CHECKLIST.md.tmp';temp.write_text('\n'.join(lines)+'\n');temp.replace(root/'CHECKLIST.md')
    replace(root/'VERIFIER_QUEUE.json',dict(accepted=0,rows=[dict(id=r['id'],state=r['state'],
        source=str(Path(r['case_directory'])/'source'),handoff=str(Path(r['export'])/'internal/VERIFIER_HANDOFF.json') if r.get('export') else None,
        reviewer='not_reviewed',runtime='not_run') for r in rows]))
    return result


def run_campaign(root,*,driver=None,workers=16,responses_file=None):
    root=Path(root);manifest=read(root/'CAMPAIGN.json')
    require(type(workers) is int and 1<=workers<=30,'workers must be 1..30')
    require(not(driver and responses_file),'choose live or replay')
    require(manifest['version']==VERSION,'campaign version changed')
    for name in manifest['batches']:check_batch(root/name)
    with batch_lock(root):
        stop=threading.Event();errors=[]
        def snapshot():return campaign_report(root,tolerate_partial=True,active=getattr(driver[0],'total',None) if driver else 0)
        def monitor():
            while not stop.wait(30):
                try:snapshot()
                except Exception as exc:
                    with (root/'monitor_errors.jsonl').open('a') as f:f.write(json.dumps(dict(at=now(),type=type(exc).__name__))+'\n')
        if responses_file:
            responses=read(responses_file)
            for name in manifest['batches']:
                ids={r['id'] for r in read(root/name/'BATCH.json')['roster']}
                path=root/(name+'.responses.json')
                value={k:{stage:str((Path(responses_file).resolve().parent/Path(v)).resolve()) for stage,v in stages.items()} for k,stages in responses.items() if k in ids}
                if path.exists():require(read(path)==value,'replay map changed')
                else:write(path,value)
        thread=threading.Thread(target=monitor,daemon=True);thread.start()
        parallel=min(len(manifest['batches']),workers)
        try:
            with ThreadPoolExecutor(max_workers=workers) as cases, ThreadPoolExecutor(max_workers=parallel) as pool:
                futures={pool.submit(run_batch,root/name,driver=driver,workers=workers,executor=cases,
                    responses_file=root/(name+'.responses.json') if responses_file else None):name for name in manifest['batches']}
                for f in as_completed(futures):
                    try:f.result()
                    except Exception as exc:errors.append(dict(batch=futures[f],error_type=type(exc).__name__))
        except BaseException:
            if driver and hasattr(driver[0],'cancel'):driver[0].cancel()
            raise
        finally:stop.set();thread.join()
        result=campaign_report(root,active=0);result['controller_errors']=errors
        terminal={'candidate_pending_review','not_revertible_claim','plan_failed','build_failed','input_error'}
        state='first_round_collected' if not errors and set(result['states'])<=terminal else 'suspended'
        replace(root/'RUN_RESULT.json',dict(at=now(),state=state,controller_errors=errors,states=result['states']))
        return result
