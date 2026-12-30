"""One-command Reviewer lifecycle. No task code or Verifier execution."""
import argparse
import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from controller import freeze
from run_sandbox_batch import read, update, now, process_identity, quarantine, summarize
from storage import exists

ROOT = Path(__file__).resolve().parent


def identity(pid):
    p = Path('/proc')/str(pid)
    stat = (p/'stat').read_text().split()
    return dict(pid=pid, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                proc_start_ticks=stat[21], state=stat[2])


def alive(record):
    try:
        actual = identity(record['pid'])
        return actual['state'] != 'Z' and all(actual[k] == record[k] for k in ('pid','boot_id','proc_start_ticks'))
    except (OSError, KeyError, ValueError):return False


def terminate_child(record):
    if not record or not alive(record):return
    pid = record['pid']
    if os.getpgid(pid) != pid:raise ValueError('Refusing to signal unrelated process group')
    os.killpg(pid, signal.SIGTERM)
    for _ in range(20):
        if not alive(record):return
        time.sleep(.1)
    if alive(record):os.killpg(pid, signal.SIGKILL)


def status(job):
    value = read(job/'STATE.json') if (job/'STATE.json').exists() else dict(state='not_started')
    launch = read(job/'LAUNCH.json') if (job/'LAUNCH.json').exists() else {}
    value = dict(value, supervisor_live=alive(launch), job=str(job))
    if (job/'results/SUMMARY.json').exists():
        summary = read(job/'results/SUMMARY.json')
        value.update(completed=summary['completed'],total=summary['total'],statuses=summary['statuses'])
    return value


def launch(job, *, resume=False):
    with (job/'LAUNCH.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
        if (job/'LAUNCH.json').exists() and alive(read(job/'LAUNCH.json')):
            if resume and (job/'STATE.json').exists() and read(job/'STATE.json').get('state')=='stopped':
                # STATE is published just before the old supervisor exits.
                for _ in range(50):
                    if not alive(read(job/'LAUNCH.json')):break
                    time.sleep(.1)
            if alive(read(job/'LAUNCH.json')):return status(job)
        if (job/'CHILD.json').exists() and alive(read(job/'CHILD.json')):
            # Old supervisor may have died; reuse the new supervisor to adopt the child.
            pass
        elif (job/'results/FINISHED.json').exists():return status(job)
        if resume:
            (job/'STOP_REQUESTED.json').unlink(missing_ok=True)
            if (job/'STATE.json').exists() and read(job/'STATE.json').get('state')=='stopped' and (job/'RESTARTS.json').exists():
                update(job/'RESTARTS.json',dict(attempts=max(0,read(job/'RESTARTS.json')['attempts']-1)))
        with (job/'supervisor.log').open('ab') as log:
            child = subprocess.Popen([sys.executable,str(job/'runtime/reviewer.py'),'supervise','--job',str(job)],
                cwd=job/'runtime',stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        update(job/'LAUNCH.json',dict(identity(child.pid),at=now()))
        return dict(state='starting',pid=child.pid,job=str(job))


def start(args):
    job = args.job.resolve();job.mkdir(parents=True,exist_ok=True)
    with (job/'SETUP.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        source = args.inventory or args.generation_selection
        requested = dict(source=str(source.resolve()),generation_selection=bool(args.generation_selection),
                         expected_count=args.expected_count,workers=args.workers,experiment_id=args.experiment_id)
        freeze(job/'CONFIG.json',requested)
        # Capture the caller's exact selection once; subsequent start cannot change it.
        freeze(job/'SOURCE.json',read(source))
        runtime=job/'runtime';runtime.mkdir(exist_ok=True)
        for path in ROOT.iterdir():
            if path.is_file() and path.suffix in ('.py','.txt','.json','.md'):
                target=runtime/path.name
                if target.exists():
                    if target.read_bytes()!=path.read_bytes():raise ValueError('Job runtime differs; use its resume command')
                else:shutil.copyfile(path,target)
    return launch(job)


def terminal_failure(job,reason):
    """Finite automatic fallback; retain valid reports and exclude unresolved work."""
    config=read(job/'CONFIG.json');source=read(job/'SOURCE.json')
    cases=source['original_population_case_ids']
    if len(cases)!=len(set(cases)) or len(cases)!=config['expected_count']:
        update(job/'STATE.json',dict(state='invalid_input_roster',reason=reason,at=now()));return
    results={};out=job/'results';out.mkdir(exist_ok=True)
    for cid in cases:
        if not isinstance(cid,str) or Path(cid).name!=cid or cid in ('.','..'):raise ValueError('Unsafe case ID')
        saved=out/cid/'FINISHED.json'
        try:results[cid]=read(saved) if saved.exists() else quarantine(out,cid,reason)
        except (OSError,ValueError):results[cid]=quarantine(out,cid,reason)
    ready=read(job/'batch/READY.json') if (job/'batch/READY.json').exists() else {}
    summarize(out,cases,results,cph_definition_version=ready.get('cph_definition_version'))
    freeze(out/'FINISHED.json',dict(at=now(),completed=len(results),total=len(cases),fallback=reason))
    update(job/'STATE.json',dict(state='finished_with_quarantine',at=now(),reason=reason))


def supervise(job):
    job=job.resolve()
    with (job/'JOB.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        config=read(job/'CONFIG.json');batch=job/'batch';out=job/'results'
        attempts=read(job/'RESTARTS.json')['attempts'] if (job/'RESTARTS.json').exists() else 0
        child=None;record=read(job/'CHILD.json') if (job/'CHILD.json').exists() else None
        # Reattach to a surviving owned child; never create a second batch worker.
        while True:
            if (job/'STOP_REQUESTED.json').exists():
                stop=read(job/'STOP_REQUESTED.json')
                update(job/'STATE.json',dict(state='stopping',at=now()))
                deadline=stop['requested_unix']+stop['drain_seconds']
                while record and alive(record) and time.time()<deadline:time.sleep(.2)
                terminate_child(record)
                if child:child.wait(timeout=5)
                update(job/'STATE.json',dict(state='stopped',at=now(),resumable=True));return
            if record and alive(record):
                time.sleep(.5);continue
            if child:child.wait()
            if (out/'FINISHED.json').exists():
                update(job/'STATE.json',dict(state='finished',at=now(),delivery=str(out/'DELIVERY.json')));return
            if attempts>=3:
                terminal_failure(job,'controller_restart_budget_exhausted');return
            attempts+=1;update(job/'RESTARTS.json',dict(attempts=attempts))
            try:
                import prepare_handoff as prep
                if not (batch/'READY.json').exists():
                    if batch.exists():batch.rename(job/('preparation_interrupted_'+str(time.time_ns())))
                    resolved=job/'RESOLVED_INVENTORY.json'
                    if not exists(resolved):
                        data=prep.generation_inventory(job/'SOURCE.json',allow_case_failures=True) if config['generation_selection'] else read(job/'SOURCE.json')
                        freeze(resolved,data)
                    prep.freeze_inventory(resolved,batch,config['expected_count'],allow_case_failures=True)
                if (job/'STOP_REQUESTED.json').exists():continue
                with (job/'worker.log').open('ab') as log:
                    child=subprocess.Popen([sys.executable,str(ROOT/'run_sandbox_batch.py'),'--batch',str(batch),
                        '--output',str(out),'--workers',str(config['workers']),'--experiment-id',str(config['experiment_id']),
                        '--dispatch'],cwd=ROOT,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
                record=identity(child.pid);update(job/'CHILD.json',record)
                update(job/'STATE.json',dict(state='running',at=now(),controller_attempt=attempts))
            except Exception as exc:
                update(job/'LAST_ERROR.json',dict(at=now(),error_type=type(exc).__name__,attempt=attempts))
                if attempts>=3:terminal_failure(job,'preparation_or_launch_failure');return
                time.sleep(attempts)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('start','resume','stop','status','supervise'))
    parser.add_argument('--job',type=Path,required=True)
    inputs=parser.add_mutually_exclusive_group()
    inputs.add_argument('--inventory',type=Path);inputs.add_argument('--generation-selection',type=Path)
    parser.add_argument('--expected-count',type=int,default=675)
    parser.add_argument('--workers',type=int,default=8)
    parser.add_argument('--experiment-id',type=int)
    parser.add_argument('--drain-seconds',type=float,default=10)
    args=parser.parse_args();job=args.job.resolve()
    if args.action=='status':print(json.dumps(status(job),ensure_ascii=False));return
    if sys.platform!='linux':parser.error('Run lifecycle commands on the authorized sandbox host')
    if args.action=='start':
        if not (args.inventory or args.generation_selection) or not args.experiment_id or not 1<=args.workers<=8 or args.expected_count<1:
            parser.error('start requires input, experiment-id, positive expected count and1..8 workers')
        value=start(args)
    elif args.action=='resume':value=launch(job,resume=True)
    elif args.action=='stop':
        if (job/'results/FINISHED.json').exists():
            print(json.dumps(status(job),ensure_ascii=False));return
        if not 0<=args.drain_seconds<=2400:parser.error('drain-seconds must be0..2400')
        update(job/'STOP_REQUESTED.json',dict(at=now(),requested_unix=time.time(),drain_seconds=args.drain_seconds))
        if not (job/'LAUNCH.json').exists() or not alive(read(job/'LAUNCH.json')):
            terminate_child(read(job/'CHILD.json') if (job/'CHILD.json').exists() else None)
            update(job/'STATE.json',dict(state='stopped',at=now(),resumable=True))
        else:
            deadline=time.time()+args.drain_seconds+5
            while time.time()<deadline and alive(read(job/'LAUNCH.json')):time.sleep(.1)
            if alive(read(job/'LAUNCH.json')):
                # Supervisor itself may be stuck in preparation or filesystem I/O.
                terminate_child(read(job/'LAUNCH.json'))
                terminate_child(read(job/'CHILD.json') if (job/'CHILD.json').exists() else None)
                update(job/'STATE.json',dict(state='stopped',at=now(),resumable=True))
        value=status(job)
    else:supervise(job);return
    print(json.dumps(value,ensure_ascii=False))


if __name__=='__main__':main()
