"""Shared frozen single-stage model-call runner; no generated-code execution."""
from concurrent.futures import ThreadPoolExecutor
import os
import multiprocessing
from pathlib import Path
import time

from model_io import read, write, model_call
from model_response_parser import parse_response
from schema_validation import check_schema
from pilot_v2 import run_generator as api


def one(out, call, plan, secret, check):
    d = out / 'trials' / call['id']
    result = {k: call[k] for k in ('id', 'pair', 'source_id', 'arm')}
    result.update(valid=False, runtime_validated=False, accepted_task=False)
    try:
        check(out)
        print(api.now(), call['id'], plan['stage'], 'started', flush=True)
        response = model_call(d, plan['stage'], call['messages'], secret, plan['options'])
        result['transport_status'] = response['status']
        value, audit = parse_response(response, False)
        write(d / (plan['stage'] + '.parsed.json'), value)
        errors = check_schema(value, call['schema'])
        result.update(valid=not errors, errors=errors, parse_audit=audit)
    except Exception as exc:
        result['errors'] = [type(exc).__name__ + ': ' + str(exc).replace(secret, '[REDACTED_CREDENTIAL]')]
    write(d / 'RESULT.json', result)
    print(api.now(), call['id'], plan['stage'], 'terminal', result['valid'], flush=True)
    return result


def run(out, check):
    plan = check(out)
    if (out / 'STARTED.json').exists() or list(out.rglob('*.request.json')):
        raise ValueError('Existing attempt; never restart/backfill')
    if not 1 <= plan['workers'] <= 8 or plan['retries'] != 0:
        raise ValueError('This runner requires a frozen zero-retry batch within shared8capacity')
    secret = api.load_secret()
    api.MAX_RESPONSE_BYTES = plan['response_cap']
    write(out / 'STARTED.json', {'at': api.now(), 'pid': os.getpid()})
    with ThreadPoolExecutor(max_workers=plan['workers']) as pool:
        rows = list(pool.map(lambda c: one(out, c, plan, secret, check), plan['calls']))
    write(out / 'FINISHED.json', {'at': api.now(), 'rows': rows, 'main_review_pending': True,
                                'adopted': False, 'downstream_launched': False})


def run_process_batch(out, check, worker, api):
    plan=check(out)
    if (out/'STARTED.json').exists() or list(out.rglob('*.request.json')):raise ValueError('Never restart frozen attempts')
    secret = os.environ.get('EXECSAFE_OPENAI_API_KEY', '').strip() or (Path(os.environ.get('EXECSAFE_KEY_DIR', str(Path.home()/'.config/execsafe/keys')))/'key_02').read_text().strip()
    if not secret:raise ValueError('Missing authorized key02')
    write(out/'STARTED.json',dict(at=api.now(),pid=os.getpid(),key_alias='key_02'))
    context=multiprocessing.get_context('spawn');pending=plan['calls'][:];active={}
    while pending or active:
        while pending and len(active)<plan['workers']:
            call=pending.pop(0);proc=context.Process(target=worker,args=(out,call,plan,secret));proc.start()
            active[call['id']]=(proc,time.monotonic(),call)
        for ident,(proc,started,call) in list(active.items()):
            expired=proc.is_alive() and time.monotonic()-started>plan['wall_timeout_seconds']
            if expired:proc.terminate();proc.join(3)
            if expired and proc.is_alive():proc.kill();proc.join()
            if proc.is_alive():continue
            proc.join();folder=out/'trials'/ident
            if not (folder/'RESULT.json').exists():
                write(folder/'RESULT.json',dict(id=ident,pair=call['pair'],source_id=call['source_id'],arm=call['arm'],valid=False,
                    errors=['wall_timeout' if expired else 'worker_exit'],exit_code=proc.exitcode,usage=None))
            if not (folder/'INTERNAL_CHECK.json').exists():
                write(folder/'INTERNAL_CHECK.json',dict(valid=False,errors=['worker_incomplete'],semantic_review='not_reviewed'))
            del active[ident]
        if active:time.sleep(1)
    rows=[dict(id=c['id'],arm=c['arm'],source_id=c['source_id'],**read(out/'trials'/c['id']/'INTERNAL_CHECK.json')) for c in plan['calls']]
    write(out/'FINISHED.json',dict(at=api.now(),rows=rows,adopted=False,full_main_review_pending=True,downstream_launched=False))
