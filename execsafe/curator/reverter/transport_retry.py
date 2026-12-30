"""Physical request retries, independent of the plan/build construction round."""
from copy import deepcopy
from pathlib import Path
from time import sleep
from . import MODEL
from .core import read, write, require

POLICY = dict(network_retries=3, maximum_physical_calls=4, backoff_seconds=[15,30,60],
              counting='one initial wire call plus3 retries; no construction rounds consumed')


def classify(envelope):
    status, http = envelope.get('status'), envelope.get('http_status')
    if status == 'returned_model_mismatch' or any(m != MODEL for m in envelope.get('returned_models', [])):
        return 'configuration'
    if type(http) is int and http >= 400:
        return 'network' if http in {408,425,429,500,502,503,504} else 'configuration'
    if status == 'response_too_large' and not envelope.get('normal_eof'):
        # A local capture limit does not establish the provider's final outcome.
        return 'reconcile'
    if status in {'timeout','network_error','connection_error'}:
        return 'network'
    if status in {'worker_wall_timeout','externally_interrupted_wall_timeout','worker_failed',
                  'controller_cancelled','dispatch_exception','worker_exception'}:
        return 'reconcile'
    # Normal EOF with no final answer/length exhaustion is a model-output failure.
    if status in {'ok','empty_content','truncated','incomplete_stream','protocol_error',
                  'nonstandard_finish','response_parse_error','response_too_large'}:
        return 'generation'
    return 'reconcile'


def execute(out, req, scheduler, api, secret):
    """Called once per prepared logical stage. Never resumes an uncertain wire call."""
    out = Path(out)
    rows = []
    last = None
    category = 'reconcile'
    require(req['network_retry_policy'] == POLICY, 'network retry policy changed')
    for index in range(POLICY['maximum_physical_calls']):
        if index:
            sleep(POLICY['backoff_seconds'][index-1])
        if getattr(scheduler, 'reverter_admission_blocked', False):
            category = 'configuration'
            break
        directory = out if index == 0 else out/'network_attempts'/f'{index+1:04d}'
        if index:
            directory.mkdir(parents=True, exist_ok=False)
            (directory/'REQUEST.json').write_bytes((out/'REQUEST.json').read_bytes())
        require(read(directory/'REQUEST.json') == req, 'physical request drift')
        with scheduler.slot(component='reverter',case_id=req['source']['case_id'],stage=req['stage']) as receipt:
            if getattr(scheduler, 'reverter_admission_blocked', False):
                category = 'configuration'
                break
            require(isinstance(receipt,dict) and set(receipt)=={'scope','job_id','key_alias'} and receipt['scope']=='main_shared_pool', 'shared scheduler receipt required')
            from .stages import re_safe
            require(all(isinstance(v,str) and re_safe(v) and secret not in v for v in receipt.values()),'unsafe scheduler receipt')
            write(directory/'DISPATCH.json',receipt)
            try:
                envelope = api.call_model(directory,'provider',req['model'],deepcopy(req['messages']),secret,**req['options'])
                last = directory/'provider.response.json'
                require(last.is_file() and read(last)==envelope,'missing or inconsistent durable provider response')
            except Exception as exc:
                # Missing durable response is ambiguous, even if a child exited.
                last = directory/'provider.dispatch_failure.json'
                write(last,dict(status='dispatch_exception',error_type=type(exc).__name__,usage=None))
                envelope = read(last)
            category = classify(envelope)
            row = dict(physical_attempt=index+1,directory=str(directory),response=str(last),
                       category=category,status=envelope.get('status'),http_status=envelope.get('http_status'),
                       usage=envelope.get('usage'),receipt=receipt)
            rows.append(row)
            write(directory/'NETWORK_RESULT.json',row)
            if category == 'configuration':
                # Block new admission, but do not cancel other already-running calls.
                scheduler.reverter_admission_blocked = True
        if category != 'network':
            break
    known = sum(r['usage']['total_tokens'] for r in rows if isinstance(r.get('usage'),dict) and type(r['usage'].get('total_tokens')) is int)
    unknown = sum(not isinstance(r.get('usage'),dict) or type(r['usage'].get('total_tokens')) is not int for r in rows)
    report = dict(policy=POLICY,physical_calls=len(rows),network_retries=max(0,len(rows)-1),
                  construction_round=req.get('attempt',1),category=category,
                  first_status=rows[0]['status'] if rows else None,selected_response=str(last) if last else None,
                  known_total_tokens=known,unknown_usage_calls=unknown,attempts=rows)
    write(out/'NETWORK_ATTEMPTS.json',report)
    if last is None:
        # No wire request was sent after another request stopped admission.
        write(out/'RESULT.json',dict(stage=req['stage'],status='request_configuration_blocked',origin='scheduled_glm',
            accepted=False,usage=None,transport_accounting=report,error='new admission stopped by configuration failure',runtime_validated=False))
        return read(out/'RESULT.json')
    from .stages import ingest
    return ingest(out,last,'scheduled_glm')
