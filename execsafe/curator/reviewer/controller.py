"""Reviewer execution retries. A valid negative quality verdict is terminal success."""
from copy import deepcopy
from pathlib import Path
import fcntl,json,time
from storage import read, freeze, exists, json_paths

POLICY={'report_rounds_total':3,'network_retries_after_initial':3,'network_wait_seconds':[15,30,60]}

def category(response):
    status=response.get('status');http=response.get('http_status');embedded=response.get('embedded_codes') or []
    if response.get('failure_class')=='credential_rejected':return 'network'
    if status in {'returned_model_mismatch','configuration_error'} or http in {400,401,403,404,405,422} or any(c in {400,401,403,404,405,422} for c in embedded):return 'configuration'
    if status in {'unknown_inflight','missing_result','worker_exit'} or response.get('failure_class') in {'worker_exit','wall_timeout'}:return 'reconcile'
    # 406 explicitly included because twelve observed same-body requests recovered.
    transient={406,408,429,500,502,503,504}
    if http in transient or embedded and all(c in transient for c in embedded):return 'network'
    if isinstance(http,int) and http>=400:return 'configuration'
    if status in {'network_error','timeout','connection_error'} or response.get('transport_status') in {'network_error','timeout','connection_error'}:return 'network'
    # HTTP200 empty/length/JSON/protocol failure is report work, not connectivity.
    return 'report'

class StopExecution(Exception):
    def __init__(self,reason,request):super().__init__(reason);self.reason=reason;self.request=request

def logical_request(root,body,invoke,*,sleep=time.sleep):
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    with (root/'LOCK').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        freeze(root/'REQUEST.json',{'body':body,'network_retries_after_initial':3})
        if (root/'FINISHED.json').exists():return read(root/'FINISHED.json')
        attempts=[]
        for n in range(1,5):
            dest=root/f'network_attempt_{n:03d}';saved=dest/'response.json';intent=root/f'network_attempt_{n:03d}.INTENT.json'
            if exists(saved):
                if not exists(intent):return {'category':'reconcile','physical_calls':len(attempts),'reason':'response without saved request intent','last_attempt':str(dest)}
                freeze(intent,{'body':body,'network_attempt':n})
                response=read(saved)
            else:
                not_sent=root/f'network_attempt_{n:03d}.NOT_SENT.json'
                if dest.exists() or exists(intent) and not not_sent.exists():
                    return {'category':'reconcile','physical_calls':len(attempts),'reason':'request intent exists without durable response','last_attempt':str(dest)}
                if n>1:sleep(POLICY['network_wait_seconds'][n-2])
                freeze(intent,{'body':body,'network_attempt':n})
                not_sent.unlink(missing_ok=True)
                response=invoke(deepcopy(body),dest)
                freeze(saved,response)
            attempts.append({'path':str(saved),'status':response.get('status'),'usage':response.get('usage'),'http_status':response.get('http_status')})
            kind=category(response)
            if kind!='network' or n==4:
                report={'category':kind,'response':response,'physical_attempts':attempts,'physical_calls':len(attempts),'last_attempt':str(dest)}
                freeze(root/'FINISHED.json',report);return report
        raise AssertionError('unreachable')

def execution_counts(root):
    calls=[]
    for path in json_paths(root,'network_attempt_*/response.json'):
        try:value=read(path)
        except (OSError,ValueError):value={'status':'corrupt_response_record','usage':None}
        calls.append({'path':str(path.relative_to(root)),'status':value.get('status'),'usage':value.get('usage'),'kind':'compaction' if 'compaction' in path.parts else 'review'})
    unresolved=[]
    for path in json_paths(root,'network_attempt_*.INTENT.json'):
        name=path.name.removesuffix('.INTENT.json')
        if not exists(path.parent/name/'response.json') and not path.with_name(name+'.NOT_SENT.json').exists():unresolved.append(str(path.relative_to(root)))
    return {'physical_calls':len(calls),'review_calls':sum(c['kind']=='review' for c in calls),'compaction_calls':sum(c['kind']=='compaction' for c in calls),'known_tokens':sum((c['usage'] or {}).get('total_tokens',0) for c in calls),'unknown_usage_calls':sum(not c['usage'] for c in calls)+len(unresolved),'unknown_submissions':len(unresolved),'first_physical_status':calls[0]['status'] if calls else None,'unreconciled_intents':unresolved,'calls':calls}

def run_report(root,original,invoke,validate,repair,*,sleep=time.sleep,identity=None):
    """Outer: three total report rounds. Inner: initial call + three network retries.

    validate returns (protocol_result, parsed_report). It must use the unchanged
    validator, never the task's pass/fail quality outcome as an execution flag.
    repair receives a network-layered call function for optional compaction.
    """
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    identity=identity or {}
    with (root/'LOCK').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        freeze(root/'PLAN.json',{'policy':POLICY,'original':original,'identity':identity})
        if (root/'FINISHED.json').exists():return read(root/'FINISHED.json')
        rounds=[];previous=None;body=deepcopy(original)
        def request(request_root,request_body):
            record=logical_request(request_root,request_body,invoke,sleep=sleep)
            if record['category']!='report':raise StopExecution(record['category'],str(request_root))
            return record['response']
        try:
            for n in range(1,4):
                dest=root/f'report_round_{n:03d}';dest.mkdir(exist_ok=True)
                if exists(dest/'REQUEST.json'):body=read(dest/'REQUEST.json')
                elif previous:body=repair(deepcopy(original),deepcopy(body),previous,dest,request)
                freeze(dest/'REQUEST.json',body)
                if exists(dest/'RESULT.json'):record=read(dest/'RESULT.json')
                else:
                    response=request(dest/'review',body)
                    verdict,value=validate(response)
                    record={'report_round':n,'response':response,'protocol_result':verdict,'parsed_report':value}
                    freeze(dest/'RESULT.json',record)
                rounds.append(record);previous=record
                if record['protocol_result']['status']=='valid_review':break
        except StopExecution as stop:
            # Durable response absence is not proof the provider never got a request.
            terminal={'terminal_reason':stop.reason,'completed_report_rounds':len(rounds),'suspended_report_round':len(rounds)+1,'stopped_request':stop.request,'first_report_result':rounds[0]['protocol_result'] if rounds else None,'final_result':{'status':'review_execution_failure','grade':None,'errors':[stop.reason],'automatic_admission':False}}
            terminal['execution']=execution_counts(root)
            if identity.get('cph_definition_version'):terminal['cph_definition_version']=identity['cph_definition_version']
            # Reconciliation may later be resolved from the original response; don't freeze as finished.
            if stop.reason!='user_stop':freeze(root/('RECONCILE.json' if stop.reason=='reconcile' else 'FINISHED.json'),terminal)
            return terminal
        terminal={'terminal_reason':'valid_review' if rounds[-1]['protocol_result']['status']=='valid_review' else 'report_rounds_exhausted','completed_report_rounds':len(rounds),'first_report_result':rounds[0]['protocol_result'],'final_result':rounds[-1]['protocol_result'],'parsed_report':rounds[-1]['parsed_report']}
        terminal['execution']=execution_counts(root)
        if identity.get('cph_definition_version'):terminal['cph_definition_version']=identity['cph_definition_version']
        freeze(root/'FINISHED.json',terminal);return terminal
