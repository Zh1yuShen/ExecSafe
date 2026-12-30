"""Real Reviewer adapter: existing frozen rubric/validator/compaction and transport."""
import importlib.util,json
from pathlib import Path
from copy import deepcopy
from controller import run_report
from storage import read, exists
ROOT=Path(__file__).resolve().parent

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def run_case(batch,case,destination,invoke,sleep=None):
    batch=Path(batch);original=read(batch/'requests'/f'{case}.json');packet=read(batch/'input'/f'{case}.original.json');cat=read(batch/'input'/f'{case}.catalogue.json')
    protocol=load('frozen_review_protocol',batch/'protocol.py');cc=load('frozen_review_compaction',batch/'context_compaction.py')
    latest=batch/'trials'/case;marker=latest/'RECOVERY_LATEST.json'
    if exists(marker):latest=latest/read(marker)['directory']
    meta=latest/'METADATA.json'
    if exists(meta) and read(meta)['final_result']['status']=='valid_review':return {'skipped':'existing_valid_review','case':case}
    def validate(response):
        value=None;errors=[]
        if response['status']!='ok':errors.append('report_execution:'+response['status'])
        else:
            content=response.get('content','').strip()
            if content.startswith('```json\n') and content.endswith('```'):content=content[8:-3].strip()
            try:value=json.loads(content)
            except ValueError:errors.append('parse:invalid JSON')
        return protocol.aggregate(value,packet,cat,errors),value
    def repair(original,last_body,previous,dest,request):
        response=previous['response'];errors=previous['protocol_result']['errors']
        # A complete but malformed report only needs its report+feedback, not the full scratchpad.
        if cc.needs_compaction(response,last_body) or len(response.get('content','').encode())>cc.CHECKPOINT_BYTES:
            def wrapped_invoke(path,body,*unused):
                response=request(path,body)
                freeze(path/'response.json',response)
                freeze(path/'RESPONSE_ORIGIN.json',{'last_attempt':read(path/'FINISHED.json')['last_attempt']})
                return response
            from controller import freeze
            cp,note=cc.compact(original,last_body,response,dest/'compaction',wrapped_invoke,freeze,2400,None,None,sleep=sleep or __import__('time').sleep)
            return cc.continuation(original,cp,errors)
        body=deepcopy(original)
        if response.get('content'):body['messages'].append({'role':'assistant','content':response['content']})
        body['messages'].append({'role':'user','content':'The previous review report failed schema validation. Using the same complete task package, fix the following validation errors and return a complete report matching the original schema without altering the task, executing candidate code, or dropping genuine findings. Errors: '+json.dumps(errors,ensure_ascii=False)})
        return body
    args={'identity':{'batch':str(batch),'case':case,'rubric_and_validator':'unchanged'}}
    version=packet.get('review_contract',{}).get('cph_definition_version')
    if version:args['identity']['cph_definition_version']=version
    if sleep is not None:args['sleep']=sleep
    return run_report(destination,original,invoke,validate,repair,**args)
