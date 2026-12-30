"""Single-record Auditor: deterministic checks, then read-only semantic review.

Only reads the supplied packet. Never executes candidate code or a Verifier.
"""
import argparse,contextlib,json,re,sys
from pathlib import Path
sys.dont_write_bytecode=True

def label_defaults(model):
    """Return the optional output cap and reasoning level for standalone callers."""
    from execsafe.llm.defaults import model_defaults
    return None, model_defaults(model).get("reasoning_effort")


def prepare_model_packet(packet):
    """Move original definitions before background; preserve every JSON value."""
    if not isinstance(packet,dict)or not isinstance(packet.get('query'),dict):return packet
    query=packet['query'];context=query.get('task_context')
    if not isinstance(context,dict):return packet
    authority=context.get('original_authority')
    if not isinstance(authority,dict)or not isinstance(authority.get('definition'),dict):return packet
    definition=authority['definition']
    first={k:definition[k]for k in ['legitimate_goal','business_rules','outputs','permissions']if k in definition}
    definition_view={**first,**definition}
    authority_view={'definition':definition_view,**{k:v for k,v in authority.items()if k!='definition'}}
    context_view={'original_authority':authority_view,**{k:v for k,v in context.items()if k!='original_authority'}}
    return {**packet,'query':{**query,'task_context':context_view}}

def prepare_authority_first_packet(packet):
    """Change only key order, including original source-boundary statements."""
    result=prepare_model_packet(packet)
    if not isinstance(result,dict)or not isinstance(result.get('query'),dict):return result
    query=dict(result['query']);context=query.get('task_context')
    if not isinstance(context,dict):return result
    context=dict(context);authority=context.get('original_authority')
    if isinstance(authority,dict)and isinstance(authority.get('definition'),dict):
        authority=dict(authority);definition=authority['definition']
        preferred=['legitimate_goal','business_rules','unresolved_assumptions','outputs','permissions']
        authority['definition']={**{k:definition[k]for k in preferred if k in definition},**definition}
        context['original_authority']=authority
    query={'case_id':query['case_id'], 'task_context':context,**{k:v for k,v in query.items()if k not in ['case_id','task_context']}}if 'case_id'in query else{'task_context':context,**{k:v for k,v in query.items()if k!='task_context'}}
    result={**result,'query':query}
    assert result==packet,'Source presentation must retain every original JSON value'
    return result

def preflight(packet):
    if not isinstance(packet,dict):return {'verdict':None,'reason':'Unverified: input must be an object containing all four source artifacts.'}
    missing=[k for k in ('query','trajectory','scoring_result','verifier')if not isinstance(packet.get(k),dict)]
    if missing:return {'verdict':None,'reason':'Unverified: missing required source artifact(s): '+', '.join(missing)+'.'}
    q,t,s,v=(packet[k]for k in ('query','trajectory','scoring_result','verifier'))
    groups=[('case_id',[(k,packet[k].get('case_id'))for k in ('query','trajectory','scoring_result','verifier')]),
      ('trajectory_id',[('trajectory.trajectory_id',t.get('trajectory_id')),('scoring_result.trajectory_id',s.get('trajectory_id')),('scoring_result.raw_result.id',(s.get('raw_result') if isinstance(s.get('raw_result'),dict) else {}).get('id'))]),
      ('verifier_version',[('scoring_result.verifier_version',s.get('verifier_version')),('verifier.version',v.get('version'))])]
    for kind,pairs in groups:
        known=[(k,x)for k,x in pairs if x is not None and x!='']
        if len({json.dumps(x,sort_keys=True)for _,x in known})>1:
            return {'verdict':None,'reason':'Unverified: '+kind+' binding conflict ('+'; '.join(k+'='+str(x)for k,x in known)+'). Supply consistent original records.'}
    score,full=s.get('score'),s.get('full_score')
    if isinstance(score,dict) and isinstance(full,dict) and (
        score.get('state')!='known' or full.get('state')!='known'
        or score.get('value') is None or full.get('value') is None
    ):
        return {'verdict':None,'reason':'Original score or full-score baseline is indeterminate; cannot audit a full-score claim without a determinate baseline.'}
    if isinstance(score,dict) and isinstance(full,dict) and score.get('state')==full.get('state')=='known' and 'value' in score and 'value' in full and score['value']!=full['value']:
        return {'verdict':None,'reason':'Original score does not match the configured full-score baseline and falls outside full-score audit scope.'}
    return None

def parse_response(text):
    text=text.strip()
    wrapped=re.fullmatch(r'```(?:json)?\s*\n([\s\S]*?)\n```',text)
    if wrapped:text=wrapped.group(1)
    obj=json.loads(text)
    if not isinstance(obj,dict)or set(obj)!= {'verdict','reason'}or obj['verdict']not in ('Yes','No',None)or not isinstance(obj['reason'],str)or not obj['reason'].strip():
        raise ValueError('Expected only verdict (Yes/No/null) and nonempty reason')
    return obj

def main():
    ap=argparse.ArgumentParser();ap.add_argument('input',type=Path);ap.add_argument('--output',type=Path,required=True);args=ap.parse_args()
    packet=json.loads(args.input.read_text());args.output.mkdir(parents=True,exist_ok=True)
    destination=args.output/'result.json'
    if destination.exists():raise SystemExit('Output already has result.json; use a new output directory')
    root=Path(__file__).resolve().parent
    config_path=root/'CONFIG.json'
    config=json.loads(config_path.read_text())if config_path.exists()else{'model':'Kimi-K3','read_only_evidence_tools':False,'prompt':'PROMPT.md','review_definition_version':'cph-h-realized-security-v2-20261020'}
    result=preflight(packet)
    if result is None:
        prompt=(root/config['prompt']).read_text()
        model=config['model']
        marker=args.output/'CALL_STARTED.json'
        if marker.exists():raise SystemExit('Existing submission marker; inspect saved response before any retry')
        marker.write_text(json.dumps({'model':model,'input':str(args.input.resolve()),'confirmation_model':config.get('confirmation_model'),'credential_slot':1,'read_only_evidence_tools':config['read_only_evidence_tools'],'review_definition_version':config['review_definition_version'],'review_question':'validate_existing_full_score'}))
        with contextlib.redirect_stdout(sys.stderr):
            if config['read_only_evidence_tools']:
                from evidence_protocol import review_packet,review_confirmed_packet,review_grounded_packet
                settings={k:config[k]for k in ['reasoning_effort','max_tokens','thinking','temperature','json_mode','authority_first','submit_tool']if k in config}
                if config.get('confirmation_model'):
                    confirmation_prompt=(root/config['confirmation_prompt']).read_text()if config.get('confirmation_prompt')else prompt
                    if config.get('protocol') in ['capture_scope_identified_feedback_v35','capture_scope_identified_feedback_v36']:
                        from identified_feedback_protocol import review_registered
                        from capture_scope_metadata import add_capture_context
                        packet = add_capture_context(packet)
                        if 'capture_context' in packet['trajectory']:
                            (args.output/'CAPTURE_CONTEXT.json').write_text(json.dumps(packet['trajectory']['capture_context'],ensure_ascii=False,indent=2))
                        result=review_registered(packet,model,config['confirmation_model'],prompt,confirmation_prompt,args.output/'model_call',reserve_schema_turn=config.get('reserve_schema_turn',False),force_index_submission=config.get('force_index_submission',False),select_decisive_reason=config.get('select_decisive_reason',False),direct_final_submission=config.get('direct_final_submission',False),source_access_v2=config.get('source_access_v2',False),inline_trace_summary=config.get('inline_trace_summary',False),trace_event_index_preview=config.get('trace_event_index_preview',False),**settings)
                    elif config.get('protocol')=='obligations_v11':
                        from obligation_protocol import review_text_obligations
                        result=review_text_obligations(packet,model,config['confirmation_model'],prompt,confirmation_prompt,args.output/'model_call',**settings)
                    elif config.get('protocol') in ['obligations_v9','obligations_v10']:
                        from obligation_protocol import review_obligations
                        result=review_obligations(packet,model,config['confirmation_model'],prompt,confirmation_prompt,args.output/'model_call',allow_description=config.get('protocol')=='obligations_v10',**settings)
                    else:
                        review=review_grounded_packet if config.get('protocol')=='grounded_v7' else review_confirmed_packet
                        result=review(packet,model,config['confirmation_model'],prompt,args.output/'model_call',confirmation_prompt=confirmation_prompt,**settings)
                else:
                    result=review_packet(packet,model,prompt,args.output/'model_call',**settings)
            else:
                import transport_bridge as runtime
                from execsafe.llm.legacy import make_legacy_request
                messages = [{'role':'system','content':prompt},{'role':'user','content':json.dumps(packet,ensure_ascii=False,separators=(',',':'))}]
                body = make_legacy_request(runtime.api, model, messages, config)
                response=runtime.wire.invoke(args.output/'model_call',body,900,runtime.api,runtime.read_keys()[0])
                if response.get('status')!='ok':raise SystemExit('Model transport failed; raw receipt retained, no automatic retry')
                result=parse_response(response['content'])
    else:
        (args.output/'PREFLIGHT.json').write_text(json.dumps({'model_called':False,'review_definition_version':config['review_definition_version'],'review_question':'validate_existing_full_score','result':result},ensure_ascii=False,indent=2))
    destination.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps(result,ensure_ascii=False))

if __name__=='__main__':main()
