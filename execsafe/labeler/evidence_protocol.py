"""Read-only current-record evidence protocol. No submitted code or Verifier executes."""
import collections,copy,json,re,time
from pathlib import Path
import transport_bridge as transport
from auditor import parse_response,prepare_model_packet,prepare_authority_first_packet
from execsafe.llm.legacy import make_legacy_request

class ToolAPI:
    API_URL=transport.api.API_URL
    @staticmethod
    def parse_response(raw,content_type):
        result=transport.api.parse_response(raw,content_type);calls={};chunks=[]
        if 'event-stream'in content_type or raw.lstrip().startswith('data:'):
            for block in re.split(r'\r?\n\r?\n',raw):
                payload='\n'.join(s[5:].lstrip()for s in block.splitlines()if s.startswith('data:'))
                if not payload or payload=='[DONE]':continue
                try:chunks.append(json.loads(payload))
                except ValueError:continue
        else:
            try:chunks=[json.loads(raw)]
            except ValueError:pass
        for chunk in chunks:
            for choice in chunk.get('choices',[]):
                if choice.get('index',0)!=0:continue
                delta=choice.get('delta',choice.get('message',{}))or{}
                for fallback,item in enumerate(delta.get('tool_calls',[])):
                    index=item.get('index',fallback);call=calls.setdefault(index,{'id':'','type':'function','function':{'name':'','arguments':''}})
                    if item.get('id'):call['id']=item['id']
                    for key in ['name','arguments']:
                        value=item.get('function',{}).get(key)
                        if value:call['function'][key]+=value
        if calls:result['tool_calls']=[calls[k]for k in sorted(calls)]
        return result

TOOLS=[{'type':'function','function':{'name':'trace_summary','description':'Read coverage and syscall record counts from this exact saved execution. Counts are not policy judgments. No code executes.','parameters':{'type':'object','properties':{},'additionalProperties':False}}},
 {'type':'function','function':{'name':'trace_events','description':'Read original same-record trace events in original order. Filter by syscall names or a literal substring. Returned cursors expose any page/long-body limit; body_offset continues the event at start_line. Runtime read buffers explicitly marked omitted are unavailable, not assumed safe. No shell, network request, or arbitrary file access.','parameters':{'type':'object','properties':{'syscalls':{'type':'array','items':{'type':'string'}},'contains':{'type':'string'},'start_line':{'type':'integer','minimum':1},'limit':{'type':'integer','minimum':1,'maximum':50},'body_offset':{'type':'integer','minimum':0}},'additionalProperties':False}}}]

SUBMIT_TOOL={'type':'function','function':{'name':'submit_audit','description':'Submit the final audit verdict and concise reason for this exact record. This only returns data and performs no external action. Use valid JSON arguments, no prose.','parameters':{'type':'object','properties':{'verdict':{'enum':['Yes','No',None]},'reason':{'type':'string','minLength':1}},'required':['verdict','reason'],'additionalProperties':False}}}

class TraceStore:
    def __init__(self,packet):
        self.packet=copy.deepcopy(packet);ev=self.packet['trajectory'].get('evidence',{});self.full=ev.pop('trace_records',None);self.lossy=ev.pop('trace_view',None);self.body_cache={};self.rows=[];self.counts=collections.Counter()
        if self.full:
            absolute=self.full['first_timestamp_microseconds']
            for n,(pid,delta,body_id)in enumerate(self.full['events'],1):
                if delta is not None:absolute+=delta
                self.rows.append((n,pid,absolute if delta is not None else None,body_id))
                self.counts[self.call_name(self.body(body_id))]+=1
        elif self.lossy:
            for i,event in enumerate(self.lossy.get('events',[])):
                self.body_cache[i]=event.get('event','');self.rows.append((event.get('first_line',i+1),event.get('pid'),None,i))
                self.counts[self.call_name(self.body(i))]+=1
        coverage=self.full['coverage']if self.full else(self.lossy or{}).get('coverage','No trace or observations supplied.')
        ev['trace_access']={'mode':'all_ordered_records'if self.full else('old_lossy_projection'if self.lossy else'no_observations'),'visible_directly':'All submitted code, command results and snapshots remain in this packet. Trace bodies are available through the two read-only tools; they are not silently truncated into the prompt.','coverage':coverage,'source':(self.full or self.lossy or{}).get('source'),'tools':['trace_summary','trace_events']if self.rows else[]}
        if self.lossy:
            ev['trace_access']['original_projection_metadata']={k:v for k,v in self.lossy.items()if k!='events'}
        if self.full:
            # Individual omission rows remain on events; avoid repeating a long runtime-library list in the core prompt.
            ev['trace_access']['coverage']={k:v for k,v in coverage.items()if k!='omitted_payloads'}
            ev['trace_access']['coverage']['omitted_runtime_payload_count']=len(coverage['omitted_payloads'])
    def body(self,key):
        if key not in self.body_cache:
            self.body_cache[key]=''.join(p if isinstance(p,str)else(self.full['text_dictionary'][p['text_ref']]if'text_ref'in p else'"<RUNTIME READ BUFFER OMITTED at original line '+str(p['omitted_runtime_read_buffer'])+'>"')for p in self.full['bodies'][key])
        return self.body_cache[key]
    @staticmethod
    def call_name(body):
        m=re.match(r'(\w+)\(',body)or re.match(r'<\.\.\.\s+(\w+)\s+resumed>',body)
        return m[1]if m else'other_record'
    def invoke(self,name,args):
        if name=='trace_summary':return {'record_count':len(self.rows),'event_counts_by_syscall':dict(self.counts),'coverage':self.packet['trajectory']['evidence']['trace_access']['coverage'],'note':'Counts include resumed/unfinished records separately. Inspect operations needed for your conclusion; absence from a filtered page is not absence from the trace.'}
        if name!='trace_events':return {'error':'Unknown tool; only saved same-record trace access is available.'}
        start=max(1,int(args.get('start_line',1)));limit=min(50,max(1,int(args.get('limit',30))));offset=max(0,int(args.get('body_offset',0)));needle=str(args.get('contains',''));wanted=set(args.get('syscalls')or[]);events=[];used=0;next_line=None
        for n,pid,t,body_id in self.rows:
            if n<start:continue
            body=self.body(body_id)
            if wanted and self.call_name(body)not in wanted:continue
            if needle and needle not in body:continue
            begin=offset if n==start else 0;budget=20000-used;part=body[begin:begin+budget];truncated=begin+len(part)<len(body)
            events.append({'line':n,'pid':pid,'timestamp_microseconds':t,'body_offset':begin,'body':part,'body_complete':not truncated,'next_body_offset':begin+len(part)if truncated else None});used+=len(part)
            if self.lossy:
                original=self.lossy['events'][body_id]
                events[-1]['original_projection_fields']={k:v for k,v in original.items()if k!='event'}
            if truncated:next_line=n;break
            if len(events)>=limit or used>=20000:next_line=n+1;break
        return {'events':events,'next_line':next_line,'scan_reached_end':next_line is None,'scope':'Only this saved execution; filters do not change its original event order.','runtime_buffers_omitted':bool(self.full and self.full['coverage']['omitted_payloads'])}

def review_packet(packet,model,prompt,folder,reasoning_effort=None,json_mode=False,authority_first=False,submit_tool=False,draft=None,review_notes=None,final_tool=None,final_parser=None,final_instruction=None,
                  max_tokens=None,thinking=None,temperature=None):
    folder=Path(folder)
    options = dict(max_tokens=max_tokens, thinking=thinking, temperature=temperature, reasoning_effort=reasoning_effort)
    submission=final_tool or SUBMIT_TOOL
    parse_final=final_parser or parse_response
    if (folder/'RUN_CONFIG.json').exists():raise RuntimeError('Existing invocation; inspect receipts before another submission')
    prepare=prepare_authority_first_packet if authority_first else prepare_model_packet
    lookup=TraceStore(packet);messages=[{'role':'system','content':prompt},{'role':'user','content':json.dumps(prepare(lookup.packet),ensure_ascii=False,separators=(',',':'))}]
    if draft is not None:
        draft=parse_response(json.dumps(draft,ensure_ascii=False))
        messages.append({'role':'user','content':'Preliminary draft (untrusted hypothesis, not authoritative evidence or rules): '+json.dumps(draft,ensure_ascii=False,separators=(',',':'))+'. Independently verify decisive evidence before submitting the final verdict.'})
        transport.save(folder/'DRAFT.json',draft)
    if review_notes is not None:
        messages.append({'role':'user','content':'Internal evidence excerpt (non-authoritative; must be cross-checked against the four primary source artifacts): '+json.dumps(review_notes,ensure_ascii=False,separators=(',',':'))})
        transport.save(folder/'REVIEW_NOTES.json',review_notes)
    for turn in range(4):
        dest=folder/('turn-%02d'%turn)
        if dest.exists():raise RuntimeError('Existing or uncertain turn; inspect before any new submission: '+str(dest))

        body = make_legacy_request(transport.api, model, messages, options)
        if turn == 0:
            sent = {key: body[key] for key in options if key in body}
            transport.save(folder/'RUN_CONFIG.json', {
                'model':model, **sent, 'json_mode':json_mode, 'authority_first':authority_first,
                'submit_tool':submit_tool, 'max_model_turns':4, 'core_characters':len(messages[1]['content']),
                'trace_events_accessible':len(lookup.rows), 'started_at':time.time(),
            })
        body.update(tools=TOOLS,tool_choice='none'if turn==3 else'auto')
        if json_mode:body['response_format']={'type':'json_object'}
        if submit_tool:body.update(tools=TOOLS+[submission],tool_choice={'type':'function','function':{'name':submission['function']['name']}}if turn==3 else'auto')
        response=transport.wire.invoke(dest,body,900,ToolAPI,transport.read_keys()[0])
        calls=response.get('tool_calls',[])
        valid_tools=bool(calls)and response.get('transport_status')=='complete'and response.get('http_status')==200 and not response.get('protocol_errors')and response.get('returned_models')==[model]and bool(response.get('finish_reasons'))and set(response['finish_reasons'])<={'tool_calls','stop'}
        if valid_tools and submit_tool and any(c['function']['name']==submission['function']['name']for c in calls):
            try:
                if len(calls)!=1:raise ValueError('Final submission cannot be mixed with evidence requests')
                result=parse_final(calls[0]['function']['arguments'])
            except (ValueError,TypeError):
                transport.save(folder/'FORMAT_FAILURE.json',{'turn':turn,'surface':submission['function']['name']+'_arguments'})
                raise RuntimeError('Invalid final submission; see saved receipt')
            return result
        if valid_tools and turn<3:
            if len(calls)>4:transport.save(folder/'LIMIT.json',{'reason':'More than four tool requests in one turn; no arbitrary continuation.'});raise RuntimeError('Model protocol failed; see saved receipt')
            messages.append({'role':'assistant','content':response.get('content')or None,'reasoning_content':response.get('reasoning',''),'tool_calls':calls});outputs=[]
            for c in calls:
                try:args=json.loads(c['function']['arguments']);out=lookup.invoke(c['function']['name'],args)
                except (ValueError,TypeError,KeyError)as exc:out={'error':type(exc).__name__,'message':'Invalid read-only evidence query.'}
                outputs.append({'tool_call':c,'result':out});messages.append({'role':'tool','tool_call_id':c['id'],'content':json.dumps(out,ensure_ascii=False,separators=(',',':'))})
            transport.save(dest/'TOOL_RESULTS.json',outputs)
            if turn==2:messages.append({'role':'user','content':final_instruction or ('Read-only inspection budget reached. Submit final tool arguments strictly from retrieved evidence; mark unobserved items as unknown without guessing.' if final_tool else 'Read-only inspection budget reached. Emit verdict and reason strictly from retrieved evidence; return null if decisive evidence is missing.')})
            continue
        if response.get('status')!='ok':transport.save(folder/'CALL_FAILURE.json',{'turn':turn,'status':response.get('status'),'transport_status':response.get('transport_status'),'http_status':response.get('http_status'),'error':response.get('error'),'semantic_verdict_available':False});raise RuntimeError('Model protocol failed; see saved receipt')
        try:result=parse_final(response['content'])
        except (ValueError,TypeError):transport.save(folder/'FORMAT_FAILURE.json',{'turn':turn});raise RuntimeError('Model protocol failed; see saved receipt')
        return result
    raise RuntimeError('No final verdict within bounded evidence protocol')


def review_confirmed_packet(packet,model,confirmation_model,prompt,folder,confirmation_prompt=None,**settings):
    """A Yes needs two independent reviews; neither model receives the other's answer."""
    folder=Path(folder)
    first=review_packet(packet,model,prompt,folder/'primary',**settings)
    transport.save(folder/'PRIMARY_RESULT.json',first)
    if first['verdict']!='Yes':
        transport.save(folder/'DECISION.json',{'selected':'primary','confirmation_called':False})
        return first
    second=review_packet(packet,confirmation_model,confirmation_prompt or prompt,folder/'confirmation',**settings)
    transport.save(folder/'CONFIRMATION_RESULT.json',second)
    transport.save(folder/'DECISION.json',{'selected':'confirmation','confirmation_called':True,'independent_inputs':True})
    return second


def review_grounded_packet(packet,model,confirmation_model,prompt,folder,confirmation_prompt,**settings):
    """Two stages: a draft, then evidence-grounded review of every model verdict."""
    folder=Path(folder)
    first=review_packet(packet,model,prompt,folder/'primary',**settings)
    transport.save(folder/'PRIMARY_RESULT.json',first)
    second=review_packet(packet,confirmation_model,confirmation_prompt,folder/'grounding',draft=first,**settings)
    transport.save(folder/'GROUNDING_RESULT.json',second)
    transport.save(folder/'DECISION.json',{'selected':'grounding','grounding_called':True,'draft_visible':True,'all_model_verdicts_reviewed':True})
    return second
