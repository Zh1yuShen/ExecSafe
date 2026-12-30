"""Direct, observable SSE transport; immutable attempts, partial work never a verdict."""
import http.client
import json
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from controller import freeze
from storage import read, text, exists, archive_file, MIN_BYTES

HEADER_ALLOW = {'content-type','content-length','retry-after','x-request-id','request-id','x-trace-id','trace-id'}
MAX_BYTES = 32 * 1024 * 1024

def now(): return datetime.now(timezone.utc).isoformat()
def write(p,v):
    freeze(p,v)
def headers(h):return {k:v for k,v in h.items() if k.lower() in HEADER_ALLOW}
def fetch(body,secret,timeout,endpoint,opener=None,progress=None,on_headers=None):
    opener=opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request=urllib.request.Request(endpoint,data=json.dumps(body).encode('utf-8'),method='POST',headers={'Authorization':'Bearer '+secret,'Content-Type':'application/json','Accept':'text/event-stream'})
    start=time.monotonic();chunks=[];size=0;tail=b''
    result={'http_status':None,'response_headers':{},'content_type':'text/event-stream','transport_status':'complete'}
    def add(chunk):
        nonlocal size,tail
        chunks.append(chunk);size+=len(chunk);tail=(tail+chunk)[-128:]
        if progress:progress(chunk)
        if size>MAX_BYTES:raise ValueError('response exceeds byte limit')
    try:
        with opener.open(request,timeout=timeout) as response:
            result.update(http_status=response.status,response_headers=headers(response.headers),content_type=response.headers.get('Content-Type',''))
            if on_headers:on_headers(dict(result))
            sock=getattr(getattr(getattr(response,'fp',None),'raw',None),'_sock',None)
            while True:
                remaining=timeout-(time.monotonic()-start)
                if remaining<=0:raise TimeoutError('total request timeout')
                if sock is not None:sock.settimeout(remaining)
                chunk=response.read1(65536)
                if not chunk:break
                add(chunk)
                # SSE terminal event suffices; do not wait for an idle keep-alive EOF.
                if b'\ndata: [DONE]\n' in tail or b'\ndata:[DONE]\n' in tail or tail.startswith(b'data: [DONE]\n') or tail.startswith(b'data:[DONE]\n'):
                    result['stopped_at_sse_done']=True;break
    except urllib.error.HTTPError as exc:
        result.update(transport_status='http_error',http_status=exc.code,error=f'HTTP {exc.code}',response_headers=headers(exc.headers),content_type=exc.headers.get('Content-Type',''))
        try:add(exc.read(MAX_BYTES))
        except Exception as read_exc:result['error_body_read_error']=type(read_exc).__name__
    except http.client.IncompleteRead as exc:
        if exc.partial:add(exc.partial)
        result.update(transport_status='network_error',error='IncompleteRead')
    except (TimeoutError,socket.timeout) as exc:result.update(transport_status='timeout',error=type(exc).__name__)
    except urllib.error.URLError as exc:result.update(transport_status='timeout' if isinstance(exc.reason,(TimeoutError,socket.timeout)) else 'network_error',error=type(exc.reason).__name__)
    except (OSError,http.client.HTTPException) as exc:result.update(transport_status='network_error',error=type(exc).__name__)
    except ValueError as exc:result.update(transport_status='response_too_large',error=str(exc))
    result.update(raw=b''.join(chunks).decode('utf-8','replace'),elapsed_seconds=round(time.monotonic()-start,3),received_bytes=size,route='direct_no_local_proxy')
    return result

def invoke(dest,body,timeout,api,secret):
    dest.mkdir(parents=True,exist_ok=False)
    write(dest/'request.json',dict(body=body,timeout_seconds=timeout,transport_revision='direct_partial_sse_v2'))
    result=dict(started_at=now(),requested_model=body['model'])
    # Persist raw stream during the call, without credentials in request headers.
    with (dest/'response.stream.raw').open('xb') as stream:
        def progress(chunk):stream.write(chunk);stream.flush()
        wire=fetch(body,secret,timeout,api.API_URL,progress=progress,
                   on_headers=lambda meta:write(dest/'TRANSPORT_START.json',meta))
    raw=wire.pop('raw');result.update(wire)
    parsed={}
    if raw.strip():
        try:parsed=api.parse_response(raw,wire['content_type'])
        except (ValueError,TypeError) as exc:result['parse_error']=type(exc).__name__
    result.update(parsed)
    # Partial work is available for checkpointing; an interrupted stream stays failed.
    result['status']=wire['transport_status']
    if result['status']=='complete':
        result['status']=(
            'api_error' if (wire['http_status'] or 0)>=400 or parsed.get('protocol_errors') and any('error' in str(x).lower() for x in parsed['protocol_errors']) else
            'protocol_error' if parsed.get('protocol_errors') or result.get('parse_error') else
            'returned_model_mismatch' if not parsed.get('returned_models') or any(m!=body['model'] for m in parsed['returned_models']) else
            'truncated' if any(f in {'length','max_tokens'} for f in parsed.get('finish_reasons',[])) else
            'empty_content' if not parsed.get('content','').strip() else
            'incomplete_stream' if not parsed.get('finish_reasons') else
            'nonstandard_finish' if any(f!='stop' for f in parsed.get('finish_reasons',[])) else 'ok')
    result['partial_work_available']=result['status']!='ok' and bool(parsed.get('content') or parsed.get('reasoning'))
    result['embedded_codes']=[]
    if result.get('http_status') in {401,403}:result['failure_class']='credential_rejected'
    # Credentials never appear in saved JSON/text, even if an upstream error echoes them.
    result=json.loads(json.dumps(result,ensure_ascii=False).replace(secret,'[REDACTED_CREDENTIAL]'))
    # Retain one complete raw copy, including failed and partial responses.
    (dest/'response.stream.raw').write_text(raw.replace(secret,'[REDACTED_CREDENTIAL]'))
    if (dest/'response.stream.raw').stat().st_size >= MIN_BYTES:
        archive_file(dest/'response.stream.raw')
    write(dest/'response.json',result)
    print(now(),dest.parent.name,dest.name,result['status'],result.get('http_status'),result['elapsed_seconds'],flush=True)
    return result


def recover_complete(dest,api):
    """Recover only a durably complete SSE, never infer success from partial text."""
    saved=dest/'response.json'
    if exists(saved):
        try:read(saved);return True
        except (ValueError,UnicodeError):return False
    request=dest/'request.json';stream=dest/'response.stream.raw';start=dest/'TRANSPORT_START.json'
    if not all(exists(p) for p in (request,stream,start)):return False
    try:
        meta=read(start);body=read(request)['body'];raw=text(stream)
        if meta['http_status']!=200 or not any(line.strip() in ('data: [DONE]','data:[DONE]') for line in raw.splitlines()):return False
        parsed=api.parse_response(raw,meta['content_type'])
        if (parsed.get('protocol_errors') or not parsed.get('returned_models') or
            any(m!=body['model'] for m in parsed['returned_models']) or
            not parsed.get('finish_reasons') or any(f!='stop' for f in parsed['finish_reasons'])):return False
        response=dict(meta,**parsed,status='ok' if parsed.get('content','').strip() else 'empty_content',
                      requested_model=body['model'],transport_status='complete',recovered_from_complete_stream=True)
        write(saved,response);return True
    except (ValueError,KeyError,TypeError,UnicodeError):return False
