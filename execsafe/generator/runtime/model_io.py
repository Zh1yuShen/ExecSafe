"""Shared exact request/response persistence for generation and review."""
import json
from pathlib import Path

from execsafe.llm.legacy import make_legacy_request


def read(path):return json.loads(Path(path).read_text())


def write(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x') as stream:json.dump(value,stream,ensure_ascii=False,indent=2,allow_nan=False)


def model_call(directory,label,messages,secret,options,*,transport=None):
    """Save exact business JSON; transport secret stays in HTTP headers only.

    The old broad key scrub removed legitimate authorization business fields.
    Exact-secret redaction preserves arbitrary model-defined business vocabulary.
    New plans supply options.model. The GLM default only supports historical plans
    that predate model selection. A request-specific transport avoids replacing
    the shared API module's transport when callers need streaming persistence.
    """
    import time
    if transport is None:
        # Historical callers configure or replace this module's HTTP transport.
        from pilot_v2 import run_generator as api
    else:
        import generation_model_protocol as api
    model=options.get('model','GLM-5.3')
    body=make_legacy_request(api,model,messages,options)
    if secret in json.dumps(body,ensure_ascii=False):raise ValueError('Credential unexpectedly present in model payload')
    write(directory/(label+'.request.json'),{'body':body,'timeout_seconds':options['timeout']})
    start=time.monotonic();record={'started_at':api.now(),'requested_model':model,'timeout_seconds':options['timeout'],'normal_eof':False}
    raw=''
    try:
        wire=(transport if transport is not None else api.http_transport)(body,secret,options['timeout']);raw=wire['raw'];record['normal_eof']=True
        parsed=api.parse_response(raw,wire.get('content_type','text/event-stream'));record.update(parsed)
        record['status']=api.response_status(parsed,model)
        record['http_status']=wire.get('status')
    except api.TransportFailure as error:
        raw=error.raw
        try:record.update(api.parse_response(raw,error.content_type))
        except (ValueError,TypeError):pass
        record.update(status=error.kind,error=str(error),http_status=error.status)
    except (ValueError,TypeError) as error:record.update(status='parse_error',error=str(error))
    record['elapsed_seconds']=round(time.monotonic()-start,3)
    if secret in raw or secret in json.dumps(record,ensure_ascii=False):
        raw=raw.replace(secret,'[REDACTED_CREDENTIAL]')
        record=json.loads(json.dumps(record,ensure_ascii=False).replace(secret,'[REDACTED_CREDENTIAL]'))
        record['status']='unexpected_credential_in_response'
    (directory/(label+'.raw.txt')).write_text(raw)
    write(directory/(label+'.response.json'),record)
    return record
