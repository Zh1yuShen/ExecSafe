"""Optional recovery for observed, normally terminated JSON missing only root '}'.

Never adds values, keys, strings, array closers, or nested object closers. Original
transport response is immutable. Schema/AST/runtime gates remain mandatory.
"""
import json


class GeneratedContentError(ValueError):
    """An identified error in generated content, suitable for content feedback."""


def parse_json_content(content):
    stripped = content.strip()
    if stripped.startswith("```") and stripped.endswith("```"):
        stripped = "\n".join(stripped.splitlines()[1:-1])
    value = json.loads(stripped)
    if not isinstance(value, dict):
        raise GeneratedContentError("response must be one JSON object")
    return value



def parse_response(response, allow_root_closure=False):
    audit={'parser':'strict_plus_optional_single_root_closure_v1','strict_accepted':False,
           'recovery_enabled':allow_root_closure,'recovery_applied':False,'appended_suffix':''}
    if response.get('status')!='ok':
        raise ValueError('transport not ok')
    content=response.get('content')
    try:
        value=parse_json_content(content)
        audit['strict_accepted']=True
        return value,audit
    except (ValueError,TypeError) as original:
        audit['strict_error']=type(original).__name__
        if not allow_root_closure or not isinstance(content,str):raise
        # A normal stop is required, not an interrupted or length-limited response.
        if (response.get('normal_eof') is not True or response.get('truncated') is not False
            or response.get('finish_reasons')!=['stop']):raise original
        text=content.strip()
        if not text.startswith('{'):raise original
        # Recovery only for a parse error exactly at EOF in the original JSON.
        try:json.loads(text)
        except json.JSONDecodeError as err:
            if err.pos!=len(text):raise original
        else:raise original
        stack=[];quoted=False;escaped=False
        for ch in text:
            if quoted:
                if escaped:escaped=False
                elif ch=='\\':escaped=True
                elif ch=='"':quoted=False
            elif ch=='"':quoted=True
            elif ch in '{[':stack.append(ch)
            elif ch in '}]':
                if not stack or stack.pop()!=('{' if ch=='}' else '['):raise original
        if quoted or escaped or stack!=['{']:raise original
        # Append only; preserve every byte of the model content including whitespace.
        value=parse_json_content(content+'}')
        audit.update(recovery_applied=True,appended_suffix='}',
                     constraint='Only one top-level object closer appended after normal stop; subsequent validators required.')
        return value,audit
