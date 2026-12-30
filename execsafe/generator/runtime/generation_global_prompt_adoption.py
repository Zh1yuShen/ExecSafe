"""Apply independently reviewed global prompt decisions to matching requests.

No domain/case routing, no model calls, no supplied-code execution. The caller
must independently verify adoption evidence before using this pure transform.
"""
from copy import deepcopy


def apply_global_prompt(spec, edits, *, require_all=False):
    if not isinstance(edits,dict) or not edits:
        raise ValueError('Missing adopted global changes')
    result=deepcopy(spec);messages=result.get('messages',[])
    if not messages or messages[0].get('role')!='system':
        raise ValueError('Missing unambiguous system contract')
    text=messages[0]['content'];audit={}
    for name,changes in edits.items():
        if isinstance(changes,dict):
            if (set(changes) != {'decision','reason'}
                or changes['decision'] != 'retain_baseline'
                or not isinstance(changes['reason'],str) or not changes['reason'].strip()):
                raise ValueError('Invalid retained global baseline decision')
            audit[name]=['retained_baseline']
            continue
        if not changes:raise ValueError('Empty global patch')
        states=[]
        for before,after in changes:
            if not before or not after or before==after:raise ValueError('Invalid global patch')
            old_count,new_count=text.count(before),text.count(after)
            if old_count==1 and new_count==0:
                text=text.replace(before,after,1);states.append('applied')
            elif old_count==0 and new_count==1:states.append('already_applied')
            elif old_count==0 and new_count==0:states.append('not_applicable')
            else:raise ValueError('Ambiguous global contract block: '+name)
        if 'not_applicable' in states and (require_all or set(states)!={'not_applicable'}):
            raise ValueError('Incomplete global contract block: '+name)
        audit[name]=states
    messages[0]['content']=text
    return result,audit
