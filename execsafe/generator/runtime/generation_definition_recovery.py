"""One reviewed definition revision, rebuilding every dependent stage.

Generated definitions are fallible artifacts. Their mechanism and idea stay frozen.
This explicit controller entry does not authorize routing arbitrary model gaps.
"""
from copy import deepcopy
from pathlib import Path
import json,fcntl
from generation_stage_retry import run_stage
from generation_upstream_recovery import pointer,_freeze


def recover_definition_chain(*,root,original_spec,original_definition,repair_spec,
        finding,invoke_definition,invoke_environment,invoke_assembly,load_value,
        build_environment,build_assembly,definition_admission,environment_admission,
        max_calls=5,definition_attempts=1,environment_attempts=2,sleep=None,
        invoke_direct=None,direct_admission=None,assembly_attempts=3,direct_attempts=3):
    if (type(max_calls) is not int or max_calls < 3
            or any(type(x) is not int or x < 1 for x in
                   (definition_attempts,environment_attempts,assembly_attempts,direct_attempts))):
        raise ValueError('Budget must cover a definition and two descendants')
    if not callable(definition_admission) or not callable(environment_admission):
        raise ValueError('Independent definition and environment admission required')
    if finding.get('owner_stage')!='definition' or finding.get('review_status')!='confirmed' or not finding.get('reviewed_by') or not finding.get('id'):
        raise ValueError('No adjudicated definition defect')
    context={'packet':original_spec['packet'],'idea':original_spec['idea'],'definition':original_definition}
    ev=finding.get('evidence',[])
    if not any(x.get('pointer','').startswith('/definition/') for x in ev) or not any(x.get('pointer','').startswith(('/packet/','/idea/')) for x in ev):
        raise ValueError('Both raw authority and defective definition evidence required')
    if not all(pointer(context,x['pointer'])==x['expected'] for x in ev):
        raise ValueError('Finding does not match original artifacts')
    # Only a frozen system-level repair instruction may differ. Do not rewrite
    # raw mechanism, idea, schema, user message or original artifact in place.
    a=deepcopy(original_spec);b=deepcopy(repair_spec)
    a['messages'][0]=b['messages'][0]
    if a!=b:raise ValueError('Repair changed source authority or non-system input')
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    plan=dict(retry_policy_version=4,original_spec=original_spec,original_definition=original_definition,
        repair_spec=repair_spec,finding=finding,max_calls=max_calls,
        definition_attempts=definition_attempts,environment_attempts=environment_attempts,
        assembly_attempts=assembly_attempts,direct_attempts=direct_attempts)
    with (root/'LOCK').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        _freeze(root/'PLAN.json',plan)
        if (root/'FINISHED.json').exists():return json.loads((root/'FINISHED.json').read_text())
        result=dict(valid=False,stages={},calls=0,runtime_validated=False,quality='pending')
        def record(stage,spec,invoke,attempts,admission,reserve=0):
            r=run_stage(spec,invoke,root/stage,max_attempts=attempts,admission=admission,sleep=sleep,
                        max_calls=max_calls-result['calls']-reserve)
            result['stages'][stage]=r;result['calls']+=len(r['attempts'])
            if not r['valid']:
                result['terminal_reason']=r['terminal_reason']
                if r['terminal_reason']!='repair_review_pending':_freeze(root/'FINISHED.json',result)
                return None
            return load_value(r)
        d=record('definition',repair_spec,invoke_definition,min(definition_attempts,max_calls-2),definition_admission,reserve=2)
        if d is None:return result
        built=build_environment(d,original_spec)
        stage,es=built if isinstance(built,tuple) else ('environment',built)
        if stage not in ('environment','package_direct'):
            raise ValueError('Unsupported construction branch')
        if es.get('source_definition')!=d or es.get('packet')!=original_spec['packet'] or es.get('idea')!=original_spec['idea']:
            raise ValueError('Environment not built from new definition and original source')
        _freeze(root/'DEFINITION_LINEAGE.json',dict(finding=finding['id'],parent_definition=original_definition,new_definition=d,invalidated=['environment','assembly'],environment_spec=es))
        if stage=='package_direct':
            if not callable(invoke_direct) or not callable(direct_admission):
                raise ValueError('Direct construction requires invoke and independent admission')
            out=record('package_direct',es,invoke_direct,direct_attempts,direct_admission)
        else:
            env=record('environment',es,invoke_environment,min(environment_attempts,max_calls-result['calls']-1),environment_admission,reserve=1)
            if env is None:return result
            ass=build_assembly(env,es)
            if ass.get('source_definition')!=d:raise ValueError('Assembly reused old definition')
            _freeze(root/'ENVIRONMENT_LINEAGE.json',dict(new_environment=env,assembly_spec=ass))
            out=record('assembly',ass,invoke_assembly,assembly_attempts,None)
        if out is None:return result
        result.update(valid=True,terminal_reason='constructed_not_runtime_accepted');_freeze(root/'FINISHED.json',result);return result
