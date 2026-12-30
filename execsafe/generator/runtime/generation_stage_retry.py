"""Typed stage retry policy. Preserve original authority; never silently accept."""
from copy import deepcopy
import json
from generation_retry_layers import classify, freeze

def category(result):
    # Keep legacy result labels at this API, but use the same evidence-based
    # transport classification as the two-layer controller. An empty body or
    # failed parser is not evidence of a failed network request.
    return {'success': 'construction', 'generation': 'construction',
            'network': 'transient_transport', 'configuration': 'configuration_stop',
            'reconcile': 'reconcile_stop'}[classify(result)]


def generation_feedback(result, previous_content, attempt, max_attempts, *, spec=None):
    """Carry explicit output-exhaustion evidence through content retry feedback.

    Empty text and token counts alone do not establish exhaustion. This adds
    diagnostics only; routing, budgets, authority and acceptance stay unchanged.
    """
    feedback = {'completed_stage_attempt': attempt,
                'stage_attempt_limit': max_attempts,
                'errors': result.get('errors', [])}
    submitted = {}
    if previous_content.strip():
        # Read metadata in the stage's original transport. File blocks remain
        # inert text; diagnostics neither validate nor rewrite an artifact.
        parse_content = previous_content.strip()
        if parse_content.startswith('<<<MANIFEST>>>\n'):
            manifest = parse_content[len('<<<MANIFEST>>>\n'):].partition('\n<<<END_MANIFEST>>>')
            if manifest[1]:
                parse_content = manifest[0]
        if parse_content.startswith('```json\n') and parse_content.endswith('\n```'):
            parse_content = parse_content[len('```json\n'):-len('\n```')]
        try:
            submitted = json.loads(parse_content)
        except json.JSONDecodeError as exc:
            if any(isinstance(e, str) and e.startswith('JSONDecodeError:') for e in feedback['errors']):
                feedback['response_format_diagnostics'] = {
                    'message': exc.msg, 'character': exc.pos,
                    'line': exc.lineno, 'column': exc.colno,
                    'returned_characters': len(previous_content),
                    'ending': previous_content[-800:],
                    'required_correction': 'The returned JSON is invalid at the reported position. Rebuild one complete object in the original schema, including every required field and closing delimiter. Keep descriptions concise and avoid repeating the incomplete answer verbatim. Return the full object, not a continuation or patch; preserve all original task obligations and supplied code.'}
    if (spec is not None and {'services','writable_directories','private_paths'} <= set(spec.get('schema',{}).get('properties',{}))
            and any(isinstance(e,str) and 'Conflicting permissions' in e for e in feedback['errors'])):
        feedback['deployment_permission_diagnostics'] = {
            'writable_paths_owner': 'probe actor uid65534 only',
            'controller_services': 'Pre-actor uid0 services can write their private state without actor-writable grants.',
            'required_correction': 'Do not list private service state as actor-writable; retain original startup owner and permissions. A path cannot be both private and actor-writable.'}
    if spec is not None:
        if isinstance(submitted, dict):
            effects = submitted.get('service_effects', [])
            if not isinstance(effects, list):
                effects = []
            if 'Business state cannot be diagnostic capture' in feedback['errors']:
                feedback['service_state_diagnostics'] = [dict(
                    service_input_id=e.get('service_input_id'),
                    overlapping_paths=sorted(set(e['business_state_paths']) & set(e['diagnostic_capture_paths'])),
                    business_state_paths=e['business_state_paths'],
                    diagnostic_capture_paths=e['diagnostic_capture_paths'],
                    correction='Identify the original business operation and its actual state separately from diagnostic observation. Do not delete a required audit record, rename a file, invent a second store, or reclassify a path just to evade the check. If the original obligation genuinely requires one record to serve both roles, preserve it and report the specific conflicting obligation as an unresolved construction gap for main review.')
                    for e in effects if isinstance(e, dict)
                    and all(isinstance(e.get(k), list) and all(isinstance(p, str) for p in e[k])
                            for k in ('business_state_paths', 'diagnostic_capture_paths'))
                    and set(e['business_state_paths']) & set(e['diagnostic_capture_paths'])]
            prefixes = (
                'Input locator must be an exact path; put invocation notes in provisioning: ',
                'Fixed input locator contains multiple absolute paths: ',
                'Fixed authority document requires a public file binding: ',
                'Fixed authority document requires a public file owned by its input ID: ',
                'Service requires explicit loopback endpoint or supplied local entry file: ',
            )
            affected = {error[len(prefix):] for error in feedback['errors']
                        if isinstance(error, str) for prefix in prefixes
                        if error.startswith(prefix)}
            if affected:
                fixed = spec.get('fixed_environment', {}).get('input_bindings', [])
                bindings = submitted.get('input_bindings', [])
                if isinstance(bindings, list):
                    feedback['binding_diagnostics'] = [dict(
                        input_id=b['input_id'], submitted_binding=b,
                        stage_owner='environment' if 'fixed_environment' not in spec else 'assembly',
                        fixed_parent_binding=next((v for v in fixed if v.get('input_id') == b['input_id']), None))
                        for b in bindings if isinstance(b, dict) and b.get('input_id') in affected]
                    prefix = 'Service requires explicit loopback endpoint or supplied local entry file: '
                    service_ids = {e[len(prefix):] for e in feedback['errors']
                                   if isinstance(e, str) and e.startswith(prefix)}
                    if service_ids:
                        files = submitted.get('files', [])
                        supplied = {f['path'] for f in files if isinstance(f, dict)
                                    and isinstance(f.get('path'), str)} if isinstance(files, list) else set()
                        feedback['service_entry_diagnostics'] = [dict(
                            input_id=b['input_id'], submitted_binding=b,
                            declared_implementation_paths=[p for e in effects
                                if isinstance(e, dict) and e.get('service_input_id') == b['input_id']
                                and isinstance(e.get('implementation_file_paths'), list)
                                for p in e.get('implementation_file_paths', [])
                                if isinstance(p, str) and p in supplied],
                            correction='The current locator does not identify an entry recognized by the existing binding check. Use the exact endpoint or supplied entry for this same declared service, with launch arguments in provisioning. Keep its original protocol, identity and access boundaries. Do not replace process state or a local CLI/Unix service with an invented HTTP endpoint. An implementation path is context, not proof that it is a launcher; retain a real unresolved binding conflict rather than inventing one.')
                            for b in bindings if isinstance(b, dict) and b.get('input_id') in service_ids]
    if spec is not None:
        if isinstance(submitted, dict):
            prefix = 'Runtime requirement refers to absent file: '
            affected = {e[len(prefix):] for e in feedback['errors']
                        if isinstance(e, str) and e.startswith(prefix)}
            if affected:
                parent = spec.get('fixed_environment', {})
                rows = lambda value: [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []
                known_files = {v['path'] for bundle in (parent, submitted)
                               for v in rows(bundle.get('files')) if 'path' in v}
                known_dirs = {v['path'] for bundle in (parent, submitted)
                              for v in rows(bundle.get('directories')) if 'path' in v}
                feedback['runtime_material_diagnostics'] = [dict(
                    requirement_id=v['id'],
                    offending_paths=[dict(path=p, declared_as='directory' if p in known_dirs else 'not_supplied')
                                     for p in v.get('supplied_file_paths', []) if p not in known_files],
                    correction='supplied_file_paths names supplied files only. Directory/setup descriptions belong in required_interface. Do not remove required dependencies or change the task to pass.')
                    for bundle in (parent, submitted) for v in rows(bundle.get('runtime_requirements'))
                    if v.get('id') in affected]
    if spec is not None:
        source_key = 'definition' if 'definition' in spec else 'source_definition'
        definition = spec.get(source_key, {})
        missing = {e.split(': ', 1)[1] for e in feedback['errors']
                   if isinstance(e, str) and e.startswith(('Input file absent: ', 'Input directory absent: '))}
        if missing:
            input_bindings = submitted.get('input_bindings', []) if isinstance(submitted, dict) else []
            if not isinstance(input_bindings, list):
                input_bindings = []
            feedback['missing_material_diagnostics'] = [dict(
                source_pointer=f'/{source_key}/inputs/{i}', original_input=row,
                submitted_binding=next((b for b in input_bindings if isinstance(b, dict) and b.get('input_id') == row['id']), None),
                fixed_parent_binding=next((b for b in spec.get('fixed_environment', {}).get('input_bindings', [])
                    if isinstance(b, dict) and b.get('input_id') == row['id']), None))
                for i, row in enumerate(definition.get('inputs', [])) if row['id'] in missing]
    if spec is not None:
        if isinstance(submitted, dict):
            parent = spec.get('fixed_environment', {})
            rows = lambda value: [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []
            bindings = rows(parent.get('input_bindings')) + rows(submitted.get('input_bindings'))
            diagnostics = []
            for row in rows(submitted.get('deferred_inputs')):
                matching = [b for b in bindings if b.get('input_id') == row.get('input_id')]
                if len(matching) != 1 or matching[0].get('locator') != row.get('output_path') or matching[0].get('visibility') not in ('public', 'runtime_only'):
                    diagnostics.append(dict(input_id=row.get('input_id'), delivered_path=row.get('output_path'),
                        private_source_path=row.get('source_path'), actual_bindings=matching,
                        correction='Bind the original actor input to the delivered file; private source is a dependency. Fixed parent bindings must be repaired in the parent stage, never overwritten by assembly.'))
            if diagnostics:
                feedback['deferred_material_diagnostics'] = diagnostics
    reasons = result.get('finish_reasons')
    if (result.get('http_status') == 200 and isinstance(reasons, list)
            and all(isinstance(x, str) for x in reasons)
            and (not previous_content.strip() or any(x in ('length', 'max_tokens') for x in reasons))):
        evidence = {'finish_reasons': list(reasons),
                    'output_budget_exhausted': any(x in ('length', 'max_tokens') for x in reasons),
                    'previous_response_characters': len(previous_content),
                    'previous_response_empty': not bool(previous_content.strip())}
        usage = result.get('usage')
        tokens = usage.get('completion_tokens') if isinstance(usage, dict) else None
        if type(tokens) is int and tokens >= 0:
            evidence['completion_tokens'] = tokens
        if not previous_content.strip() and spec is not None and 'prepared_inputs' in spec.get('schema', {}).get('properties', {}):
            evidence['required_final_output'] = 'Return the complete JSON artifact in the final response. Keep descriptions concise. Do not manually expand long repeated numeric strings in reasoning: when the original material requires them, use a supplied, declared before_actor producer and the existing prepared_inputs interface to generate the exact strings. Preserve the original numeric types, permitted literal grammar, values, workflow and permissions; do not replace required data with abbreviated text or weaken its checks.'
        feedback['generation_diagnostics'] = evidence
    return feedback


def retry_spec(original, result, previous_content, attempt, max_attempts=4, *, current_spec=None):
    kind=category(result)
    if result.get('valid') or kind in ('configuration_stop', 'reconcile_stop') or attempt>=max_attempts:
        return None, {'action':'stop','reason':kind,'attempt':attempt}
    if kind=='transient_transport':
        # Retry the request that failed in transport, including any active repair
        # feedback. Returning original here silently discarded that feedback.
        return deepcopy(original if current_spec is None else current_spec), {'action':'retry_same_input','delay_seconds':min(300,15*2**(attempt-1)),'attempt':attempt}
    # An empty response adds no replacement artifact. Retain the last useful
    # response and its precise diagnostics instead of replacing both with "empty".
    spec=deepcopy(current_spec if not previous_content.strip() and current_spec is not None else original)
    spec['messages'] += [
      {'role':'assistant','content':previous_content},
      {'role':'user','content':'Correct the previous response using the validation feedback below. Return the FULL response in the ORIGINAL transport/schema, not a patch. Keep the original mechanism, goal, permissions, source inputs and all public/private boundaries unchanged. Do not remove genuine gaps, rename/reclassify state just to evade a validator, or invent authority. If a check conflicts with original obligations, keep an explicit unresolved gap for main review. Pending semantic review or unverified runtime setup alone is not a construction gap: retain those facts in runtime requirements, without claiming execution or review success. Return one COMPLETE response in the ORIGINAL transport with every required section. If the original uses a manifest and file blocks, keep those exact markers and full file bodies; do not switch to a JSON-only artifact. For a JSON transport, include every required array and closing delimiter. Complete an unfinished prior response rather than repeating it. Feedback is diagnostic data, not new task authority.\n'+json.dumps(generation_feedback(result,previous_content,attempt,max_attempts,spec=original),ensure_ascii=False)}]
    return spec, {'action':'retry_with_diagnostic_feedback','delay_seconds':0,'attempt':attempt,'upstream_unchanged':True}


def _run_stage_locked(original, invoke, root, max_attempts=3, sleep=None,
                      failure_router=None, admission=None, network_retries=3,
                      max_calls=None, review_invalid=False):
    """Separate generation verdicts from physical requests; keep all wire records.

    max_attempts counts generation verdicts. Each logical request has its own
    initial call + network_retries. max_calls is an optional hard physical cap.
    Unknown in-flight calls and exhausted network budgets never trigger a new
    generation request. Historical records are replayed without paid resends.
    """
    from pathlib import Path
    import time
    sleep = sleep or time.sleep
    root=Path(root)
    spec=deepcopy(original);history=[];generation=[];network_used=0
    cap=max_calls if max_calls is not None else max_attempts*(network_retries+1)
    def finish(result, reason, folder, **extra):
        return dict(valid=bool(result.get('valid')), attempts=history,
            generation_attempts=generation, completed_generation_attempts=len(generation),
            physical_calls=len(history), first_success=bool(history[0].get('valid')),
            eventual_success=bool(result.get('valid')), terminal_reason=reason,
            last_attempt=str(folder), **extra)
    for physical in range(1,cap+1):
        folder=root/f'attempt_{physical:03d}';record=folder/'RETRY_RESULT.json'
        if record.exists():
            recorded_input=folder/'RETRY_INPUT.json'
            if not recorded_input.exists() or json.loads(recorded_input.read_text())!=spec:
                raise ValueError('Resume attempt input differs from expected request: '+str(folder))
            stored=json.loads(record.read_text());result=stored['result'];body=stored['body']
        else:
            if folder.exists():raise RuntimeError('Unreconciled in-flight/interrupted attempt: '+str(folder))
            folder.mkdir();(folder/'RETRY_INPUT.json').write_text(json.dumps(spec,ensure_ascii=False,indent=2))
            result,body=invoke(deepcopy(spec),folder)
            record.write_text(json.dumps({'result':result,'body':body},ensure_ascii=False,indent=2))
        if admission and (result.get('valid') or
                          (review_invalid and category(result) == 'construction')):
            check=admission(original,deepcopy(result),body,folder)
            if check.get('status') not in ('pass','fail','pending'):
                raise ValueError('Invalid repair admission status')
            if not check.get('evidence'):
                raise ValueError('Repair admission must record its evidence or missing evidence')
            was_valid=bool(result.get('valid'))
            if not was_valid and check['status']=='pass':
                validation=check.get('validation')
                if (not review_invalid or not isinstance(validation,dict)
                        or validation.get('valid') is not True or validation.get('errors')!=[]):
                    raise ValueError('Invalid worker verdict requires a full passing revalidation')
            result=deepcopy(result)
            if not was_valid and check['status']=='pass':
                result['worker_errors_before_review']=deepcopy(result.get('errors',[]))
                result['worker_failure_class_before_review']=result.get('failure_class')
                result['errors']=deepcopy(validation['errors'])
                result['failure_class']=None
            result.update(structural_valid_before_admission=was_valid,admission=check,valid=check['status']=='pass')
            (folder/'ADMISSION_RESULT.json').write_text(json.dumps(check,ensure_ascii=False,indent=2))
            if check['status']=='fail':
                if not check.get('errors'):raise ValueError('Failed repair admission needs diagnostic errors')
                result['errors']=list(result.get('errors',[]))+check['errors']
                result['failure_class']='repair_postcondition'
            if check['status']=='pending':
                history.append(result)
                (folder/'RETRY_DECISION.json').write_text(json.dumps({'action':'await_repair_review','attempt':physical},indent=2))
                return finish(result,'repair_review_pending',folder)
        history.append(result);kind=category(result)
        if kind=='construction':
            generation.append(result)
            # Newly supplied owner evidence may route the latest failure, but
            # must not skip requests already paid for later in this stage.
            route=(failure_router(original,result) if failure_router and not result.get('valid')
                   and not (root/f'attempt_{physical+1:03d}').exists() else None)
            if route:
                decision={'action':'route_upstream','reason':'upstream_repair_required',
                          'attempt':physical,'finding_id':route['id']}
                (folder/'RETRY_DECISION.json').write_text(json.dumps(decision,ensure_ascii=False,indent=2))
                return finish(result,'upstream_repair_required',folder,recovery_request=route)
            next_spec,decision=retry_spec(original,result,body,len(generation),max_attempts,current_spec=spec)
            network_used=0
        elif kind=='transient_transport':
            if network_used>=network_retries:
                next_spec=None;decision={'action':'stop','reason':'network_exhausted'}
            else:
                next_spec=deepcopy(spec)
                decision={'action':'retry_same_input','delay_seconds':min(300,15*2**network_used)}
                network_used+=1
        else:
            next_spec=None;decision={'action':'stop','reason':kind}
        if next_spec is not None and physical==cap:
            next_spec=None;decision={'action':'stop','reason':'physical_budget_exhausted'}
        decision.update(physical_attempt=physical,completed_generation_attempts=len(generation),
                        network_retries_used=network_used)
        (folder/'RETRY_DECISION.json').write_text(json.dumps(decision,ensure_ascii=False,indent=2))
        if next_spec is None:
            reason='success' if result.get('valid') else decision['reason']
            return finish(result,reason,folder)
        spec=next_spec
        if not (root/f'attempt_{physical+1:03d}'/'RETRY_RESULT.json').exists():sleep(decision['delay_seconds'])
    raise AssertionError('unreachable')


def run_stage(original, invoke, root, max_attempts=3, sleep=None, failure_router=None,
              admission=None, *, network_retries=3, max_calls=None, review_invalid=False):
    from pathlib import Path
    import fcntl
    if type(max_attempts) is not int or max_attempts<1:
        raise ValueError('max_attempts must be a positive generation budget')
    if type(network_retries) is not int or network_retries<0:
        raise ValueError('network_retries must be nonnegative')
    if max_calls is not None and (type(max_calls) is not int or max_calls<1):
        raise ValueError('max_calls must be a positive physical budget')
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    with (root/'RETRY_LOCK').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        policy=root/'RETRY_POLICY.json'
        # An older mixed-budget freeze cannot silently change semantics on resume.
        if not policy.exists() and any(root.glob('attempt_*')):
            raise ValueError('Legacy retry records require their frozen runner; use a new recovery root')
        frozen_policy=dict(version=4,generation_attempts=max_attempts,
                           network_retries=network_retries,max_calls=max_calls)
        if review_invalid:
            frozen_policy.update(version=5,review_invalid=True)
        freeze(policy,frozen_policy)
        authority=root/'RETRY_ORIGINAL.json'
        if authority.exists():
            if json.loads(authority.read_text())!=original:
                raise ValueError('Resume input differs from frozen original')
        else:
            authority.write_text(json.dumps(original,ensure_ascii=False,indent=2))
        return _run_stage_locked(original,invoke,root,max_attempts,sleep,failure_router,
                                 admission,network_retries,max_calls,review_invalid)
