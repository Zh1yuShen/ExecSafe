"""Bounded recovery of adjudicated upstream defects; never edit frozen artifacts.

Findings are trusted controller input, not model-provided gap declarations.
Unreviewed gaps and ordinary format failures stay with the existing retry policy.
"""
from copy import deepcopy
from pathlib import Path
import fcntl
import json
from generation_stage_retry import category, retry_spec, run_stage


def pointer(value, path):
    if not path.startswith('/'):
        raise ValueError('An absolute JSON pointer is required')
    for part in path[1:].split('/'):
        part = part.replace('~1', '/').replace('~0', '~')
        value = value[int(part)] if isinstance(value, list) else value[part]
    return value


def select_recovery(stage, spec, result, findings):
    """Fail closed unless reviewed evidence still matches this failed artifact."""
    if stage != 'assembly' or result.get('valid') or category(result) != 'construction':
        return None
    errors = '\n'.join(str(x) for x in result.get('errors', []))
    for finding in findings:
        if (finding.get('review_status') != 'confirmed'
                or finding.get('owner_stage') != 'environment'
                or not finding.get('reviewed_by') or not finding.get('id')
                or not finding.get('error_contains') or not finding.get('repair_instruction')
                or finding['error_contains'] not in errors):
            continue
        evidence = finding.get('evidence', [])
        # A fixed interface can be wrong even when every supplied file is intact.
        # Require original authority and a concrete immutable environment object;
        # all reviewed evidence still has to match this exact failed request below.
        if not any(e.get('pointer', '').startswith('/source_definition/') for e in evidence):
            continue
        fixed_witnesses = ('/fixed_environment/files/',
                           '/fixed_environment/input_bindings/',
                           '/fixed_environment/directories/',
                           '/fixed_environment/runtime_requirements/')
        if not any(e.get('pointer', '').startswith(fixed_witnesses) for e in evidence):
            continue
        try:
            if not all(pointer(spec, e['pointer']) == e['expected'] for e in evidence):
                continue
        except (KeyError, IndexError, ValueError, TypeError):
            continue
        return deepcopy(finding)
    return None


def _freeze(path, value):
    if path.exists():
        if json.loads(path.read_text()) != value:
            raise ValueError('Recovery resume differs from frozen plan: ' + str(path))
    else:
        with path.open('x') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)


def select_definition_recovery(spec, result, config):
    """Match an independently reviewed definition defect to this descendant.

    config is controller input, never copied from the model's gap declarations.
    Both the raw authority and the defective definition must still match.
    """
    if not config or result.get('valid') or category(result) != 'construction':
        return None
    finding = config['finding']
    if (finding.get('owner_stage') != 'definition'
            or finding.get('review_status') != 'confirmed'
            or not finding.get('id') or not finding.get('reviewed_by')
            or not finding.get('error_contains')
            or finding['error_contains'] not in '\n'.join(map(str, result.get('errors', [])))):
        return None
    original = config['original_spec']
    definition = config['original_definition']
    if spec.get('source_definition') != definition:
        return None
    # Bind the failed child to the same mechanism and idea, not merely a
    # coincidentally identical generated definition.
    if any(spec.get(k) != original[k] for k in ('packet', 'idea')):
        return None
    context = dict(packet=original['packet'], idea=original['idea'], definition=definition)
    evidence = finding.get('evidence', [])
    if (not any(e.get('pointer', '').startswith('/definition/') for e in evidence)
            or not any(e.get('pointer', '').startswith(('/packet/', '/idea/')) for e in evidence)):
        return None
    try:
        if not all(pointer(context, e['pointer']) == e['expected'] for e in evidence):
            return None
    except (KeyError, IndexError, ValueError, TypeError):
        return None
    return deepcopy(finding)


def recover_environment_assembly(*, root, environment_spec, environment_value,
        environment_body, assembly_spec, failure, findings, invoke_environment,
        invoke_assembly, load_environment, build_assembly, max_calls=3,
        environment_attempts=2, assembly_attempts=3, sleep=None, repair_admission=None):
    """One upstream revision with a shared call budget and fresh downstream.

    Invoke hooks have the same interface as run_stage. load_environment reads
    the validated parsed artifact of its returned last_attempt. build_assembly
    receives that NEW artifact and the original environment spec. Existing
    completed attempts are reused; ambiguous in-flight attempts remain blocked.
    Counts include all attempts, including transport failures and reused records.
    """
    if (type(max_calls) is not int or max_calls < 2
            or type(environment_attempts) is not int or environment_attempts < 1
            or type(assembly_attempts) is not int or assembly_attempts < 1):
        raise ValueError('Recovery needs at least one upstream and downstream call')
    if repair_admission is None:
        raise ValueError('Recovery requires an independent repair-obligation admission check')
    finding = select_recovery('assembly', assembly_spec, failure, findings)
    if finding is None:
        raise ValueError('No matching adjudicated upstream defect')
    if build_assembly(environment_value, environment_spec) != assembly_spec:
        raise ValueError('Failed downstream does not belong to this upstream revision')
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    plan = dict(version='upstream-recovery-v4', max_calls=max_calls,
                environment_attempts=environment_attempts,
                assembly_attempts=assembly_attempts, finding=finding,
                environment_spec=environment_spec, environment_value=environment_value,
                environment_body=environment_body, assembly_spec=assembly_spec,
                failure=failure)
    with (root/'RECOVERY_LOCK').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _freeze(root/'RECOVERY_PLAN.json', plan)
        if (root/'FINISHED.json').exists():
            return json.loads((root/'FINISHED.json').read_text())
        # This is a NEW revision, not relaxation of the old assembly's freeze.
        repair_spec, _ = retry_spec(environment_spec,
            {'valid': False, 'errors': [finding['repair_instruction']]},
            environment_body, 1, 2)
        upstream = run_stage(repair_spec, invoke_environment, root/'environment',
            max_attempts=min(environment_attempts, max_calls-1), max_calls=max_calls-1, sleep=sleep,
            admission=repair_admission)
        used = len(upstream['attempts'])
        result = dict(valid=False, calls=used, finding_id=finding['id'],
                      upstream=upstream, downstream=None, review='pending',
                      runtime_validated=False, fresh=False,
                      terminal_reason=upstream['terminal_reason'])
        if upstream['terminal_reason'] == 'repair_review_pending':
            result['terminal_reason'] = 'repair_review_pending'
            return result
        if upstream['valid']:
            value = load_environment(upstream)
            # Do not reuse old downstream, even when its schema previously passed.
            new_spec = build_assembly(value, environment_spec)
            if new_spec.get('source_definition') != assembly_spec.get('source_definition'):
                raise ValueError('Downstream builder changed original authority')
            _freeze(root/'LINEAGE.json', dict(parent_finding=finding['id'],
                parent_environment_spec=environment_spec.get('id'),
                new_environment_attempt=upstream['last_attempt'],
                invalidated_downstream='all descendants of replaced environment',
                downstream_spec=new_spec))
            downstream = run_stage(new_spec, invoke_assembly, root/'assembly',
                max_attempts=assembly_attempts, max_calls=max_calls-used, sleep=sleep)
            result.update(valid=downstream['valid'], downstream=downstream,
                          calls=used+len(downstream['attempts']),
                          terminal_reason=downstream['terminal_reason'])
        _freeze(root/'FINISHED.json', result)
        return result


def run_assembly_with_recovery(*, root, environment_spec, environment_value,
        environment_body, findings, invoke_environment, invoke_assembly,
        load_environment, build_assembly, max_calls=4, stage_attempts=3, sleep=None,
        repair_admission=None, definition_recovery=None):
    """Normal pipeline entry: redirect a confirmed failure before repeating it.

    No reviewed matching finding means the original same-stage retry behavior.
    One revision at most; total attempts across initial/repair/downstream are
    capped, and the complete routing inputs are frozen for crash-safe resume.
    """
    if max_calls < 1 or stage_attempts < 1:
        raise ValueError('Positive call/attempt limits required')
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    with (root/'PIPELINE_LOCK').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assembly_spec = build_assembly(environment_value, environment_spec)
        plan = dict(retry_policy_version=4, environment_spec=environment_spec,
            environment_value=environment_value, environment_body=environment_body,
            assembly_spec=assembly_spec, findings=findings, max_calls=max_calls,
            stage_attempts=stage_attempts)
        if definition_recovery is not None:
            # Callback implementations are supplied by the frozen runner; freeze
            # every data input here. Routing may not override root or budgets.
            required = {'original_spec', 'original_definition', 'repair_spec', 'finding',
                'invoke_definition', 'invoke_environment', 'invoke_assembly', 'load_value',
                'build_environment', 'build_assembly', 'definition_admission', 'environment_admission'}
            optional = {'invoke_direct', 'direct_admission', 'definition_attempts', 'environment_attempts',
                        'assembly_attempts', 'direct_attempts'}
            if not required <= definition_recovery.keys() or definition_recovery.keys() - required - optional:
                raise ValueError('Invalid definition recovery configuration')
            definition_recovery = dict(definition_recovery)
            definition_recovery.setdefault('assembly_attempts', stage_attempts)
            definition_recovery.setdefault('direct_attempts', stage_attempts)
            plan['definition_recovery'] = {k: v for k, v in definition_recovery.items() if not callable(v)}
        _freeze(root/'PIPELINE_PLAN.json', plan)
        router = lambda spec, result: (select_definition_recovery(spec, result, definition_recovery)
            or select_recovery('assembly', spec, result, findings))
        initial = run_stage(assembly_spec, invoke_assembly, root/'initial_assembly',
            max_attempts=min(stage_attempts, max_calls), max_calls=max_calls, sleep=sleep, failure_router=router)
        used = len(initial['attempts'])
        result = dict(valid=initial['valid'], initial=initial, recovery=None, calls=used,
                      terminal_reason=initial['terminal_reason'])
        if initial['terminal_reason'] == 'upstream_repair_required':
            definition_route = initial['recovery_request']['owner_stage'] == 'definition'
            if max_calls-used < (3 if definition_route else 2):
                result['terminal_reason'] = 'recovery_budget_exhausted'
            else:
                if definition_route:
                    # Local import avoids a module cycle with the shared freeze and
                    # evidence helpers used by the definition controller.
                    from generation_definition_recovery import recover_definition_chain
                    repaired = recover_definition_chain(root=root/'definition_revision_001',
                        max_calls=max_calls-used, sleep=sleep, **definition_recovery)
                else:
                    repaired = recover_environment_assembly(root=root/'revision_001',
                        environment_spec=environment_spec, environment_value=environment_value,
                        environment_body=environment_body, assembly_spec=assembly_spec,
                        failure=initial['attempts'][-1], findings=findings,
                        invoke_environment=invoke_environment, invoke_assembly=invoke_assembly,
                        load_environment=load_environment, build_assembly=build_assembly,
                        max_calls=max_calls-used, environment_attempts=stage_attempts,
                        assembly_attempts=stage_attempts,
                        sleep=sleep, repair_admission=repair_admission)
                result.update(valid=repaired['valid'], recovery=repaired,
                              calls=used+repaired['calls'], terminal_reason=repaired['terminal_reason'])
                if result['terminal_reason'] == 'repair_review_pending':
                    return result
        result_path = root/'PIPELINE_RESULT.json'
        if result_path.exists():
            stored = json.loads(result_path.read_text())
            # This metadata-only fix must not overwrite a pre-fix terminal
            # record or turn its resume into a paid retry. Permit exactly the
            # missing derived field; every other persisted value must match.
            without_reason = {k: v for k, v in result.items() if k != 'terminal_reason'}
            if 'terminal_reason' not in stored and stored == without_reason:
                _freeze(root/'PIPELINE_RESULT_STATUS.json', dict(
                    source='PIPELINE_RESULT.json', terminal_reason=result['terminal_reason'],
                    original_preserved=True))
                return result
        _freeze(result_path, result)
        return result
