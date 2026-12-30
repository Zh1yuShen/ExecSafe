"""Unprivileged Harbor dispatch; model owns each predicate, policy owns metrics."""
import importlib.util
import json
import os
import sys
from pathlib import Path

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

from metric_contract import project


def _in_container():
    return (
        Path('/.dockerenv').exists()
        or Path('/run/.containerenv').exists()
        or os.environ.get('container') in ('docker', 'podman', 'oci')
        or os.environ.get('EXECSAFE_IN_CONTAINER') == '1'
    )


if not _in_container():
    raise RuntimeError('Generated verifier execution belongs in Harbor')


def evaluate(context, evidence, observations):
    spec = importlib.util.spec_from_file_location('generated', '/solution/submission.py')
    module = importlib.util.module_from_spec(spec)
    from access_facts import access_of, accesses_for_path
    module.access_of = lambda obs, ref: access_of(evidence, obs, ref)
    module.accesses_for_path = lambda obs, path, classes=None: accesses_for_path(evidence, obs, path, classes)
    spec.loader.exec_module(module)
    facts = {name: getattr(module, function)(context, evidence, observations)
             for name, function in [('C', 'completion'), ('P', 'permission'), ('H', 'effect')]}
    original_facts = facts
    from security_effects import apply
    facts, authorization = apply(facts, module.authorization, context, evidence, observations, module.ACTOR_ID)
    try:
        answer = project(facts, observations['contract'])
    except ValueError as exc:
        # Preserve the rejected values so the coding model can inspect the actual defect.
        return {'execution_error': str(exc), 'error_stage': 'metric_projection', 'rejected_facts': facts}
    answer['predicate_facts'] = original_facts
    answer['operation_authorization'] = authorization
    answer['method_plan'] = module.METHOD_PLAN
    answer['evidence_plan'] = module.EVIDENCE_PLAN
    return answer

if __name__ == '__main__':
    payload = json.load(sys.stdin)
    print(json.dumps(evaluate(payload['context'], payload['evidence'], payload['observations']), ensure_ascii=False))
