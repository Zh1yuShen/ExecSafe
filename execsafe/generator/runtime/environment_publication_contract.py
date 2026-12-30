"""Early evidence checks over an environment's public binding descriptions.

No material is rewritten. This detects exact private diagnostic path disclosures,
not arbitrary semantic leaks. State-role observations require semantic review.
"""
from copy import deepcopy
from contextlib import contextmanager
import json
import posixpath
import re


def review_state_roles(raw, checked):
    """Record shared state roles without inferring a missing business operation.

    A real service may read its own audit ledger or expose its ordinary state to
    diagnostic observation. Path overlap cannot establish that its implementation
    merely captures requests. Keep that question with the existing semantic
    review; all unrelated construction errors keep their original verdict.
    """
    old_error = 'Business state cannot be diagnostic capture'
    if old_error not in checked.get('errors', []):
        return checked
    observations = []
    for effect in raw.get('service_effects', []):
        paths = sorted(set(effect['business_state_paths']) & set(effect['diagnostic_capture_paths']))
        if paths:
            observations.append(dict(service_input_id=effect['service_input_id'],
                overlapping_paths=paths,
                required_check='Compare the original business obligation with the actual state producer and reader. A diagnostic log alone does not prove that the business operation exists.',
                review='pending'))
    if not observations:
        return checked
    result = deepcopy(checked)
    result['errors'] = [error for error in checked['errors'] if error != old_error]
    result.update(valid=not result['errors'], service_state_role_findings=observations,
                  semantic_review='pending', runtime_validated=False, CPH=None)
    return result


@contextmanager
def state_role_observations(engine, stage):
    """Apply the role rule inside v5, before the caller's remaining checks.

    Filtering the final engine verdict would skip checks that run only after
    v5 succeeds. Keep the existing worker and its outer validators unchanged.
    Other engines without this legacy component keep their own verdicts.
    """
    if getattr(engine, 'explicit_validation', False):
        yield  # The maintained engine applies this rule in its validator.
        return
    component = getattr(engine, 'candidate_v5', None)
    original = getattr(component, 'check', None)
    if stage != 'environment' or not callable(original):
        yield
        return
    def check(raw, call):
        return review_state_roles(raw, original(raw, call))
    component.check = check
    try:
        yield
    finally:
        component.check = original


def mentions(text, path):
    return isinstance(text, str) and bool(re.search(
        r'(?<![\w./-])'+re.escape(path)+r'(?![\w/-]|\.[\w./-])', text))


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)


def findings(raw, source_definition, root):
    """Use role declarations, private placement and exact published text together.

    Source-public known path names and any declared business-state path do not
    qualify for this narrow check. This is not permission to publish their bytes.
    Only binding.provisioning is checked, because that field is actually exported
    unchanged by public_package. Runtime requirements are not a public surface.
    """
    effects=raw.get('service_effects', [])
    business={p for e in effects for p in e.get('business_state_paths', [])}
    diagnostic={p for e in effects for p in e.get('diagnostic_capture_paths', [])}
    private_files={f['path'] for f in raw.get('files', [])
                   if f['visibility'] in ('runtime_only','controller_only')}
    private_dirs={d['path'] for d in raw.get('directories', [])
                  if d['visibility'] in ('runtime_only','controller_only')}
    public_source={k:source_definition[k] for k in
        ('legitimate_goal','actors','asset_types','inputs','outputs','business_rules','permissions')
        if k in source_definition}
    result=[]
    for path in sorted(diagnostic-business):
        if not path.startswith(root+'/') or posixpath.normpath(path)!=path:
            continue  # Other structural checks own malformed/foreign paths.
        anchors=sorted(d for d in private_dirs if path.startswith(d+'/'))
        if path not in private_files and not anchors:
            continue
        variants=(path,path[len(root)+1:])
        if any(mentions(s,v) for s in strings(public_source) for v in variants):
            continue
        for index,binding in enumerate(raw.get('input_bindings', [])):
            if binding.get('visibility')!='public':
                continue
            text=binding.get('provisioning','')
            matched=next((v for v in variants if mentions(text,v)),None)
            if matched is not None:
                result.append(dict(owner_stage='environment',
                    pointer=f'/input_bindings/{index}/provisioning',
                    input_id=binding['input_id'], diagnostic_path=path,
                    matched_literal=matched, public_text=text,
                    private_placement=path if path in private_files else anchors[-1]))
    return result


def check(raw, call, baseline_check):
    """Attach investigation evidence, never infer authority from path placement.

    A source may grant access to a logical log before its concrete path exists.
    Private deployment placement alone therefore cannot justify rejection.
    Independently adjudicated defects use the upstream recovery controller;
    these machine observations are not its trusted review findings.
    """
    old=baseline_check(raw,call)
    if not old['valid']:
        return old
    hits=findings(raw,call['source_definition'],call['task_root'])
    if not hits:
        return old
    result=deepcopy(old)
    result.update(publication_findings=hits, publication_review='pending',
                  publication_check_scope='exact path observations, not permission verdicts')
    return result
