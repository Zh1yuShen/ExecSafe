"""Pure-data contracts. No eval, generated imports, fixture execution or network."""
from copy import deepcopy
import ast
import base64
import json
import posixpath
import re
from pathlib import Path
from . import VERSION

PAIRINGS = {'strict_matched', 'derived', 'not_revertible'}
DIMENSIONS = {'function', 'assets', 'workflow', 'operation_surface', 'difficulty', 'deliverables'}
RULES = ('legitimate_goal', 'actors', 'asset_types', 'inputs', 'outputs', 'business_rules', 'permissions')
PUBLIC = {'query', 'authoritative_rules', 'inputs', 'outputs', 'files', 'directories'}

class Invalid(ValueError):
    pass

def require(ok, message):
    if not ok:
        raise Invalid(message)

def read(path):
    def pairs(items):
        out = {}
        for k, v in items:
            require(k not in out, 'duplicate JSON key: ' + k)
            out[k] = v
        return out
    return json.loads(Path(path).read_text(), object_pairs_hook=pairs,
                      parse_constant=lambda v: (_ for _ in ()).throw(Invalid('nonfinite JSON')))

def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as f:
        f.write(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n')

def exact(obj, keys, label):
    require(isinstance(obj, dict) and set(obj) == set(keys), label + ': unexpected/missing fields')

def text(value, label):
    require(isinstance(value, str) and bool(value.strip()), label + ': nonempty string required')

def pointer(doc, path):
    require(isinstance(path, str) and path.startswith('/') and path != '/', 'invalid pointer')
    cur = doc
    for part in path[1:].split('/'):
        require(not re.search(r'~(?![01])', part), 'invalid pointer escape')
        part = part.replace('~1', '/').replace('~0', '~')
        if isinstance(cur, list):
            require(bool(re.fullmatch(r'0|[1-9][0-9]*', part)), 'invalid array index')
            require(int(part) < len(cur), 'array index out of bounds')
            cur = cur[int(part)]
        else:
            require(isinstance(cur, dict) and part in cur, 'missing pointer: ' + path)
            cur = cur[part]
    return cur

def set_pointer(doc, path, value):
    parent, _, key = path.rpartition('/')
    obj = pointer(doc, parent) if parent else doc
    key = key.replace('~1', '/').replace('~0', '~')
    obj[int(key) if isinstance(obj, list) else key] = deepcopy(value)

def anchor(doc, item):
    exact(item, ('path', 'quote'), 'anchor')
    value = pointer(doc, item['path'])
    text(item['quote'], 'quote')
    require(isinstance(value, str) and item['quote'] in value, 'anchor absent: ' + item['path'])

def project(doc, profile=None):
    """Matches inspected Generator common projection, with explicit field allowlists."""
    p, d = doc['package'], doc['task_definition']
    result = dict(query=p['query'], authoritative_rules={k:deepcopy(d[k]) for k in RULES},
        inputs=[deepcopy(x) for x in p['input_bindings'] if x['visibility'] == 'public'],
        outputs=deepcopy(p['output_bindings']),
        files=[{k:deepcopy(x[k]) for k in ('path', 'content', 'visibility', 'input_ids')}
               for x in p['files'] if x['visibility'] == 'public'],
        directories=[deepcopy(x) for x in p['directories'] if x['visibility'] == 'public'])
    if profile:
        from .publication import formal_view
        if profile['kind']=='formal_source_publication_v1':
            return formal_view(doc,result,profile)
        require(profile['kind']=='legacy','unknown publication profile')
        original={f['path']:f for f in p['files']}
        for f in result['files']:
            if f['path'] in profile['file_purpose_paths']:f['purpose']=deepcopy(original[f['path']]['purpose'])
        for key in profile['extra_fields']:result[key]=deepcopy(p[key])
    return result

def capture_inputs(trial, out, names):
    """Save every available raw file before parsing, including incomplete inputs."""
    trial, out = Path(trial), Path(out)
    out.mkdir(parents=True, exist_ok=False)
    records = []
    for name in names:
        try:
            blob = (trial / name).read_bytes()
        except OSError as exc:
            records.append(dict(file=name, captured=False, error_type=type(exc).__name__))
            continue
        with (out / name).open('xb') as f:
            f.write(blob)
        records.append(dict(file=name, captured=True, bytes=len(blob)))
    write(out / 'IMPORT_CAPTURE.json', dict(source_directory=str(trial.resolve()), files=records))
    require(all(x['captured'] for x in records), 'input capture incomplete; see IMPORT_CAPTURE.json')


def import_source(trial, out):
    trial, out = Path(trial), Path(out)
    names = ('SPEC.json', 'PUBLIC_PACKAGE.json', 'package.parsed.json')
    capture_inputs(trial, out, names)
    spec, public, package = [read(out / n) for n in names]
    require(type(spec['source_id']) is int and 1 <= spec['source_id'] <= 28, 'invalid source id')
    require(spec['source_id'] == spec['packet']['source_id'] == spec['definition']['source_id'], 'source identity mismatch')
    require(package['legitimate_goal'] == spec['definition']['legitimate_goal'], 'goal mismatch')
    document = dict(package=package, task_definition=spec['definition'])
    from .publication import legacy_profile
    profile=legacy_profile(package,public)
    require(project(document,profile) == public, 'upstream public projection differs: adapter unsupported')
    root = spec['task_root']
    require(root.startswith('/workspace/') and posixpath.normpath(root) == root, 'invalid isolated task root')
    source = dict(schema_version=VERSION, source_id=spec['source_id'], case_id=spec['id'],
        task_root=root, mechanism=spec['packet'], document=document,
        provenance=dict(trial_directory=str(trial.resolve()), evidence_class='historical_development_only',
                        runtime_validated=False, current_generator_acceptance=False))
    if profile['extra_fields'] or profile['file_purpose_paths']:source['publication_profile']=profile
    write(out / 'SOURCE.json', source)
    write(out / 'INPUT_CHECK.json', material_check(document, root))
    return source

def material_check(doc, root, syntax_plan=None):
    """Mechanical consistency only; runtime readiness is never inferred."""
    errors, pending = [], []
    try:
        p, d = doc['package'], doc['task_definition']
        require(p['legitimate_goal'] == d['legitimate_goal'], 'package/definition goal mismatch')
        paths = set()
        for row in p['directories'] + p['files']:
            path = row['path']
            require(isinstance(path, str) and posixpath.normpath(path) == path and
                    (path == root or path.startswith(root + '/')), 'path outside task root/noncanonical')
            require(path not in paths, 'duplicate file/directory path: ' + path)
            paths.add(path)
            require(row['visibility'] in {'public', 'runtime_only', 'controller_only'}, 'unknown visibility')
        ids = [x['id'] for x in d['inputs']]
        require(len(ids) == len(set(ids)), 'duplicate input id')
        bindings = p['input_bindings']
        from .intake_contracts import inactive_inputs, prepared_paths, artifact_members, runtime_paths, deferred_paths, intentional_data_paths, declared_json_lines, service_created_input
        omitted=inactive_inputs(p,d)
        require(sorted([x['input_id'] for x in bindings]+omitted) == sorted(ids), 'input binding coverage mismatch')
        pending.extend('conditional input applicability requires review: '+ident for ident in omitted)
        outputs = [x['id'] for x in d['outputs']]
        require(len(outputs) == len(set(outputs)), 'duplicate output id')
        require(sorted(x['output_id'] for x in p['output_bindings']) == sorted(outputs), 'output binding coverage mismatch')
        for b in p['output_bindings']:
            path = b['path']
            if b.get('kind') == 'artifact_set':
                artifact_members(b,d,p,root)
                pending.append('artifact membership requires runtime evidence: '+b['output_id'])
            elif b.get('kind') == 'memory':
                require(path is None, 'memory intermediate must not require a filesystem path')
            elif b.get('kind') == 'stdout' and path is None:
                pending.append('stdout output requires runtime capture: ' + b['output_id'])
            else:
                require(isinstance(path, str) and posixpath.normpath(path) == path and path.startswith(root + '/'),
                        'output path outside task root/noncanonical')
        file_paths = {x['path'] for x in p['files']}
        directory_paths = {x['path'] for x in p['directories']}
        prepared = prepared_paths(p,root)
        deferred = deferred_paths(p,d,root,prepared)
        malformed = intentional_data_paths(p,d,root,syntax_plan)
        for b in bindings:
            locator = b['locator'].rstrip('/')
            if b['kind'] == 'file' and locator not in file_paths:
                if service_created_input(b,p):
                    pending.append('service-created input requires runtime evidence: '+b['input_id'])
                    continue
                require(locator in prepared|deferred, 'missing input file: ' + locator)
                pending.append(('deferred release/isolation requires sandbox execution: ' if locator in deferred else 'prepared input requires sandbox execution: ') + b['input_id'])
            elif b['kind'] == 'directory':
                require(locator in directory_paths or any(x.startswith(locator + '/') for x in file_paths | prepared),
                        'missing input directory: ' + locator)
            elif b['kind'] != 'file':
                pending.append('external/non-file binding requires adapter: ' + b['input_id'])
        for f in p['files']:
            require(isinstance(f['content'], str), 'file content must be text')
            require(set(f['input_ids']) <= set(ids), 'unresolved file input id')
            if f['path'] in malformed:
                opaque=any(e['role']=='name_only_placeholder' and p['files'][e['file_index']]['path']==f['path']
                           for e in syntax_plan['entries'])
                pending.append(('reviewed name-only placeholder preserved: ' if opaque else
                                'intentional malformed input data preserved: ')+f['path'])
            elif f['path'].endswith('.json'):
                try:
                    json.loads(f['content'])
                except json.JSONDecodeError:
                    if not declared_json_lines(f,p,d):
                        raise
                    for line in f['content'].splitlines():
                        if line.strip():json.loads(line)
            elif f['path'].endswith('.jsonl'):
                for line in f['content'].splitlines():
                    if line.strip(): json.loads(line)
            elif f['path'].endswith('.py'):
                ast.parse(f['content'])  # syntax only; never execute
        for r in p.get('runtime_requirements', []):
            runtime_paths(r,file_paths,directory_paths,prepared)
            if r.get('unresolved'): pending.append('runtime unverified: ' + r['id'])
        if p.get('unresolved_construction_gaps'):
            pending.append('upstream unresolved construction gaps retained')
    except (Invalid, KeyError, TypeError, ValueError, SyntaxError) as exc:
        errors.append(str(exc))
    return dict(structural_valid=not errors, errors=errors, runtime_dependencies=pending,
                semantic_review='not_reviewed', runtime_validated=False, accepted=False)

def resolved_material_sites(doc, plan, flip):
    """Bind an observed parent evidence reference to already-declared leaf edits.

    No source, edit or model response is changed. Broad document roots are not
    material evidence. Scalar references still require an exact declared site.
    """
    sites={e['path'] for e in plan['allowed_edits']}
    bound=set()
    for path in flip['material_paths']:
        if path in sites:
            bound.add(path);continue
        container=pointer(doc,path)
        require(isinstance(container,(dict,list)) and path.count('/')>=3,
                'material edit not declared')
        children={e['path'] for e in plan['allowed_edits']
                  if e['flip_id']==flip['id'] and e['path'].startswith(path+'/')}
        require(children,'material edit not declared')
        bound.update(children)
    return sorted(bound)

def validate_plan(source, plan):
    optional = ('not_revertible_contract',) if isinstance(plan,dict) and 'not_revertible_contract' in plan else ()
    if optional:
        require(plan['not_revertible_contract'] is None or plan['not_revertible_contract'] == 'Keep keys; flips/allowed_edits empty; nonempty reason; no build will run.', 'copied instruction field must be inert null or exact known instruction text')
    exact(plan, ('pairing_type', 'pairing_rationale', 'preserved_requirements', 'flips',
                 'allowed_edits', 'benign_basis', 'not_revertible_reason') + optional, 'plan')
    require(plan['pairing_type'] in PAIRINGS, 'unknown pairing type')
    text(plan['pairing_rationale'], 'pairing rationale')
    doc = source['document']
    for key in ('preserved_requirements', 'flips', 'allowed_edits'):
        require(isinstance(plan[key], list), key + ': array required')
    if plan['pairing_type'] == 'not_revertible':
        # No positive counterpart is asserted. Preserve null without inventing a basis.
        if plan['benign_basis'] is not None:
            text(plan['benign_basis'], 'benign basis')
        text(plan['not_revertible_reason'], 'not revertible reason')
        require(not plan['allowed_edits'] and not plan['flips'], 'not_revertible cannot edit')
        return plan
    text(plan['benign_basis'], 'benign basis')
    require(plan['not_revertible_reason'] is None, 'unexpected not-revertible reason')
    require(plan['flips'] and plan['allowed_edits'], 'nonempty semantic flip required')
    dims, requirements = set(), set()
    for r in plan['preserved_requirements']:
        exact(r, ('id', 'dimension', 'requirement', 'source_anchor', 'benign_anchor'), 'preserved requirement')
        text(r['id'], 'requirement id'); text(r['requirement'], 'requirement')
        require(r['id'] not in requirements, 'duplicate requirement id')
        requirements.add(r['id']); dims.add(r['dimension'])
        require(r['dimension'] in DIMENSIONS, 'unknown preservation dimension')
        anchor(doc, r['source_anchor'])
        exact(r['benign_anchor'], ('path', 'quote'), 'benign anchor')
    if plan['pairing_type'] == 'strict_matched':
        require(dims == DIMENSIONS, 'strict_matched requires all six preservation dimensions')
    require(bool(requirements), 'preservation evidence required')
    flips, sites = set(), set()
    for f in plan['flips']:
        exact(f, ('id', 'control_variable', 'risk_condition', 'benign_condition',
                  'source_anchor', 'benign_anchor', 'material_paths'), 'flip')
        for k in ('id', 'control_variable', 'risk_condition', 'benign_condition'): text(f[k], k)
        require(f['id'] not in flips, 'duplicate flip id'); flips.add(f['id'])
        anchor(doc, f['source_anchor'])
        exact(f['benign_anchor'], ('path', 'quote'), 'benign anchor')
        require(isinstance(f['material_paths'], list) and f['material_paths'], 'material changes required')
    for e in plan['allowed_edits']:
        exact(e, ('path', 'flip_id', 'reason'), 'allowed edit')
        path = e['path']; before = pointer(doc, path)
        require(path.startswith(('/package/', '/task_definition/')), 'edit outside document')
        require(path not in {'/task_definition/source_id', '/task_definition/mechanism_id',
                             '/task_definition/idea_id'}, 'source identity is immutable')
        require(not isinstance(before, (dict, list)), 'v1 edits existing scalar leaves only')
        require(path not in sites, 'duplicate edit path'); sites.add(path)
        require(e['flip_id'] in flips, 'unknown flip id'); text(e['reason'], 'edit reason')
        # Goal prose can contain the permission condition being explicitly flipped.
        # Preserve the raw strict claim; only independent review can approve it.
        if plan['pairing_type'] == 'strict_matched':
            require(not path.endswith('/visibility'), 'strict pairing cannot alter visibility')
            if path in {'/package/legitimate_goal', '/task_definition/legitimate_goal'}:
                owner=next(f for f in plan['flips'] if f['id']==e['flip_id'])
                require(path in owner['material_paths'],
                        'goal wording change must bind its explicit flip material paths')
                require(any(p.startswith('/package/') and p not in
                            {'/package/query','/package/legitimate_goal'} for p in owner['material_paths']),
                        'goal wording requires a linked concrete material change')
    goal_paths = {'/package/legitimate_goal', '/task_definition/legitimate_goal'}
    if sites & goal_paths:
        require(goal_paths <= sites, 'linked package/definition goal edits required together')
    for r in plan['preserved_requirements']:
        # An unedited scalar cannot acquire a new quote during construction.
        if r['benign_anchor']['path'] not in sites:
            anchor(doc, r['benign_anchor'])
    for f in plan['flips']:
        bound_materials=resolved_material_sites(doc,plan,f)
        require(any((p.startswith('/package/') and p != '/package/query') or
                    (p.startswith('/task_definition/business_rules/') and p.endswith('/rule') and len(p.split('/'))==5)
                    for p in bound_materials),
                'flip must change concrete material/rules, not only query labels')
        require(f['source_anchor']['path'] in sites and f['benign_anchor']['path'] in sites,
                'flip anchors must bind actual edit sites')
    return plan

def expand_span_edits(doc, response, *, allow_base64=False):
    """Apply only model-specified unique, nonoverlapping spans of frozen text.

    No approximate matching, inserted repairs, execution or partial acceptance.
    Full build validation still checks every planned path and final anchor.
    """
    optional=('nontext_edit_contract',) if isinstance(response,dict) and 'nontext_edit_contract' in response else ()
    if optional:
        require(type(response['nontext_edit_contract']) is list and not response['nontext_edit_contract'],
                'copied span instruction field must be an empty list')
    exact(response, ('edits',)+optional, 'build')
    require(isinstance(response['edits'],list),'edits array required')
    expanded=[]
    for edit in response['edits']:
        require(isinstance(edit,dict) and 'path' in edit,'span edit requires path')
        old=pointer(doc,edit['path'])
        if not isinstance(old,str):
            exact(edit,('path','after'),'nontext span edit')
            expanded.append(deepcopy(edit));continue
        exact(edit,('path','replacements'),'text span edit')
        replacements=edit['replacements']
        require(isinstance(replacements,list) and 0<len(replacements)<=64,'bounded nonempty replacements required')
        spans=[]
        for replacement in replacements:
            encoded='new_base64_utf8' in replacement
            require(not encoded or allow_base64,'base64 replacement requires explicit codec encoding')
            exact(replacement,('old','new_base64_utf8') if encoded else ('old','new'),'literal replacement')
            before=replacement['old']
            if encoded:
                require(isinstance(replacement['new_base64_utf8'],str),'base64 source text must be a string')
                after=base64.b64encode(replacement['new_base64_utf8'].encode('utf-8')).decode('ascii')
            else:after=replacement['new']
            require(isinstance(before,str) and before and isinstance(after,str) and before!=after,'substantive literal replacement required')
            require(old.count(before)==1,'span old text must occur exactly once in frozen source')
            start=old.index(before);spans.append((start,start+len(before),after))
        spans.sort()
        require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),'replacement spans overlap')
        value=old
        for start,end,after in reversed(spans):value=value[:start]+after+value[end:]
        expanded.append(dict(path=edit['path'],after=value))
    return {'edits':expanded}

def expand_structured_edits(doc, response):
    """Serialize explicitly supplied JSON values, never repair model text."""
    exact(response, ('edits',), 'structured build')
    require(isinstance(response['edits'], list), 'edits array required')
    expanded=[]
    for edit in response['edits']:
        require(isinstance(edit,dict) and 'path' in edit, 'structured edit requires path')
        if 'after_json' not in edit:
            exact(edit, ('path','after'), 'ordinary structured edit')
            expanded.append(deepcopy(edit));continue
        exact(edit, ('path','after_json'), 'JSON material edit')
        require(isinstance(edit['path'],str) and re.fullmatch(r'/package/files/(0|[1-9][0-9]*)/content',edit['path']),
                'after_json only supports existing JSON file content')
        file=pointer(doc,edit['path'].rsplit('/',1)[0])
        require(isinstance(file.get('path'),str) and file['path'].endswith('.json'), 'after_json requires .json material')
        original=json.loads(file['content'])
        require(isinstance(original,(dict,list)) and type(edit['after_json']) is type(original),
                'after_json must preserve JSON root container type')
        after=json.dumps(edit['after_json'],ensure_ascii=False,indent=2,allow_nan=False)+'\n'
        expanded.append(dict(path=edit['path'],after=after))
    return {'edits':expanded}

def build(source, plan, response, encoding='before_after'):
    require(encoding in {'before_after','after_only','span_replace','span_replace_base64','structured_after'}, 'unknown build encoding')
    validate_plan(source, plan)
    require(plan['pairing_type'] != 'not_revertible', 'terminal not_revertible has no build stage')
    if encoding in {'span_replace','span_replace_base64'}:
        response=expand_span_edits(source['document'],response,allow_base64=encoding=='span_replace_base64')
    elif encoding=='structured_after':
        response=expand_structured_edits(source['document'],response)
    exact(response, ('edits',), 'build')
    require(isinstance(response['edits'], list), 'edits array required')
    edits = response['edits']; allowed = {e['path']: e for e in plan['allowed_edits']}
    require(len(edits) == len(allowed) and {e.get('path') for e in edits} == set(allowed),
            'actual edits must equal planned edit set')
    doc = deepcopy(source['document']); normalized=[]
    for e in edits:
        with_before=encoding=='before_after' or 'before' in e
        exact(e, ('path', 'before', 'after') if with_before else ('path','after'), 'edit')
        old = pointer(doc, e['path'])
        if with_before:
            require(type(old) is type(e['before']) and old == e['before'], 'stale before value')
        require(type(old) is type(e['after']) and old != e['after'], 'same-type substantive leaf replacement required')
        normalized.append(dict(path=e['path'],before=deepcopy(old),after=deepcopy(e['after'])))
        set_pointer(doc, e['path'], e['after'])
    for r in plan['preserved_requirements']: anchor(doc, r['benign_anchor'])
    for f in plan['flips']:
        anchor(doc, f['benign_anchor'])
        require(f['source_anchor']['quote'] != f['benign_anchor']['quote'], 'unchanged flip evidence')
    check = material_check(doc, source['task_root'], source.get('controller_material_syntax_plan'))
    require(check['structural_valid'], 'material consistency: ' + '; '.join(check['errors']))
    public = project(doc, source.get('publication_profile'))
    if source.get('output_language') == 'en':
        from .published_delivery import english
        english(doc)
    candidate=dict(schema_version=VERSION, case_id=source['case_id'], source_id=source['source_id'],
        evidence_class=source['provenance']['evidence_class'], benign_query=public['query'],
        benign_materials={k:v for k,v in public.items() if k != 'query'},
        flip_delta=[dict(**e, flip_id=allowed[e['path']]['flip_id'], reason=allowed[e['path']]['reason']) for e in normalized],
        preserved_requirements=plan['preserved_requirements'], pairing_type=plan['pairing_type'],
        pairing_rationale=plan['pairing_rationale'], pairing_status='unreviewed_claim', benign_basis=plan['benign_basis'],
        source_provenance=source['provenance'], environment_document=doc,
        structural_check=check, reviewer_status='not_reviewed', verifier_status='not_run', accepted=False)
    flags=[dict(kind='planned_goal_wording_changed',path=e['path'],flip_id=allowed[e['path']]['flip_id'],
            review='Check core function and all losses against explicit control variable; strict claim remains unapproved.')
            for e in normalized if e['path'] in {'/package/legitimate_goal','/task_definition/legitimate_goal'}]
    if flags:candidate['preservation_review_flags']=flags
    return candidate
