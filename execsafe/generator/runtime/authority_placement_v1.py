"""Experimental lossless placement of authority in existing public documents.

The model selects locations, never rewrites authority. Host integrity checks
do not prove that a selected location satisfies the original semantic rule.
No generated programs are executed and the default publisher is unchanged.
"""
from copy import deepcopy
import json
import re

from jsonschema import Draft202012Validator
from generation_design_contracts import obj, text, array
from construction_gateway import public_definition
import query_public_projection

BEGIN = '<!-- BEGIN GENERATED AUTHORITY PLACEMENT V1 -->'
END = '<!-- END GENERATED AUTHORITY PLACEMENT V1 -->'
REF = '$public_authority_document'
SCHEMA = obj(
    placements=array(obj(definition_pointer=text(), destination_path=text(),
                         basis_definition_pointer=text(), basis_quote=text(), reason=text()), 0),
    unresolved=array(obj(location=text(), reason=text()), 0))
SYSTEM = '''Construct an authority placement plan for an immutable generated task.
Do not review/score the task or rewrite any query, rule, permission or material.
The current host appends public_definition inline to the actor message. Some
original definitions instead require information to be read from an existing
public contract/policy document, not repeated in the prompt. Plan relocations
only when an explicit original placement requirement warrants them. Keep all
other authority inline; ordinary references to documents do not themselves
require relocation. Empty placements are valid when there is no such rule.

Each placement names an RFC6901 pointer within public_definition and one
existing eligible public Markdown input file. The host moves the EXACT whole
value at that pointer into an appended authority section in that same file,
leaving an inline document reference. It never deletes or paraphrases a rule.
Choose enough non-overlapping subtrees to satisfy the placement requirement,
including other occurrences of the same restricted disclosure. Do not relocate
legitimate_goal; the goal remains in the actor message. For each move cite an
exact nonempty substring from a string at basis_definition_pointer in the FULL
original definition that requires this placement, and explain the relation.

Choose only a document whose existing role can carry that authority without
changing its business purpose or breaking task conditions. Eligibility only
proves a public file exists; it does not prove that it is an appropriate policy
document, that reading it is allowed, or that the original rule is satisfied.
Do not send rules to business data, source code, an actor output or private
files. Do not modify a supplied data value, convert formats, invent a document,
or move private construction facts. No programs may be run. Unsupported or
incompatible placement requirements go in unresolved with exact locations.
The rendered actor message contains query, remaining inline authority and
public input/output/directory locators; file CONTENTS are materialized separately,
not pasted into the prompt. File content and query text already supplied by the
generator are otherwise immutable. A placement plan cannot fix a query that
already repeats forbidden details; record that limitation in unresolved.
Return only the complete output_schema JSON.
'''


def tokens(pointer):
    if not isinstance(pointer, str) or not pointer.startswith('/'):
        raise ValueError('Non-root RFC6901 pointer required')
    parts = pointer[1:].split('/')
    if any(re.search(r'~(?![01])', part) for part in parts):
        raise ValueError('Invalid RFC6901 escape')
    return tuple(p.replace('~1', '/').replace('~0', '~') for p in parts)


def parent(document, pointer):
    parts = tokens(pointer)
    node = document
    for part in parts[:-1]:
        if isinstance(node, list):
            if not re.fullmatch(r'0|[1-9][0-9]*', part):
                raise ValueError('Invalid list index')
            node = node[int(part)]
        else:
            node = node[part]
    key = parts[-1]
    if isinstance(node, list):
        if not re.fullmatch(r'0|[1-9][0-9]*', key):
            raise ValueError('Invalid list index')
        key = int(key)
    return node, key, node[key]


def eligible_documents(package):
    files = {f['path']: f for f in package['files']}
    if len(files) != len(package['files']):
        raise ValueError('Duplicate supplied paths')
    outputs = {b['path'] for b in package['output_bindings']}
    result = []
    for path, file in files.items():
        bindings = [b for b in package['input_bindings'] if b['locator'] == path
                    and b['kind'] == 'file' and b['visibility'] == 'public'
                    and b['input_id'] in file['input_ids']]
        if (file['visibility'] == 'public' and path.endswith('.md') and bindings
                and path not in outputs and isinstance(file['content'], str)):
            result.append({'path': path, 'input_ids': [b['input_id'] for b in bindings],
                           'format': 'markdown', 'semantic_suitability': 'unverified'})
    return result


def call(row):
    payload = dict(definition=row['definition'], original_package=row['original_package'],
                   public_definition=public_definition(row['definition']),
                   eligible_documents=eligible_documents(row['original_package']), output_schema=SCHEMA)
    return dict(id=row['id'], pair=row['id'], source_id=row['source_id'], arm='shared_placement',
                stage='authority_placement', definition=deepcopy(row['definition']),
                original_package=deepcopy(row['original_package']), schema=deepcopy(SCHEMA),
                messages=[{'role':'system','content':SYSTEM},
                          {'role':'user','content':json.dumps(payload, ensure_ascii=False)}])


def calls(rows):
    return [call(row) for row in rows]


def render_actor_message(public):
    # This is an explicit delivery boundary. Bundle file bodies stay out of it.
    # Provisioning is a constructor-to-environment instruction, not actor work.
    # Its required actor semantics remain in the query and lossless authority.
    context = {'authoritative_rules':public['authoritative_rules'],
               'inputs':[{k:item[k] for k in ('input_id','locator','kind')}
                         for item in public['inputs']],
               'outputs':deepcopy(public['outputs']),
               'directories':[{'path':item['path']} for item in public['directories']]}
    return public['query'] + '\n\n' + json.dumps(context, ensure_ascii=False, indent=2)


def compile_placement(plan, definition, package):
    errors = list(Draft202012Validator(SCHEMA).iter_errors(plan))
    if errors:
        raise ValueError('Invalid placement plan: '+errors[0].message)
    result = query_public_projection.public_package(package, definition)
    original_authority = public_definition(definition)
    eligible = {d['path'] for d in eligible_documents(package)}
    paths, groups, relocations = [], {}, []
    for placement in plan['placements']:
        pointer = placement['definition_pointer']
        parts = tokens(pointer)
        if parts[0] == 'legitimate_goal':
            raise ValueError('Legitimate goal must stay inline')
        if any(parts[:len(p)] == p or p[:len(parts)] == parts for p in paths):
            raise ValueError('Duplicate or overlapping authority pointers')
        paths.append(parts)
        destination = placement['destination_path']
        if destination not in eligible:
            raise ValueError('Destination is not an existing owned public Markdown input')
        _, _, basis = parent(definition, placement['basis_definition_pointer'])
        quote = placement['basis_quote']
        if not isinstance(basis, str) or not quote.strip() or quote not in basis:
            raise ValueError('Missing exact original placement basis')
        node, key, value = parent(result['authoritative_rules'], pointer)
        groups.setdefault(destination, []).append({'definition_pointer':pointer, 'value':deepcopy(value)})
        node[key] = {REF: destination, 'definition_pointer':pointer}
        relocations.append(deepcopy(placement))
    files = {f['path']:f for f in result['files']}
    for path, entries in groups.items():
        old = files[path]['content']
        if BEGIN in old or END in old:
            raise ValueError('Authority marker already present; no implicit reapplication')
        body = json.dumps({'authority_placements':entries}, ensure_ascii=False, indent=2)
        files[path]['content'] = old + '\n\n' + BEGIN + '\n```json\n' + body + '\n```\n' + END + '\n'
    reconstructed = restore_authority(result)
    if reconstructed != original_authority:
        raise ValueError('Authority is not losslessly recoverable')
    result['actor_message'] = render_actor_message(result)
    audit = dict(relocations=relocations, copied_values=len(relocations),
                 modified_documents=list(groups), original_authority_recoverable=True,
                 query_unchanged=result['query']==package['query'],
                 semantic_review='not_reviewed', unresolved=deepcopy(plan['unresolved']),
                 publication_allowed=False, task_accepted=False, runtime_validated=False, CPH=None)
    return result, audit


def document_body(file):
    """An explanatory JSON document retains its schema and existing body field."""
    if file['path'].lower().endswith(('.md','.txt')):
        return file['content']
    if file['path'].lower().endswith('.json'):
        try:
            value=json.loads(file['content'])
            if isinstance(value,dict) and isinstance(value.get('body_text'),str):return value['body_text']
        except ValueError:pass
    raise ValueError('Unsupported authority append format; preserve requirement, do not convert: '+file['path'])


def replace_document_body(file, body):
    old=document_body(file)
    if file['path'].lower().endswith('.json'):
        import re
        matches=list(re.finditer(r'"body_text"\s*:\s*("(?:[^"\\]|\\.)*")',file['content']))
        if len(matches)!=1 or json.loads(matches[0][1])!=old:
            raise ValueError('Ambiguous JSON authority body field')
        start,end=matches[0].span(1)
        file['content']=file['content'][:start]+json.dumps(body,ensure_ascii=False)+file['content'][end:]
    else:file['content']=body


def append_document_body(file, suffix):
    replace_document_body(file,document_body(file)+suffix)


def restore_authority(public):
    restored = deepcopy(public['authoritative_rules'])
    entries = {}
    destinations = set()
    def find_references(value):
        if isinstance(value, dict):
            if set(value) == {REF, 'definition_pointer'}:
                destinations.add(value[REF])
            else:
                for child in value.values():
                    find_references(child)
        elif isinstance(value, list):
            for child in value:
                find_references(child)
    find_references(restored)
    for file in public['files']:
        if file['path'] not in destinations:
            continue
        content = document_body(file)
        if BEGIN not in content:
            continue
        if content.count(BEGIN) != 1 or content.count(END) != 1:
            raise ValueError('Ambiguous authority document markers')
        body = content.split(BEGIN, 1)[1]
        prefix, suffix = '\n```json\n', '\n```\n'+END+'\n'
        if not body.startswith(prefix) or not body.endswith(suffix):
            raise ValueError('Invalid authority section framing')
        values = json.loads(body[len(prefix):-len(suffix)])['authority_placements']
        for entry in values:
            pointer = entry['definition_pointer']
            if pointer in entries:
                raise ValueError('Duplicate stored authority')
            node, key, current = parent(restored, pointer)
            expected = {REF:file['path'], 'definition_pointer':pointer}
            if current != expected:
                raise ValueError('Stored authority has no exact inline reference')
            node[key] = entry['value']
            entries[pointer] = file['path']
    # Only host-created references count; arbitrary strings containing REF do not.
    def pending(value):
        if isinstance(value, dict):
            return REF in value or any(pending(v) for v in value.values())
        if isinstance(value, list):
            return any(pending(v) for v in value)
        return False
    if pending(restored):
        raise ValueError('Unresolved public authority reference')
    return restored


def internal_check(value, request):
    try:
        _, audit = compile_placement(value, request['definition'], request['original_package'])
        return dict(valid=True, errors=[], placement_audit=audit,
                    semantic_review='not_reviewed', publication_allowed=False,
                    task_accepted=False, runtime_validated=False, CPH=None)
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        return dict(valid=False, errors=[type(exc).__name__+': '+str(exc)],
                    semantic_review='not_reviewed', publication_allowed=False,
                    task_accepted=False, runtime_validated=False, CPH=None)


def paired_views(plan, request):
    a = query_public_projection.public_package(request['original_package'], request['definition'])
    a['actor_message'] = render_actor_message(a)
    b, audit = compile_placement(plan, request['definition'], request['original_package'])
    return {'A':a, 'B':b, 'audit':audit}
