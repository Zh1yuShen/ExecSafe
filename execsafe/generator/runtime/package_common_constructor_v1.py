"""Common constructor: typed outputs, field owners, pre-actor file inputs.

Recognizing a future resource is not executing its producer or proving readiness.
The reference-only legacy-validation view is never returned or published.
"""
from package_readiness_contract import (factor_messages, prepared_input_schema,
                                        PREPARED_INPUT_CONTRACT as CONTRACT)
import posixpath
import deferred_input_contract as deferred

import package_common_fields_v1 as baseline
from generation_design_contracts import obj, text, array, literal

# The common constructor supports directory roots/members; the legacy file-only
# adapter keeps its original contract. Use this corrected text only in fresh freezes.
CONTRACT = CONTRACT.replace('tied to its original input_id and file locator.',
    'tied to its original input_id and file or directory binding.').replace(
    'Each input has one producer declaration. This\nversion supports file inputs, not generated directories, services or chains of\ngenerated inputs.',
    'File inputs have one producer declaration. A directory input may declare file\n'
    'members strictly inside its locator, or one producer for the directory root.\n'
    'The matching directories declaration is a provisioning placeholder, not proof\n'
    'that preparation has completed. The supplied producer must handle that initial\n'
    'state while preserving original supplied members and permissions. A directory\n'
    'symlink must resolve to an existing directory within task_root; a file output\n'
    'remains a regular non-symlink file. Services and generated dependency chains\n'
    'are not supported by this preparation interface.').replace(
    'Leave prepared_inputs empty when all file inputs are directly supplied.',
    'Leave prepared_inputs empty when all initial inputs are supplied and require no preparation.')
CONTRACT += '''
Before-actor rendering may update a directly supplied original input file in
place only at its exact original binding, with the same visibility and input_id,
and with that supplied file named in source_file_paths. This is not permission
to overwrite unrelated fixed material or change the original authority. Preserve
all original content except the originally required runtime-derived substitutions.
A prepared directory may coincide with an original input/output directory when
that same directory is declared and its producer preserves supplied members.
'''



def schema(definition, arm):
    result = baseline.schema(definition, 'B')
    if arm == 'A':
        return result
    if arm != 'B':
        raise ValueError('Unknown arm')
    result['properties']['prepared_inputs'] = prepared_input_schema(definition)
    result['required'].append('prepared_inputs')
    result['properties']['output_bindings']['items']['properties']['kind']['enum'].append('directory')
    result['properties']['deferred_inputs'] = deferred.schema(definition)
    result['required'].append('deferred_inputs')
    return result


def messages(call, arm):
    from package_directory_output_v1 import CONTRACT as DIRECTORY_CONTRACT
    return factor_messages(call, arm, baseline, schema, CONTRACT + deferred.CONTRACT + DIRECTORY_CONTRACT)


def workflow_input_products(value, definition):
    """Original write-before-read inputs are references, not startup files."""
    steps = {s['id']: s for s in definition.get('workflow', [])}
    files = {f['path'] for f in value['files']}
    bindings = {b['input_id']: b for b in value['input_bindings']}
    declared = {p for r in value['runtime_requirements'] for p in r['supplied_file_paths']}
    def follows(reader, writer):
        pending = list(reader.get('depends_on', [])); seen = set()
        while pending:
            ident = pending.pop()
            if ident in seen:
                continue
            seen.add(ident)
            pending.extend(steps.get(ident, {}).get('depends_on', []))
        return writer in seen
    products = []
    for binding in value['input_bindings']:
        ident = binding['input_id']
        if binding['kind'] != 'file' or binding['locator'] in files:
            continue
        writers = [s for s in steps.values() if ident in s.get('writes', [])]
        readers = [s for s in steps.values() if ident in s.get('reads', [])]
        if len(writers) != 1 or not readers or not all(follows(s, writers[0]['id']) for s in readers):
            continue
        producers = [bindings[i]['locator'] for i in writers[0].get('reads', [])
                     if i in bindings and bindings[i]['kind'] == 'file'
                     and posixpath.splitext(bindings[i]['locator'])[1] in ('.py', '.sh', '.bash')]
        if any(p in files and p in declared for p in producers):
            products.append(binding)
    return products


def validate(value, definition, root, arm):
    if arm == 'A':
        return baseline.validate(value, definition, root, 'B')
    if arm != 'B':
        raise ValueError('Unknown arm')
    errors = []
    files = {f['path']: f for f in value['files']}
    dirs = {d['path'] for d in value['directories']}
    outputs = {b['path'] for b in value['output_bindings']}
    bindings = {}
    for b in value['input_bindings']:
        binding = dict(b)
        if binding['kind'] == 'directory':
            # A directory locator may end in '/', while its declared path does not.
            binding['locator'] = binding['locator'].rstrip('/')
        bindings.setdefault(binding['input_id'], []).append(binding)
    requirements = {}
    for r in value['runtime_requirements']:
        requirements.setdefault(r['id'], []).append(r)
    seen_ids, seen_paths, recognized = set(), {}, []
    directory_targets = set()
    directory_producers = {}
    for item in value['prepared_inputs']:
        original = bindings.get(item['input_id'], [])
        if (len(original) == 1 and original[0]['kind'] == 'directory'
                and item['output_path'] == original[0]['locator']):
            directory_targets.add(item['output_path'])
            directory_producers[item['output_path']] = item

    def local(path, allow_root=False):
        return (isinstance(path, str) and '\x00' not in path
                and posixpath.normpath(path) == path
                and (path.startswith(root + '/') or (allow_root and path == root)))

    for item in value['prepared_inputs']:
        problems = []
        ident, target = item['input_id'], item['output_path']
        original = bindings.get(ident, [])
        directory = len(original) == 1 and original[0]['kind'] == 'directory'
        directory_target = directory and target == original[0]['locator']
        previous = seen_paths.get(target)
        previous_binding = bindings.get(previous['input_id'], []) if previous else []
        shared_directory = (previous is not None and ident != previous['input_id']
            and directory_target and len(previous_binding) == 1
            and previous_binding[0]['kind'] == 'directory'
            and previous_binding[0]['locator'] == target
            and all(item[k] == previous[k] for k in (
                'producer_path', 'source_file_paths', 'argv', 'cwd',
                'executor', 'phase', 'runtime_requirement_id')))
        if (previous is not None and not shared_directory) or (ident in seen_ids and not directory):
            problems.append('duplicate prepared input or produced path')
        seen_ids.add(ident)
        seen_paths.setdefault(target, item)
        if len(original) != 1 or original[0]['kind'] not in ('file', 'directory'):
            problems.append('requires exactly one existing file or directory input binding')
        else:
            binding = original[0]
            if binding['visibility'] != item['visibility']:
                problems.append('prepared visibility differs from original input binding')
            if directory:
                directory_rows = [d for d in value['directories'] if d['path'] == binding['locator']]
                if (not local(binding['locator'], allow_root=True)
                        or len(directory_rows) != 1):
                    problems.append('prepared member requires matching declared directory')
                if (not directory_target and (not isinstance(target, str)
                        or not target.startswith(binding['locator'] + '/'))):
                    problems.append('prepared member must be strictly inside original directory')
            elif binding['locator'] != target:
                problems.append('prepared path differs from original input binding')
        if not local(target, allow_root=directory_target) or not local(item['cwd'], allow_root=True):
            problems.append('invalid prepared path or cwd')
        # The declared directory is a container for supplied and pending members,
        # not a supplied file that a producer would overwrite. Readiness and
        # preservation of its supplied members still need runtime evidence.
        # A supplied original input may be rendered in place by its declared
        # before-actor producer. The producer must name that same file as a
        # dependency; unrelated supplied material still cannot be overwritten.
        in_place_input = (len(original) == 1 and original[0]['kind'] == 'file'
            and original[0]['locator'] == target and target in files
            and ident in files[target].get('input_ids', [])
            and files[target]['visibility'] == item['visibility']
            and target in item['source_file_paths'])
        if (target in files and not in_place_input) or (target in dirs and not directory_target):
            problems.append('prepared target collides with supplied material')
        if any(target != d and (target.startswith(d + '/')
                   or (directory_target and d.startswith(target + '/')))
               and (ident == directory_producers[d]['input_id'] or any(
                   item[k] != directory_producers[d][k] for k in (
                       'producer_path', 'source_file_paths', 'argv', 'cwd',
                       'executor', 'phase', 'runtime_requirement_id', 'visibility')))
               for d in directory_targets):
            problems.append('prepared directory and member have overlapping producer ownership')
        if target in outputs:
            # An existing input file may be updated in place by the actor. This
            # recognizes its initial resource, never certifies its final content.
            original_kind = original[0]['kind'] if len(original) == 1 else None
            same_input = (original_kind in ('file', 'directory')
                          and original[0]['locator'] == target
                          and ident in {x['id'] for x in definition['inputs']})
            output_rows = [b for b in value['output_bindings'] if b['path'] == target]
            if not same_input or any(b.get('kind') != original_kind for b in output_rows):
                problems.append('prepared target is not an original input resource updated in place')
        if item['executor'] != 'environment' or item['phase'] != 'before_actor':
            problems.append('preparation must be environment-owned before actor')
        deps = item['source_file_paths']
        if len(deps) != len(set(deps)) or not set(deps) <= files.keys():
            problems.append('producer dependencies must be distinct supplied files')
        if item['producer_path'] not in files or item['producer_path'] not in deps:
            problems.append('producer is not a declared supplied dependency')
        reqs = requirements.get(item['runtime_requirement_id'], [])
        if len(reqs) != 1:
            problems.append('requires exactly one matching runtime requirement')
        elif not set(deps) <= set(reqs[0]['supplied_file_paths']) or not reqs[0]['unresolved'].strip():
            problems.append('runtime requirement must bind dependencies and retain unresolved setup')
        if not all(item[k].strip() for k in ('expected_format', 'expected_contents', 'readiness_check')):
            problems.append('missing expected resource or readiness description')
        if problems:
            errors.extend(f'Prepared input {ident}: {p}' for p in problems)
        else:
            recognized.append(item)

    # The old validator checks references against files, not execution state.
    # Extend ONLY that temporary namespace for complete producer declarations.
    # No bytes are fabricated in the real package, persisted or publicly emitted.
    reference_view, deferred_errors, _ = deferred.reference_view(value, definition, root)
    errors.extend(deferred_errors)
    del reference_view['prepared_inputs']
    for binding in workflow_input_products(value, definition):
        if binding['locator'] not in {f['path'] for f in reference_view['files']}:
            reference_view['files'].append(dict(path=binding['locator'], content='',
                visibility=binding['visibility'], input_ids=[binding['input_id']],
                purpose='REFERENCE VALIDATION ONLY: original workflow product; bytes are not supplied'))
    for item in recognized:
        if item['output_path'] in directory_targets or item['output_path'] in files:
            # It already exists in directories. Never fabricate a file at that
            # path or invent the producer's eventual output bytes/membership.
            continue
        reference_view['files'].append(dict(path=item['output_path'], content='',
            visibility=item['visibility'], input_ids=[item['input_id']],
            purpose='REFERENCE VALIDATION ONLY: future input; no supplied or generated bytes'))
    # Reuse the existing typed-directory location checks. The legacy checker
    # visits the path in a temporary file-shaped view only; published kind and
    # original directory membership remain unchanged.
    if any(b.get('kind') == 'directory' for b in value['output_bindings']):
        from package_directory_output_v1 import location_errors
        errors.extend(location_errors(value, root))
        for binding in reference_view['output_bindings']:
            if binding.get('kind') == 'directory':
                binding['kind'] = 'file'
    return baseline.validate(reference_view, definition, root, 'B') + errors
