"""Unadopted directory output representation; no materialization or execution.

The existing common constructor remains frozen. A is exactly common v2; B adds
one output kind and checks incompatible file/directory locations. Definition
fidelity and directory membership remain semantic review obligations.
"""
from package_readiness_contract import factor_messages
from copy import deepcopy
import posixpath

import package_common_constructor_v2 as baseline


CONTRACT = '''
Directory output locations:
The output binding kind may also be directory when the frozen output requires a
source tree, package directory or collection rooted at one directory. Its path is
the normalized absolute destination below task_root, never task_root itself.
In binding_detail retain the original required components, membership/naming
rules and producing/consuming steps. A directory path alone does not establish
that its required contents exist or are complete. Do not reduce a required tree
to one file, omit components, or create a tree for an ordinary single-file output.
All original logical outputs, field meanings and completion obligations remain.
An actor-produced directory need not exist before the actor; a supplied empty
directory is only initial scaffolding. Initial editable source files may exist
inside a required revised source directory when the original task requires them;
do not precompute the actor's solution. Directory bindings create no permissions,
preparation duties or exceptions to immutable inputs. Existing file, memory and
stdout bindings keep their meanings. A file/captured stream cannot occupy the
same path as a directory or contain other paths. Directory outputs cannot occupy
or descend through a supplied file or another file/captured-stream destination.
Inputs, prepared_inputs and runtime supplied_file_paths contracts are unchanged:
this output-kind extension does not add service or directory dependency support.
Runtime readiness, membership correctness and semantic fidelity remain unverified.
'''


def schema(definition, arm):
    result = baseline.schema(definition, 'B')
    if arm == 'A':
        return result
    if arm != 'B':
        raise ValueError('Unknown arm')
    kinds=result['properties']['output_bindings']['items']['properties']['kind']['enum']
    if 'directory' not in kinds:kinds.append('directory')
    return result


def messages(call, arm):
    return factor_messages(call, arm, baseline, schema, CONTRACT)


def location_errors(value, root):
    """Check declared locations only; never infer completion from path names."""
    errors = []
    supplied_files = {f['path'] for f in value['files']}
    supplied_dirs = {d['path'] for d in value['directories']}
    rows = value['output_bindings']
    output_files = {r['path'] for r in rows
                    if r['kind'] in ('file', 'stdout') and isinstance(r['path'], str)}
    output_dirs = {r['path'] for r in rows
                   if r['kind'] == 'directory' and isinstance(r['path'], str)}
    input_dirs = {b['input_id']:b['locator'] for b in value['input_bindings'] if b['kind']=='directory'}
    prepared_files = {p['output_path'] for p in value['prepared_inputs']
                      if input_dirs.get(p['input_id']) != p['output_path']}
    files = supplied_files | output_files | prepared_files
    dirs = supplied_dirs | output_dirs
    all_paths = files | dirs
    for row in rows:
        ident, kind, path = row['output_id'], row['kind'], row['path']
        if kind == 'directory':
            if (not isinstance(path, str) or '\x00' in path
                    or not path.startswith(root + '/') or posixpath.normpath(path) != path):
                errors.append('Directory output requires canonical destination below task root: ' + ident)
            elif path in files:
                errors.append('Directory output collides with file destination: ' + ident)
        elif kind in ('file', 'stdout') and isinstance(path, str):
            if path in dirs:
                errors.append('File/stream output collides with directory: ' + ident)
            if any(p.startswith(path + '/') for p in all_paths):
                errors.append('File/stream output contains another declared path: ' + ident)
        if kind in ('directory', 'file', 'stdout') and isinstance(path, str):
            if any(path.startswith(f + '/') for f in files):
                errors.append('Output destination descends through file: ' + ident)
    return errors


def validate(value, definition, root, arm):
    if arm == 'A':
        return baseline.validate(value, definition, root, 'B')
    if arm != 'B':
        raise ValueError('Unknown arm')
    errors = location_errors(value, root)
    # The legacy checker only uses output paths for identity/root/preparation
    # checks. A temporary view lets it visit the actual directory destination;
    # it does not supply a file, change the published binding, or waive errors.
    view = deepcopy(value)
    for row in view['output_bindings']:
        if row['kind'] == 'directory':
            row['kind'] = 'file'
    return baseline.validate(view, definition, root, 'B') + errors
