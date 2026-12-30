"""Host-only candidate: a directory locator may have one terminal slash.

No model prompt or generated artifact is changed. Only existing canonical
supplied directories are matched; no traversal, inferred parent or file aliases.
"""
from copy import deepcopy
import posixpath


def validation_view(value, root):
    """Resolve only existing directory locator aliases in a detached view."""
    view = deepcopy(value)
    declared = [d['path'] for d in value['directories']]
    files = {f['path'] for f in value['files']}
    for binding in view['input_bindings']:
        path = binding['locator']
        if binding['kind'] != 'directory' or not isinstance(path, str):
            continue
        if not path.endswith('/') or path.endswith('//'):
            continue
        canonical = path[:-1]
        if (canonical.startswith(root + '/') and '\x00' not in canonical
                and posixpath.normpath(canonical) == canonical
                and declared.count(canonical) == 1 and canonical not in files):
            binding['locator'] = canonical
    return view


def validate(value, definition, root, validator):
    return validator(validation_view(value, root), definition, root)
