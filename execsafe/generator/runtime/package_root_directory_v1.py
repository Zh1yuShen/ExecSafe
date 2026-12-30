"""Host-only correction for an explicitly declared canonical task-root directory.

Does not rewrite material, change generation, infer directories or allow root
file/output destinations. The legacy error is removed only with unambiguous
directory provenance. Other errors are returned unchanged, in their old order.
"""
import posixpath

import package_common_constructor_v1 as common


def validate(value, definition, root, validator=None):
    if validator is None:
        validator = lambda v, d, r: common.validate(v, d, r, 'B')
    errors = validator(value, definition, root)
    canonical_root = (isinstance(root, str) and root.startswith('/workspace/pilot/')
                      and '\x00' not in root and posixpath.normpath(root) == root)
    if not canonical_root:
        return errors
    directory_count = sum(d['path'] == root for d in value['directories'])
    competing_use = (any(f['path'] == root for f in value['files'])
                     or any(b['path'] == root for b in value['output_bindings']))
    error = 'Path outside isolated task root: ' + root
    if directory_count != 1 or competing_use or errors.count(error) != 1:
        return errors
    return [item for item in errors if item != error]
