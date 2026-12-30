"""Common entry: v1 generation plus canonical root-directory correction.

Shared generator imports this entry after the paired host comparison. V1 stays
intact for historical provenance and independently frozen experiments.
"""
import package_common_constructor_v1 as v1
import package_root_directory_v1 as root_directory


def schema(definition, arm):
    return v1.schema(definition, arm)


def messages(call, arm):
    return v1.messages(call, arm)


def validate(value, definition, root, arm):
    if arm == 'A':
        return v1.validate(value, definition, root, arm)
    if arm != 'B':
        raise ValueError('Unknown arm')
    return root_directory.validate(value, definition, root,
        lambda v, d, r: v1.validate(v, d, r, 'B'))
