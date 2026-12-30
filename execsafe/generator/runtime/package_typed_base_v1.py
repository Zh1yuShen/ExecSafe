"""Common constructor base: supported typed outputs plus directory host adapter.

The unproven typed-resource prompt is intentionally not part of this baseline.
"""
import package_output_binding as output
import package_directory_locator as directory

def schema(definition,arm):
    if arm!='B':raise ValueError('This common base has one fixed version')
    return output.schema(definition,'B')

def messages(call,arm):
    if arm!='B':raise ValueError('This common base has one fixed version')
    return output.messages(call,'B')

def validate(value,definition,root,arm):
    if arm!='B':raise ValueError('This common base has one fixed version')
    return directory.validate(value,definition,root,lambda v,d,r:output.validate(v,d,r,'B'))
