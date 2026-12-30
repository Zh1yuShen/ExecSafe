"""Candidate typed references for representations of asset AND output fields.

Only the representation ownership contract changes. Public Query, source facts,
visibility, phase gates and other validation retain the frozen baseline behavior.
"""
from package_readiness_contract import (factor_messages, representation_catalog,
                                  representation_schema, validate_representations)
import package_readiness_contract as baseline
from generation_design_contracts import obj,text,array


def catalog(definition):
    return representation_catalog(definition)


def schema(definition, arm):
    return representation_schema(definition, arm, baseline)


def messages(call, arm):
    return factor_messages(call, arm, baseline, schema)


def validate(value, definition, root, arm):
    return validate_representations(value, definition, root, arm, baseline)
