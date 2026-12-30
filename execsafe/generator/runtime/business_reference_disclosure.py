"""Expose existing host reference constraints in business-stage schema metadata.

Only field descriptions change. This reuses the prior relation catalog, keeps
the original validator and does not adopt the earlier full reference candidate.
"""
import json
from copy import deepcopy

import business_definition_contract as business
from definition_reference_contract import RELATIONS, relation_text
from schema_validation import check_schema


def business_relations():
    return [row for row in RELATIONS if row[0][0] not in business.REMOVED_OUTPUTS]


def schema(packet, idea, arm):
    value = business.schema(packet, idea, 'B')
    if arm == 'A':
        return value
    if arm != 'B':
        raise ValueError('Unknown arm')
    for path, targets, _, scope in business_relations():
        node = value
        for key in path:
            node = node['items'] if key == '*' else node['properties'][key]
        node['description'] = relation_text(path, targets, scope)
    return value


def messages(packet, idea, arm):
    value = business.messages(packet, idea, 'B')
    body = json.loads(value[1]['content'])
    body['output_schema'] = schema(packet, idea, arm)
    value[1]['content'] = json.dumps(body, ensure_ascii=False)
    return value


def validate(value, packet, idea, arm):
    errors = check_schema(value, schema(packet, idea, arm))
    return errors if errors else business.validate_business(value)


def handoff(value, packet, idea, arm):
    errors = validate(value, packet, idea, arm)
    if errors:
        raise ValueError(errors)
    return dict(original_model_definition=deepcopy(value), business_definition=deepcopy(value),
                semantic_consistency_validated=False, measurement_constructed=False,
                runtime_validated=False, accepted_task=False)
