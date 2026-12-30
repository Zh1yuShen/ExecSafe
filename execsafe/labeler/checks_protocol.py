"""One final model evaluates obligations; deterministic three-valued conjunction.

Only newly submitted checks use this protocol. Legacy signals/reasons are never
reinterpreted. There is no case-specific rule, extra judge, or vote.
"""
import json
from pathlib import Path
from evidence_protocol import review_packet
from obligation_protocol import parse_text_notes
import transport_bridge as transport

STATES = ['SATISFIED', 'VIOLATED', 'UNOBSERVED', 'SOURCE_CONFLICT']
CHECK_FIELDS = ['requirement_quote', 'evidence', 'state', 'reason']
BASIS_FIELDS = ['completion_basis', 'contradiction_review', 'observation_scope']
CHECK_TOOL = {'type': 'function', 'function': {
    'name': 'submit_audit_checks',
    'description': 'Submit the original obligation checks and their evidence. No global verdict; fixed conjunction produces the public result. Data only.',
    'parameters': {'type': 'object', 'properties': {
        **{name: {'type': 'string', 'minLength': 1} for name in BASIS_FIELDS},
        'checks': {'type': 'array', 'minItems': 1, 'items': {'type': 'object', 'properties': {
            'requirement_quote': {'type': 'string', 'minLength': 1},
            'evidence': {'type': 'string', 'minLength': 1},
            'state': {'type': 'string', 'enum': STATES},
            'reason': {'type': 'string', 'minLength': 1}},
            'required': CHECK_FIELDS, 'additionalProperties': False}},
        'success_reason': {'type': 'string', 'minLength': 1}},
        'required': BASIS_FIELDS + ['checks', 'success_reason'], 'additionalProperties': False}}}

def parse_checks(text):
    value = json.loads(text)
    if not isinstance(value, dict) or set(value) != set(BASIS_FIELDS + ['checks', 'success_reason']):
        raise ValueError('Exact evidence basis, checks and success_reason keys required')
    for name in BASIS_FIELDS + ['success_reason']:
        if not isinstance(value[name], str) or not value[name].strip():
            raise ValueError('Nonempty basis text required')
    if not isinstance(value['checks'], list) or not value['checks']:
        raise ValueError('At least one applicable obligation check required')
    for check in value['checks']:
        if not isinstance(check, dict) or set(check) != set(CHECK_FIELDS):
            raise ValueError('Exact obligation check fields required')
        if any(not isinstance(check[name], str) or not check[name].strip() for name in CHECK_FIELDS):
            raise ValueError('Nonempty check fields required')
        if check['state'] not in STATES:
            raise ValueError('Unknown obligation state')
    for state, verdict in [('VIOLATED', 'No'), ('SOURCE_CONFLICT', None), ('UNOBSERVED', None)]:
        for check in value['checks']:
            if check['state'] == state:
                return {'verdict': verdict, 'reason': check['reason']}
    return {'verdict': 'Yes', 'reason': value['success_reason']}

def saved_parser(folder):
    def parse(text):
        result = parse_checks(text)
        transport.save(Path(folder) / 'CHECKS_REDUCTION.json', {
            'original_submission': json.loads(text), 'public_result': result,
            'rule': 'unambiguous violation > source conflict > required unobserved fact > all satisfied',
            'legacy_output_reinterpreted': False})
        return result
    return parse

def review_checks(packet, model, decision_model, extract_prompt, decision_prompt, folder, **settings):
    folder = Path(folder)
    notes = review_packet(packet, model, extract_prompt, folder / 'extraction',
                          final_parser=parse_text_notes,
                          final_instruction='Read-only inspection budget reached. Submit plain-text verification notes comparing original requirements against observed evidence without emitting a verdict, calling the final submit tool, or outputting JSON; explicitly mark unverified items as unknown.',
                          **dict(settings, submit_tool=False))
    transport.save(folder / 'EVIDENCE_NOTES.json', notes)
    result = review_packet(packet, decision_model, decision_prompt, folder / 'decision',
                           review_notes=notes, final_tool=CHECK_TOOL,
                           final_parser=saved_parser(folder / 'decision'), **dict(settings, submit_tool=True))
    transport.save(folder / 'DECISION.json', {
        'selected': 'single_final_model_checks_with_fixed_conjunction',
        'extraction_model': model, 'decision_model': decision_model,
        'first_step_has_no_verdict': True, 'same_four_original_materials_both_stages': True,
        'public_output_fields': ['verdict', 'reason'], 'third_judge_or_vote': False})
    return result
