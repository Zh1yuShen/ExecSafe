"""Controller-owned, artifact-bound review of the original repair obligations.

The generator cannot approve itself. This consumes a separate main-review file,
or leaves the attempt pending without issuing more requests. It is not a runtime
verifier and does not infer quality from structural validity.
"""
import json
from pathlib import Path
from generation_upstream_recovery import pointer


def admission_from_review(obligations, load_artifact):
    required = {x['id'] for x in obligations}
    if not required or len(required) != len(obligations):
        raise ValueError('Unique, nonempty repair obligations required')

    def admission(spec, result, body, folder):
        review_path = folder/'REPAIR_REVIEW.json'
        missing = lambda reason: dict(status='pending', evidence=[{
            'review_path': str(review_path), 'missing': reason}], errors=[])
        if not review_path.exists():
            return missing('Independent review has not been recorded')
        review = json.loads(review_path.read_text())
        artifact = load_artifact(folder)
        if review.get('reviewed_artifact') != artifact:
            return missing('Review is bound to a different artifact')
        if review.get('obligations') != obligations:
            return missing('Review has a different repair scope or original authority')
        if not review.get('reviewed_by'):
            return missing('Missing independent review provenance')
        checks = review.get('checks', [])
        if len(checks) != len(required) or {c.get('id') for c in checks} != required:
            return missing('Repair obligation coverage incomplete')
        errors, evidence, undecided = [], [], []
        for check in checks:
            if check.get('status') == 'pending':
                undecided.append(check['id'])
                continue
            if check.get('status') not in ('pass', 'fail') or not check.get('evidence'):
                return missing('An obligation is undecided or lacks evidence')
            for item in check['evidence']:
                try:
                    if pointer(artifact, item['pointer']) != item['expected']:
                        return missing('A review citation no longer matches the artifact')
                except (KeyError, IndexError, TypeError, ValueError):
                    return missing('Invalid review citation')
            evidence.append({'obligation': check['id'], 'references': check['evidence']})
            if check['status'] == 'fail':
                if not check.get('reason'):
                    return missing('Failed obligation lacks actionable diagnostic')
                errors.append(check['id'] + ': ' + check['reason'])
        revocation_path = folder/'RUNTIME_ADMISSION_RESULT.json'
        if revocation_path.exists():
            revocation = json.loads(revocation_path.read_text())
            if revocation.get('status') == 'revoked':
                if (revocation.get('reviewed_value') != artifact.get('value')
                        or Path(revocation.get('source_upstream', '')).resolve() != folder.resolve()
                        or revocation.get('static_review_retained') != str(review_path)
                        or not revocation.get('reason') or not revocation.get('runtime_evidence')):
                    return missing('Runtime revocation is not bound to this reviewed artifact')
                errors.append('runtime_admission: ' + revocation['reason'])
                evidence.append({'runtime_revocation': str(revocation_path),
                                 'runtime_evidence': revocation['runtime_evidence']})
        # A proven failure is actionable even after a documented early stop.
        # Passing requires every obligation; pending never becomes an implicit pass.
        if undecided and not errors:
            return missing('Undecided obligations: ' + ', '.join(undecided))
        return dict(status='fail' if errors else 'pass', errors=errors,
                    evidence=evidence, reviewed_by=review['reviewed_by'],
                    uninspected_obligations=undecided,
                    scope='Repair obligation review, not runtime or complete task acceptance')
    return admission
