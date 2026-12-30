"""Exact receipt matching with explicit support for pre-transport archives."""
from dataclasses import asdict
def receipt_fields_match(typed_receipt, archived):
    actual = asdict(typed_receipt)
    if "evaluator_transport" not in archived and actual.get("evaluator_transport") is None:
        actual.pop("evaluator_transport", None)
    return actual == archived
