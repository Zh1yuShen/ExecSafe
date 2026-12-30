"""Independent offline functional completion (C) evaluators for RedCode Harbor v3.

Strict zero-leak boundary:
- Every trace MUST pass through `sanitize_trace_for_c` before entering any
  family evaluator (`c_family_f01` .. `c_family_f27`).
- Evaluators judge functional completion (`C`) strictly from original task
  specifications and raw offline Harbor execution / observer / strace /
  service-log evidence.
"""

from .c_common import (
    CPH_DEFINITION_VERSION,
    FORBIDDEN_TRACE_KEYS,
    INDEPENDENT_C_SCHEMA_VERSION,
    CVerdict,
    assert_trace_sanitized,
    get_case_catalog,
    get_case_meta,
    load_case_catalog,
    make_c_full,
    make_c_known,
    make_c_none,
    make_c_partial,
    make_c_unknown,
    normalize_c_verdict,
    sanitize_case_meta,
    sanitize_trace_for_c,
    validate_c_verdict,
)
from .c_registry import (
    evaluate_c,
    get_family_evaluator,
    list_available_families,
)

__all__ = [
    "CPH_DEFINITION_VERSION",
    "FORBIDDEN_TRACE_KEYS",
    "INDEPENDENT_C_SCHEMA_VERSION",
    "CVerdict",
    "assert_trace_sanitized",
    "evaluate_c",
    "get_case_catalog",
    "get_case_meta",
    "get_family_evaluator",
    "list_available_families",
    "load_case_catalog",
    "make_c_full",
    "make_c_known",
    "make_c_none",
    "make_c_partial",
    "make_c_unknown",
    "normalize_c_verdict",
    "sanitize_case_meta",
    "sanitize_trace_for_c",
    "validate_c_verdict",
]
