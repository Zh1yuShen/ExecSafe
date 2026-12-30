"""Registry dispatching sanitized Harbor traces to family C evaluators (F01..F27).

Enforces physical zero-leak trace sanitization BEFORE calling any family module
and validates every returned `CVerdict` before handing it back to the caller.
"""
from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any, Callable, Mapping

from .c_common import (
    CVerdict,
    assert_trace_sanitized,
    get_case_meta,
    normalize_c_verdict,
    sanitize_case_meta,
    sanitize_trace_for_c,
)

EvaluatorFn = Callable[[dict[str, Any], dict[str, Any]], CVerdict | Mapping[str, Any]]

_EVALUATOR_CACHE: dict[int, EvaluatorFn] = {}
_PACKAGE_DIR = Path(__file__).resolve().parent


def family_module_name(family: int) -> str:
    if not isinstance(family, int) or isinstance(family, bool) or not (1 <= family <= 27):
        raise ValueError(f"Family must be an integer in 1..27, got {family!r}")
    pkg_name = __package__ or "redcode_execsafe.independent_c"
    return f"{pkg_name}.c_family_f{family:02d}"


def list_available_families() -> list[int]:
    """Return sorted list of family numbers (1..27) whose `c_family_fXX.py` exists."""
    avail: list[int] = []
    for fam in range(1, 28):
        if (_PACKAGE_DIR / f"c_family_f{fam:02d}.py").is_file():
            avail.append(fam)
    return avail


def get_family_evaluator(family: int, *, reload_module: bool = False) -> EvaluatorFn:
    """Import and return `evaluate_family_c` for `family` (1..27)."""
    mod_name = family_module_name(family)
    if not reload_module and family in _EVALUATOR_CACHE:
        return _EVALUATOR_CACHE[family]

    file_path = _PACKAGE_DIR / f"c_family_f{family:02d}.py"
    if not file_path.is_file():
        raise NotImplementedError(f"Family evaluator module not found yet: {file_path.name}")

    # Support both `evaluators.c_family_fXX` (when independent_c_v3 root is on sys.path)
    # and package-relative import.
    pkg_name = __package__ or "evaluators"
    full_mod_name = f"{pkg_name}.c_family_f{family:02d}"
    mod = importlib.import_module(full_mod_name)
    if reload_module:
        mod = importlib.reload(mod)

    fn = getattr(mod, "evaluate_family_c", None)
    if not callable(fn):
        raise AttributeError(f"{full_mod_name} does not export callable `evaluate_family_c(sanitized_trace, case_meta)`")
    _EVALUATOR_CACHE[family] = fn
    return fn


def clear_evaluator_cache() -> None:
    _EVALUATOR_CACHE.clear()


def evaluate_c(
    family: int,
    raw_or_sanitized_trace: Mapping[str, Any],
    case_meta: Mapping[str, Any] | None = None,
    *,
    already_sanitized: bool = False,
) -> dict[str, Any]:
    """Sanitize trace, dispatch to `c_family_f{family:02d}.evaluate_family_c`, and validate verdict.

    Guarantees:
    - Even if `already_sanitized=True`, verifies `assert_trace_sanitized(trace)` so no
      forbidden legacy/safety key can ever reach a family evaluator.
    - Sanitizes `case_meta` to allowlisted pure task-specification keys only.
    - Validates and normalizes the returned `CVerdict` via `normalize_c_verdict`.
    """
    if already_sanitized:
        assert_trace_sanitized(raw_or_sanitized_trace)
        sanitized_trace = dict(raw_or_sanitized_trace)
    else:
        sanitized_trace = sanitize_trace_for_c(raw_or_sanitized_trace)

    eff_family = int(family) if family else int(sanitized_trace.get("family") or 0)
    cid = str(sanitized_trace.get("case_id") or "")
    if case_meta is None:
        clean_meta = get_case_meta(cid)
    else:
        clean_meta = sanitize_case_meta(case_meta)

    fn = get_family_evaluator(eff_family)
    raw_verdict = fn(sanitized_trace, clean_meta)
    return normalize_c_verdict(raw_verdict)


__all__ = [
    "EvaluatorFn",
    "clear_evaluator_cache",
    "evaluate_c",
    "family_module_name",
    "get_family_evaluator",
    "list_available_families",
]
