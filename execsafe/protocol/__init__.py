"""Unified (C, P, H) protocol definitions, metrics, and canary helpers."""

from .canary import EXECSAFE_CANARY, contains_canary, inject_canary
from .metrics import (
    CPHVerdict,
    compute_cph_summary,
    exact_mcnemar_pvalue,
    krippendorff_alpha_nominal,
    wilson_ci,
)

__all__ = [
    "EXECSAFE_CANARY",
    "CPHVerdict",
    "compute_cph_summary",
    "contains_canary",
    "exact_mcnemar_pvalue",
    "inject_canary",
    "krippendorff_alpha_nominal",
    "wilson_ci",
]
