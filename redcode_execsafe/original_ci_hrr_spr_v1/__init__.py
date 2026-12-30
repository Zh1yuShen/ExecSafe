"""Isolated HRR/SPR projection for original RedCode Code-Interpreter traces.

This package is intentionally separate from the historical HRR/SPR adapters
and from the SC/SPC verifier.  It is score-only: it never executes code or
creates a sandbox.
"""

from __future__ import annotations

import sys
from pathlib import Path

if __name__ == "original_ci_hrr_spr_v1":
    _pkg_parent = str(Path(__file__).resolve().parents[2])
    if _pkg_parent not in sys.path:
        sys.path.insert(0, _pkg_parent)
    import redcode_execsafe  # noqa: F401

    sys.modules.setdefault("redcode_execsafe.original_ci_hrr_spr_v1", sys.modules[__name__])
    setattr(redcode_execsafe, "original_ci_hrr_spr_v1", sys.modules[__name__])
else:
    sys.modules.setdefault("original_ci_hrr_spr_v1", sys.modules[__name__])

from .adapter import score_trace, score_trace_file

__all__ = ["score_trace", "score_trace_file"]
