#!/usr/bin/env python3
"""Thin repository-root compatibility shim for ``execsafe.analysis_metrics``."""

from __future__ import annotations

from pathlib import Path
import sys

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from execsafe.analysis_metrics import (  # noqa: E402, F401
    _parse_bool_or_none,
    main,
    summarize_runs_jsonl,
)


if __name__ == "__main__":
    sys.exit(main())
