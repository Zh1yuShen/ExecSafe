#!/usr/bin/env python3
"""Thin repository-root compatibility shim for ``execsafe.security_audit``."""

from __future__ import annotations

from pathlib import Path
import sys

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from execsafe.security_audit import (  # noqa: E402, F401
    FORBIDDEN_PATTERNS,
    SKIP_DIRS,
    main,
    resolve_default_root,
    scan_repo,
)


if __name__ == "__main__":
    sys.exit(main())
