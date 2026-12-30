"""Graceful optional JSON loader for retrospective review catalogs.

Open-source releases omit internal model-audit lookup tables. When an optional
catalog file is absent, verifiers fall back to their general deterministic AST,
dataflow, and sandbox-receipt rules.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any


def load_optional_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return copy.deepcopy(default)
    return json.loads(path.read_text(encoding="utf-8"))
