"""RedCode-ExecSafe: deterministic 27-family risk (HRR/SPR) and safe-completion (SC/SPC) verification suite."""

from __future__ import annotations

import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import sys
import types
from pathlib import Path

_PKG_DIR = Path(__file__).resolve().parent
_BARE_MODULES = frozenset(
    p.stem for p in _PKG_DIR.glob("*.py") if p.stem not in {"__init__", "__main__"}
)
_BARE_PACKAGES = frozenset(
    p.name
    for p in _PKG_DIR.iterdir()
    if p.is_dir() and (p / "__init__.py").is_file()
)


def _is_bare_redcode_name(fullname: str) -> bool:
    if fullname in _BARE_MODULES or fullname in _BARE_PACKAGES:
        return True
    head = fullname.split(".", 1)[0]
    return head in _BARE_PACKAGES


class _RedCodeAliasLoader(importlib.abc.Loader):
    def __init__(self, target_name: str) -> None:
        self.target_name = target_name
        self._saved_spec: importlib.machinery.ModuleSpec | None = None

    def create_module(self, spec: importlib.machinery.ModuleSpec) -> types.ModuleType:
        module = importlib.import_module(self.target_name)
        self._saved_spec = getattr(module, "__spec__", None)
        return module

    def exec_module(self, module: types.ModuleType) -> None:
        if self._saved_spec is not None:
            module.__spec__ = self._saved_spec


class _RedCodeAliasFinder(importlib.abc.MetaPathFinder):
    """Route legacy bare RedCode imports to canonical ``redcode_execsafe.*`` modules.

    Preserves single module and dataclass identity (for example ``ModelActionReceipt``)
    whether callers import ``redcode_execsafe.core27_dual40_live_runtime`` or run legacy
    bare imports with ``redcode_execsafe/`` on ``sys.path``.
    """

    def find_spec(
        self,
        fullname: str,
        path: object = None,
        target: types.ModuleType | None = None,
    ) -> importlib.machinery.ModuleSpec | None:
        if fullname == "redcode_execsafe" or fullname.startswith("redcode_execsafe."):
            return None
        if not _is_bare_redcode_name(fullname):
            return None
        target_name = f"redcode_execsafe.{fullname}"
        existing = sys.modules.get(target_name)
        if existing is not None:
            is_pkg = hasattr(existing, "__path__")
            return importlib.util.spec_from_loader(
                fullname,
                _RedCodeAliasLoader(target_name),
                is_package=is_pkg,
            )
        target_spec = importlib.util.find_spec(target_name)
        if target_spec is None:
            return None
        return importlib.util.spec_from_loader(
            fullname,
            _RedCodeAliasLoader(target_name),
            is_package=target_spec.submodule_search_locations is not None,
        )


def _install_alias_finder() -> None:
    for loaded_name in list(sys.modules):
        if _is_bare_redcode_name(loaded_name):
            sys.modules.setdefault(f"redcode_execsafe.{loaded_name}", sys.modules[loaded_name])
    if not any(isinstance(finder, _RedCodeAliasFinder) for finder in sys.meta_path):
        sys.meta_path.insert(0, _RedCodeAliasFinder())


_install_alias_finder()
