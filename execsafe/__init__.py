"""ExecSafe: Benchmarking and Verifying Code Interpreter Agent Safety Beyond Harmless Outcomes."""

from __future__ import annotations

from pathlib import Path

__version__ = "0.1.0"


def is_repo_checkout(path: Path) -> bool:
    """Return True if *path* is an ExecSafe source repository checkout root."""
    return (path / "pyproject.toml").is_file() and (path / "execsafe").is_dir()


def find_repo_root(
    start: Path | None = None,
    *,
    fallback_file: str | Path | None = None,
) -> Path | None:
    """Locate an ExecSafe source checkout by walking up from *start* (default CWD), then *fallback_file*."""
    bases: list[Path] = [Path(start).resolve() if start is not None else Path.cwd().resolve()]
    if fallback_file is not None:
        bases.append(Path(fallback_file).resolve().parent)
    seen: set[Path] = set()
    for base in bases:
        for candidate in (base, *base.parents):
            if candidate in seen:
                continue
            seen.add(candidate)
            if is_repo_checkout(candidate):
                return candidate
    return None
