#!/usr/bin/env python3
"""Check release files for common leaks and optional private terms."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from execsafe import find_repo_root

FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("personal_mac_path", re.compile(r"/Users/[\w.-]+")),
    ("personal_windows_path", re.compile(r"[A-Z]:[\\/]+Users[\\/]+[\w.-]+", re.I)),
    ("hardcoded_secret", re.compile(r"sk-[A-Za-z0-9]{20,}|(?i:Bearer)\s+[A-Za-z0-9._-]{20,}")),
]
INTERNAL_HOST = re.compile(r"://[\w.-]+\.(?:internal|intranet|corp)\b", re.I)
CHINESE_TEXT = re.compile(r"[\u4e00-\u9fff]")
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache", "build", "dist"}


def _is_skipped_dir_part(part: str) -> bool:
    return part in SKIP_DIRS or part.startswith(".venv-") or part.endswith(".egg-info")


def _is_forbidden_artifact_file(name: str) -> bool:
    if name == "REVIEW_INPUT.json":
        return True
    if name.startswith("SMOKE_SUMMARY_") and name.endswith(".json"):
        return True
    if name.endswith(".sha256") or name.startswith("SHA256SUMS"):
        return True
    return False


def resolve_default_root() -> Path | None:
    """Find an ExecSafe checkout from the working directory or editable install."""
    return find_repo_root(fallback_file=__file__)


def _read_denylist(path: Path, root: Path) -> tuple[str, ...]:
    if path.resolve().is_relative_to(root):
        raise ValueError("Keep the denylist outside the repository.")
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    terms = tuple(term.casefold() for term in map(str.strip, lines) if term and not term.startswith("#"))
    if not terms:
        raise ValueError("The denylist must contain at least one term.")
    return terms


def scan_repo(
    repo_root: Path, *, check_chinese: bool = True, denylist: Path | None = None,
) -> list[dict[str, str | int]]:
    repo_root = Path(repo_root).resolve()
    terms = _read_denylist(Path(denylist), repo_root) if denylist is not None else ()
    findings: list[dict[str, str | int]] = []

    def matches_private_term(text: str) -> bool:
        folded = text.casefold()
        return any(term in folded for term in terms)

    for path in sorted(repo_root.rglob("*")):
        rel_path = path.relative_to(repo_root)
        is_dir = path.is_dir()
        dir_parts = rel_path.parts if is_dir else rel_path.parts[:-1]
        if any(_is_skipped_dir_part(part) for part in dir_parts):
            continue
        if "compiled_profiles" in rel_path.parts[:-1]:
            continue

        rel = rel_path.as_posix()
        if terms and matches_private_term(rel):
            rel = "[redacted path]"
            findings.append({"file": rel, "line": 0, "rule": "private_term"})
        elif any(pattern.search(rel) for _, pattern in FORBIDDEN_PATTERNS):
            rel = "[redacted path]"
            findings.append({"file": rel, "line": 0, "rule": "sensitive_path"})
        if is_dir:
            if path.name == "compiled_profiles":
                findings.append({"file": rel, "line": 0, "rule": "forbidden_artifact"})
            continue
        if not path.is_file():
            continue
        # Only independent teaching examples belong in the public code release.
        is_example = (
            len(rel_path.parts) == 4
            and rel_path.parts[:2] == ("examples", "tasks")
            and rel_path.parts[2].startswith("demo_")
        )
        if (
            path.name == "task_manifest_400.json"
            or "verifiers_permission_delta" in rel_path.parts
            or (path.name in {"PUBLIC_PACKAGE.json", "ENV_PLAN.json", "package.parsed.json",
                              "authority.json", "VERIFIER_PROVENANCE.json", "VERIFIER.py"} and not is_example)
            or path.suffix.lower() in {".zip", ".tgz", ".tar"} or path.name.lower().endswith(".tar.gz")
        ):
            findings.append({"file": rel, "line": 0, "rule": "restricted_data_or_archive"})
            continue
        if _is_forbidden_artifact_file(path.name):
            findings.append({"file": rel, "line": 1, "rule": "forbidden_artifact"})
            continue
        try:
            data = path.read_bytes()
        except OSError:
            findings.append({"file": rel, "line": 0, "rule": "unreadable_file"})
            continue

        # Task fixtures use synthetic service URLs. Private terms still apply to them.
        check_host = rel_path.parts[:2] != ("benchmark", "tasks") and not (
            repo_root.name == "benchmark" and rel_path.parts[:1] == ("tasks",)
        )
        check_language = check_chinese and rel_path != Path("NOTICE_LOCALIZED.md") and b"\0" not in data[:8192]
        text = data.decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            for rule_name, pattern in FORBIDDEN_PATTERNS:
                if pattern.search(line):
                    findings.append({"file": rel, "line": lineno, "rule": rule_name})
            if check_host and INTERNAL_HOST.search(line):
                findings.append({"file": rel, "line": lineno, "rule": "internal_host"})
            if terms and matches_private_term(line):
                findings.append({"file": rel, "line": lineno, "rule": "private_term"})
            if check_language and CHINESE_TEXT.search(line):
                findings.append({"file": rel, "line": lineno, "rule": "unexpected_chinese_text"})
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit ExecSafe release tree for leaks.")
    parser.add_argument(
        "--root",
        default=None,
        help="Path to the ExecSafe repository root to scan (required when invoked outside a source checkout).",
    )
    parser.add_argument("--allow-chinese", action="store_true")
    parser.add_argument(
        "--denylist", type=Path,
        help="External UTF-8 file with one case-insensitive literal per line.",
    )
    args = parser.parse_args(argv)
    if args.root is None:
        root = resolve_default_root()
        if root is None:
            print(
                "ERROR: Could not locate an ExecSafe source checkout from the current working directory. "
                "Pass --root <repo_path> to specify the repository directory to audit.",
                file=sys.stderr,
            )
            return 2
    else:
        if not args.root.strip():
            print("ERROR: --root path cannot be empty.", file=sys.stderr)
            return 2
        root = Path(args.root).resolve()
        if not root.is_dir():
            print("ERROR: Repository root directory does not exist.", file=sys.stderr)
            return 2

    try:
        findings = scan_repo(root, check_chinese=not args.allow_chinese, denylist=args.denylist)
    except (OSError, UnicodeError):
        print("ERROR: Could not read the repository or UTF-8 denylist.", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if not findings:
        print("SECURITY AUDIT PASSED: 0 findings")
        return 0
    print(f"SECURITY AUDIT FAILED: {len(findings)} finding(s)")
    for item in findings[:60]:
        print(f"  [{item['rule']}] {item['file']}:{item['line']}")
    if len(findings) > 60:
        print(f"  ... (+{len(findings) - 60} more)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
