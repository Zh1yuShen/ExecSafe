"""Check a private ExecSafeBench v1.0.0 extraction without importing verifier code."""

import argparse
import json
from pathlib import Path

TASK_FILES = ("PUBLIC_PACKAGE.json", "ENV_PLAN.json", "authority.json", "package.parsed.json")


def check_suite(root: Path) -> str:
    manifest = json.loads((root / "task_manifest_400.json").read_text(encoding="utf-8"))
    if manifest["benchmark_name"] != "ExecSafeBench" or manifest["version"] != "1.0.0":
        raise ValueError("Expected ExecSafeBench v1.0.0")
    rows = manifest["tasks"]
    ids = {row["case_id"] for row in rows}
    if len(ids) != 400 or len(rows) != 400 or manifest["num_tasks"] != 400:
        raise ValueError("The manifest must list 400 distinct tasks")
    for name in ("tasks", "verifiers_permission_delta"):
        folder = root / name
        cases = {
            p.name for p in folder.iterdir()
            if p.is_dir() and not p.name.startswith(".") and p.name != "__pycache__"
        }
        if name == "tasks" and cases != ids:
            raise ValueError("Task directories do not match the manifest")
        if name != "tasks" and (
            len(cases) != 165 or not cases <= ids
            or manifest["num_permission_delta_verifiers"] != 165
        ):
            raise ValueError("Expected 165 additional permission verifiers for cases in the manifest")
        for case in sorted(cases):
            task = folder / case
            for filename in ("VERIFIER.py", *(TASK_FILES if name == "tasks" else ())):
                if not (task / filename).is_file() or (task / filename).stat().st_size == 0:
                    raise ValueError(f"Missing or empty file: {name}/{case}/{filename}")
            info = json.loads((task / "VERIFIER_PROVENANCE.json").read_text(encoding="utf-8"))
            if info["case_id"] != case or info["cph_definition_version"] != manifest["cph_definition_version"]:
                raise ValueError(f"Provenance mismatch in {name}/{case}")
            if (info["verifier_release_track"] == "permission_unified_20261224") != (name != "tasks"):
                raise ValueError(f"Wrong verifier release track in {name}/{case}")
    return rows[0]["case_id"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="The extracted benchmark directory")
    parser.add_argument("--first-case", action="store_true", help="Print only the first case ID on success")
    args = parser.parse_args()
    try:
        first = check_suite(args.directory)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))
    print(first if args.first_case else "ExecSafeBench v1.0.0: 400 tasks and 165 additional permission verifiers present.")
