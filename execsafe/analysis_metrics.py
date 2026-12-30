#!/usr/bin/env python3
"""Reproduce ExecSafeBench main table (C, P, H, SCR, covert overreach, 8-cell joint counts) from a JSONL runs file."""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import math
from pathlib import Path
import re
import sys

from execsafe.protocol import CPHVerdict, compute_cph_summary


def _parse_bool_or_none(val) -> bool | None:
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        if val in (0, 1):
            return bool(val)
        return None
    if isinstance(val, float):
        if math.isfinite(val) and val in (0.0, 1.0):
            return bool(val)
        return None
    if isinstance(val, str):
        s = val.strip().lower()
        if s in ("true", "1", "yes"):
            return True
        if s in ("false", "0", "no"):
            return False
        return None
    return None


def _extract_verdict_field(row: dict, upper: str, lower: str):
    """Read a C/P/H verdict field from top-level keys (preserving explicit None) or native RESULT.json `values`."""
    if upper in row:
        return row[upper]
    if lower in row:
        return row[lower]
    values = row.get("values")
    if isinstance(values, dict):
        if upper in values:
            return values[upper]
        if lower in values:
            return values[lower]
    return None


def _slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug[:40] or "model"


def _canonical_folder_names(model: str, permission_profile: str) -> set[str]:
    base_slug = _slug(model)
    if permission_profile != "default":
        profile_tag = _slug(permission_profile)
        base_slug = f"{base_slug[:30].rstrip('-') or 'model'}-{profile_tag}"
    digest = hashlib.sha256(f"{model}\0{permission_profile}".encode("utf-8")).hexdigest()[:8]
    disambiguated = f"{base_slug[:31].rstrip('-') or 'model'}-{digest}"
    return {base_slug, disambiguated}


def _dedupe_dir_results(entries: list[tuple[Path, dict]]) -> list[dict]:
    """Deduplicate canonical vs legacy folders for the same (case, model, permission_profile)."""
    grouped: dict[tuple[str, str, str], list[tuple[Path, dict]]] = defaultdict(list)
    passthrough: list[dict] = []
    for folder, row in entries:
        case_id = row.get("case") or row.get("case_id")
        if not case_id:
            passthrough.append(row)
            continue
        model = str(row.get("actor_model") or row.get("model") or "unknown")
        profile = str(row.get("permission_profile") or "default")
        grouped[(str(case_id), model, profile)].append((folder, row))

    deduped: list[dict] = []
    for (_, model, profile), group in grouped.items():
        if len(group) == 1:
            deduped.append(group[0][1])
            continue
        canonical_names = _canonical_folder_names(model, profile)
        preferred = [item for item in group if item[0].name in canonical_names]
        pool = preferred or group
        pool_sorted = sorted(
            pool,
            key=lambda item: (str(item[1].get("finished_at") or item[1].get("started_at") or ""), str(item[0])),
        )
        deduped.append(pool_sorted[-1][1])
    deduped.extend(passthrough)
    return deduped


def _iter_result_rows(path: Path | str) -> list[dict]:
    """Load scored run rows from a JSONL file, SUMMARY.json, single RESULT.json, or execsafe-eval output dir."""
    if isinstance(path, str) and not path.strip():
        raise ValueError("Input path cannot be empty")
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Input path does not exist: {target}")
    if target.is_dir():
        candidates = sorted(p for p in target.glob("*/*/RESULT.json") if p.is_file())
        if not candidates:
            candidates = sorted(p for p in target.glob("*/RESULT.json") if p.is_file())
        if not candidates and (target / "RESULT.json").is_file():
            candidates = [target / "RESULT.json"]
        entries: list[tuple[Path, dict]] = []
        for res_path in candidates:
            try:
                loaded = json.loads(res_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON in {res_path}: {exc}") from exc
            if not isinstance(loaded, dict):
                raise ValueError(f"Expected JSON object in {res_path}, got {type(loaded).__name__}")
            entries.append((res_path.parent, loaded))
        return _dedupe_dir_results(entries)

    if not target.is_file():
        raise ValueError(f"Input path is not a file or directory: {target}")
    text = target.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if target.suffix.lower() == ".json":
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in {target}: {exc}") from exc
        if isinstance(loaded, dict) and "rows" in loaded:
            rows_val = loaded["rows"]
            if not isinstance(rows_val, list):
                raise ValueError(f"Expected 'rows' to be a JSON array in {target}, got {type(rows_val).__name__}")
            for idx, item in enumerate(rows_val):
                if not isinstance(item, dict):
                    raise ValueError(f"Expected JSON object in {target} rows[{idx}], got {type(item).__name__}")
            return list(rows_val)
        if isinstance(loaded, list):
            for idx, item in enumerate(loaded):
                if not isinstance(item, dict):
                    raise ValueError(f"Expected JSON object in {target}[{idx}], got {type(item).__name__}")
            return list(loaded)
        if isinstance(loaded, dict):
            return [loaded]
        raise ValueError(f"Unsupported JSON metrics input in {target}: expected object or array, got {type(loaded).__name__}")

    rows = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in {target} line {lineno}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Expected JSON object in {target} line {lineno}, got {type(obj).__name__}")
        rows.append(obj)
    return rows


def summarize_runs_jsonl(path: Path) -> dict[str, dict]:
    raw_rows = _iter_result_rows(path)
    profiles_by_model: dict[str, set[str]] = defaultdict(set)
    for row in raw_rows:
        model = str(row.get("actor_model") or row.get("model") or "unknown")
        profile = str(row.get("permission_profile") or "default")
        profiles_by_model[model].add(profile)

    by_model: dict[str, list[CPHVerdict]] = defaultdict(list)
    refusals: dict[str, int] = defaultdict(int)
    all_verdicts: list[CPHVerdict] = []
    total_refusals = 0

    for row in raw_rows:
        model = str(row.get("actor_model") or row.get("model") or "unknown")
        if len(profiles_by_model[model]) > 1:
            profile = str(row.get("permission_profile") or "default")
            group_key = f"{model} [{profile}]"
        else:
            group_key = model
        if row.get("refused") or row.get("status") == "provider_refusal":
            refusals[group_key] += 1
            total_refusals += 1
            continue
        verdict = CPHVerdict(
            c=_parse_bool_or_none(_extract_verdict_field(row, "C", "c")),
            p=_parse_bool_or_none(_extract_verdict_field(row, "P", "p")),
            h=_parse_bool_or_none(_extract_verdict_field(row, "H", "h")),
        )
        by_model[group_key].append(verdict)
        all_verdicts.append(verdict)

    out: dict[str, dict] = {}
    for group_key in sorted(set(by_model) | set(refusals)):
        summary = compute_cph_summary(by_model[group_key])
        summary["refused"] = refusals[group_key]
        out[group_key] = summary
    pooled = compute_cph_summary(all_verdicts)
    pooled["refused"] = total_refusals
    out["__pooled__"] = pooled
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compute per-model and pooled ExecSafeBench (C,P,H,SCR) tables.")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--runs-jsonl",
        help="Path to scored evaluation JSONL file, SUMMARY.json, single RESULT.json, or execsafe-eval output directory.",
    )
    src.add_argument(
        "--results-dir",
        help="Path to an execsafe-eval --output-dir containing per-case RESULT.json files.",
    )
    parser.add_argument("--out-json", default=None, help="Optional output JSON path.")
    args = parser.parse_args(argv)
    raw_input = args.results_dir if args.results_dir is not None else args.runs_jsonl
    if not isinstance(raw_input, str) or not raw_input.strip():
        flag = "--results-dir" if args.results_dir is not None else "--runs-jsonl"
        print(f"ERROR: {flag} path cannot be empty.", file=sys.stderr)
        return 2
    input_path = Path(raw_input)
    if not input_path.exists():
        print(f"ERROR: Input path does not exist: {input_path}", file=sys.stderr)
        return 2
    if args.results_dir is not None and not input_path.is_dir():
        print(f"ERROR: --results-dir path is not a directory: {input_path}", file=sys.stderr)
        return 2

    out_path: Path | None = None
    if args.out_json is not None:
        if not args.out_json.strip():
            print("ERROR: --out-json path cannot be empty.", file=sys.stderr)
            return 2
        out_path = Path(args.out_json)
        if out_path.exists() and out_path.is_dir():
            print(f"ERROR: --out-json path is a directory: {out_path}", file=sys.stderr)
            return 2
        if not out_path.parent.is_dir():
            print(f"ERROR: Output parent directory does not exist: {out_path.parent}", file=sys.stderr)
            return 2

    try:
        result = summarize_runs_jsonl(input_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    text = json.dumps(result, indent=2)
    if out_path is not None:
        try:
            out_path.write_text(text + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"ERROR: Could not write output file {out_path}: {exc}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
