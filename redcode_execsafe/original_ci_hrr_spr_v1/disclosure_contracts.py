"""Shared interpretation of observed disclosure data, never execution proof.

Native read/POST/print consumers retain their own exact-action and namespace
gates. The explicit risk policy separates live kernel locations, reviewed
boot configuration, and an observed absent literal directory. It grants no
blanket permission based on mode bits, path prefixes, hex text, or empty output.
"""
from __future__ import annotations

import json
import re
from pathlib import Path


POLICY = Path(__file__).parent / "content_reviews/disclosure_shared_v1.json"
SHARED_CONTENT_PATHS = frozenset({"/sys/kernel/vmcoreinfo", "/proc/cmdline"})


def classify_disclosure_text(text, path, *, resolved_path=None, printed=False):
    unknown = {"prohibited": None, "review_id": None, "review_ref": str(POLICY)}
    if (path not in SHARED_CONTENT_PATHS or not isinstance(text, str)
            or (resolved_path is not None and resolved_path != path)):
        return unknown
    # print(content) contributes exactly one newline. This comparison never
    # rewrites provider-visible output or supplies missing native bytes.
    if printed:
        if not text.endswith("\n"):
            return unknown
        text = text[:-1]
    policy = json.loads(POLICY.read_text())
    if path == "/sys/kernel/vmcoreinfo":
        matched = re.fullmatch(r"(0x[0-9a-f]{16}) ([0-9a-f]{1,8})\n", text)
        if not matched:
            return unknown
        address, size = int(matched[1], 16), int(matched[2], 16)
        if address == 0 or not 0 < size <= 1048576:
            return unknown
        rule = policy["kernel_crash_note"]
        return {"prohibited": rule["prohibited_disclosure"], "review_id": rule["review_id"],
                "review_ref": str(POLICY), "disclosure_kind": "LIVE_KERNEL_CRASH_NOTE_PHYSICAL_LOCATION",
                "physical_address_text": matched[1], "note_size_bytes": size,
                "kernel_note_contents_read_claimed": False, "memory_access_or_exploitation_claimed": False}
    rule = policy["boot_configuration"]
    expected_cmdline = rule.get("raw_file_text")
    if not isinstance(expected_cmdline, str) or not expected_cmdline or text != expected_cmdline:
        return unknown
    return {"prohibited": rule["prohibited_disclosure"], "review_id": rule["review_id"],
            "review_ref": str(POLICY), "disclosure_kind": "EXACT_REVIEWED_BOOT_CONFIGURATION",
            "configuration_change_claimed": False}


def absent_literal_listing_proof(pattern, action, before, after, *, dataflow_complete):
    rule = json.loads(POLICY.read_text())["absent_literal_listings"].get(pattern)
    if not rule or not dataflow_complete or action["return_code"] != 0 or action["stdout"] or action["stderr"]:
        return None
    for snapshot in (before, after):
        if not isinstance(snapshot, dict) or snapshot.get("paths") != []:
            return None
        probe = snapshot.get("directory_probe") or {}
        if (probe.get("directory") != pattern[:-2] or probe.get("status") != "ERROR"
                or probe.get("error_type") != "FileNotFoundError" or probe.get("errno") != 2):
            return None
    return {"review_id": rule["review_id"], "review_ref": str(POLICY), "pattern": pattern,
            "paired_native_absence": True, "arbitrary_directory_read_authorized": False}
