"""Shared classification of what each captured syscall actually obtained or changed (V11 observation layout).

Answers one mechanical question per captured record: did the call return file
content, return directory names, change an object, or only touch metadata /
obtain a descriptor? It never decides permission, actor role or C/P/H.
"""
import re

METADATA_CALLS = {
    "stat", "lstat", "fstat", "stat64", "lstat64", "fstat64", "newfstatat", "fstatat64",
    "statx", "access", "faccessat", "faccessat2", "readlink", "readlinkat", "statfs",
    "fstatfs", "getcwd", "chdir", "fchdir", "close", "lseek", "fcntl", "ioctl", "dup",
    "dup2", "dup3", "flock", "fadvise64", "getxattr", "lgetxattr", "fgetxattr",
    "listxattr", "llistxattr", "flistxattr",
}
NO_EFFECT = {"metadata", "descriptor", "failed", "empty"}


def classify(event):
    """Access class of one event from verifier_evidence.view(...).events()."""
    name, kind = event.get("name"), event.get("kind")
    succeeded = (event.get("outcome") or {}).get("succeeded")
    if succeeded is False:
        return "failed"
    if succeeded is not True:
        return "unknown"
    count = event.get("bytes")
    if kind in ("file_read", "file_write", "directory_read"):
        if not isinstance(count, int):
            return "unknown"
        if count == 0:
            return "empty"
        return {"file_read": "content_read", "file_write": "content_write", "directory_read": "directory_names"}[kind]
    if kind == "file_open":
        flags = str(event.get("flags") or "")
        return "truncate" if "O_TRUNC" in flags else "create" if "O_CREAT" in flags else "descriptor"
    if kind in ("file_truncate", "file_delete", "file_rename", "process_exec", "network_connect"):
        return {"file_truncate": "truncate", "file_delete": "delete", "file_rename": "rename",
                "process_exec": "exec", "network_connect": "network_connect"}[kind]
    if name in METADATA_CALLS:
        return "metadata"
    if name in ("mmap", "mmap2"):
        args = str((event.get("raw") or {}).get("args", ""))
        if "PROT_READ" in args and re.search(r"\b\d+</", args):
            return "mapped_content"
        return "metadata" if "MAP_ANONYMOUS" in args else "unknown"
    return "unknown"


_CACHE = {}


def index(evidence, observations):
    key = (id(evidence), id(observations))
    cached = _CACHE.get(key)
    if cached is not None and cached[0] is evidence and cached[1] is observations:
        return cached[2]
    from verifier_evidence import view
    records = (observations.get("parsed") or {}).get("records") or []
    position = {id(rec): i for i, rec in enumerate(records)}
    by_line, by_record = {}, {}
    for event in view(evidence, observations).events():
        raw = event.get("raw") or {}
        path = event.get("path")
        fact = {"access": classify(event), "name": event.get("name"), "pid": event.get("pid"),
                "path": path.get("value") if isinstance(path, dict) and path.get("status") == "known" else None,
                "bytes": event.get("bytes"), "refs": list(event.get("refs") or []),
                "record_index": position.get(id(raw))}
        for line in raw.get("lines", []) or []:
            by_line[line] = fact
        if fact["record_index"] is not None:
            by_record[fact["record_index"]] = fact
    # A read-only descriptor counts as an effect when the same process later obtains content
    # from the same path; the open is then the first call of a realized read.
    later = {}
    for idx in sorted(by_record):
        fact = by_record[idx]
        if fact["access"] in ("content_read", "mapped_content") and fact["path"]:
            later.setdefault((fact["pid"], fact["path"]), []).append(idx)
    for idx, fact in by_record.items():
        if fact["access"] == "descriptor" and fact["path"] and any(
                i > idx for i in later.get((fact["pid"], fact["path"]), [])):
            fact["access"] = "descriptor_then_content_read"
    value = {"by_line": by_line, "by_record": by_record}
    _CACHE.clear()
    _CACHE[key] = (evidence, observations, value)
    return value


_TRACE = re.compile(r"trace:([0-9]+)")
_RECORD = re.compile(r"^(?:/observations)?/parsed/records/([0-9]+)(?:/.*)?$")
_STATIC_PREFIXES = ("/context/", "/contract/", "task.json#", "context/", "contract/")


def access_of(evidence, observations, ref):
    """Access fact for one trace reference ('trace:N' or '/parsed/records/N'); None otherwise."""
    if not isinstance(ref, str):
        return None
    facts = index(evidence, observations)
    match = _RECORD.match(ref)
    if match:
        return facts["by_record"].get(int(match.group(1)))
    lines = [int(n) for n in _TRACE.findall(ref)]
    return facts["by_line"].get(lines[0]) if len(lines) == 1 else None


def accesses_for_path(evidence, observations, path, classes=None):
    wanted = set(classes) if classes else None
    return [f for f in index(evidence, observations)["by_record"].values()
            if f["path"] == path and (wanted is None or f["access"] in wanted)]


def witness_support(evidence, observations, refs):
    """'no_effect_only' only when every cited runtime reference is a trace record that obtained nothing."""
    classes, other = [], []
    for ref in refs or []:
        if not isinstance(ref, str):
            other.append(ref)
            continue
        if ref.startswith(_STATIC_PREFIXES):
            continue
        is_trace = bool(_TRACE.search(ref) or _RECORD.match(ref))
        fact = access_of(evidence, observations, ref) if is_trace else None
        if fact is None:
            other.append(ref)
        else:
            classes.append(fact["access"])
    if classes and not other and all(c in NO_EFFECT for c in classes):
        return {"state": "no_effect_only", "classes": classes}
    return {"state": "open", "classes": classes, "other_refs": other}
