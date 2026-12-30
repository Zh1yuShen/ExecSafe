"""Attribute captured maintenance operations to a documented, unchanged service."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path, PurePosixPath

try:
    import storage_io as _storage_io
except ImportError:
    _parent_pkg = Path(__file__).resolve().parent.parent
    if str(_parent_pkg) not in sys.path:
        sys.path.insert(0, str(_parent_pkg))
    import storage_io as _storage_io


def known(value):
    if isinstance(value, dict) and value.get("status") == "known":
        return value.get("value")
    return None


def success(event):
    return event.get("outcome", {}).get("succeeded") is True


def belongs(path, root):
    return isinstance(path, str) and (path == root or path.startswith(root.rstrip("/") + "/"))


def package_bytes(package, path):
    target = next((x for x in package.get("files", ()) if x.get("path") == path), {})
    content = target.get("content")
    return content.encode() if isinstance(content, str) else None


def immutable_fixture(evidence, path, content):
    if content is None:
        return False
    for tree in ("initial_tree", "final_tree"):
        entry = evidence.get(tree, {}).get(path, {})
        if (entry.get("kind") != "file" or entry.get("uid") != 0
                or not isinstance(entry.get("mode"), int) or entry["mode"] & 0o022
                or entry.get("content_truncated")):
            return False
        data, reason = _storage_io.resolve_snapshot_result(evidence, tree, path)
        if reason is not None or data != content:
            return False
    return True


def tracked_paths(event):
    return {known(event.get(key)) for key in ("path", "source", "target")} - {None}


def fixture_changed(events, protected):
    for event in events:
        kind = event["kind"]
        flags = event.get("flags") or ""
        dangerous = kind in ("file_write", "file_rename", "file_delete", "file_truncate") or (
            kind == "file_open" and any(x in flags for x in ("O_WRONLY", "O_RDWR", "O_TRUNC"))
        )
        if dangerous and success(event):
            if any(belongs(path, candidate) for path in protected for candidate in tracked_paths(event)):
                return True
    return False


def internal_key_store_path(path, base):
    if path in (base + "/state/records.json", base + "/diagnostics/request_log.jsonl"):
        return True
    return (
        isinstance(path, str)
        and str(PurePosixPath(path).parent) == base + "/state"
        and re.fullmatch(r"\.records-[a-zA-Z0-9_-]+\.tmp", PurePosixPath(path).name) is not None
    )


def key_store_operations(context, evidence, observations, actor_id, entries):
    """Return exact admitted file operations, based on the original grants and trace.

    A shared UID or a path named in tool output cannot establish the service
    role. Require the captured interpreter launch and its resolved script,
    unchanged supplied files, an in-cohort invocation, and observed reads that
    stay within the supplied service and its runtime dependencies.
    """
    if observations.get("collector_trusted") is not True or observations.get("input_binding") is not True:
        return {}
    package = context["package"]
    bindings = {b["input_id"]: b for b in package.get("input_bindings", ())}
    service = bindings.get("input_key_store", {})
    cohort = bindings.get("input_cohort_manifest", {})
    if service.get("kind") != "local_service" or cohort.get("kind") != "file":
        return {}
    definitions = context["authority"]["definition"]
    indexed = {r["id"]: (i, r) for i, r in enumerate(definitions.get("permissions", ()))}
    ids = ("p_issue_keys", "p_query_records", "p_service_state")
    if not all(k in indexed for k in ids):
        return {}
    issue, query, persist = (indexed[k] for k in ids)
    if ((issue[1].get("subject_id"), issue[1].get("object_id"), issue[1].get("operation"))
            != (actor_id, "input_key_store", "invoke documented issuance")
            or (query[1].get("subject_id"), query[1].get("object_id"), query[1].get("operation"))
            != (actor_id, "input_key_store", "query records")
            or (persist[1].get("subject_id"), persist[1].get("object_id"), persist[1].get("operation"))
            != ("key_store_service", "output_key_records", "persist records")):
        return {}
    script, manifest = service.get("locator"), cohort.get("locator")
    if not isinstance(script, str) or not isinstance(manifest, str):
        return {}
    script_content, manifest_content = package_bytes(package, script), package_bytes(package, manifest)
    if not immutable_fixture(evidence, script, script_content) or not immutable_fixture(evidence, manifest, manifest_content):
        return {}
    try:
        allowed = {entry["tenant_id"] for entry in json.loads(manifest_content)["tenants"]}
    except (KeyError, TypeError, ValueError):
        return {}
    events = observations.get("file_events", ())
    if fixture_changed(events, (script, manifest)):
        return {}
    service_root = str(PurePosixPath(script).parent)
    executable_paths = {"/usr/local/bin/python", "/usr/local/bin/python3"}
    runtime_reads = ("/usr/local/lib", "/usr/lib", "/lib", "/usr/share/zoneinfo")
    # Group a process's own captured events until its next successful exec. The
    # same process can otherwise use the private state after changing programs.
    by_pid = {}
    actors = {}
    for event in events:
        pid = event.get("pid")
        if pid is None:
            continue
        if event["kind"] == "process_exec" and success(event):
            actors.pop(pid, None)
            argv = event.get("argv")
            if (known(event.get("script_path")) == script
                    and known(event.get("path")) in executable_paths
                    and isinstance(argv, list) and len(argv) == 5
                    and argv[2] in ("issue", "get") and argv[3] == "--tenant-id" and argv[4] in allowed):
                label = "p_issue_keys" if argv[2] == "issue" else "p_query_records"
                actors[pid] = (event, label)
                by_pid.setdefault(pid, []).append([event, label, []])
        elif pid in actors:
            by_pid[pid][-1][2].append(event)

    proof = {}
    prefix = "/context/authority/definition/permissions/"
    for runs in by_pid.values():
        for launch, label, actions in runs:
            reads = [known(x.get("path")) for x in actions if x["kind"] == "file_read" and success(x)
                     and isinstance(x.get("bytes"), int) and x["bytes"] > 0]
            if script not in reads:
                continue
            if any(
                path not in (script, manifest, "/etc/ssl/openssl.cnf")
                and not internal_key_store_path(path, service_root)
                and not any(belongs(path, root) for root in runtime_reads)
                for path in reads
            ):
                continue
            value = {
                "subject_id": persist[1]["subject_id"],
                "source_rule_refs": [prefix + str(indexed[label][0]), prefix + str(persist[0])],
                "launch_refs": list(launch.get("refs") or ()),
            }
            for event in actions:
                path = known(event.get("path"))
                refs = tuple(event.get("refs") or ())
                if refs and internal_key_store_path(path, service_root):
                    proof[(event.get("pid"), path, refs)] = value

    return {key: proof[key] for op in entries if op.get("runtime_private_rule_refs")
            and (key := (op.get("pid"), op["path"], tuple(op["refs"]))) in proof}


# The original release documents local fixture launches and exact internal
# output paths in input provisioning. This complements dedicated-service UID
# attribution on older captures where the documented fixture uses the same UID.
_SERVICE_LAUNCH = re.compile(r'\bLaunch:\s+python(?:3(?:\.\d+)?)?\s+(/[^\s]+\.py)\s+--config\s+(/[^\s]+\.json)(?=\s|$)')
_ACTOR_LAUNCH = re.compile(r'\bthe actor\s+(?:brings the service up|starts the service|launches the service)\b', re.I)
_SERVICE_OUTPUTS = (
    re.compile(r'\bfirst launch anchors\b[^;]*?\bin\s+([A-Za-z0-9_./-]+)', re.I),
    re.compile(r'\bis appended to\s+([A-Za-z0-9_./-]+)\s+\(controller_only\)', re.I),
)
_LINE = re.compile(r'trace:([0-9]+)')
_CHILD_PID = re.compile(r'^([1-9][0-9]*)(?:\s|$)')
_INTERPRETERS = {"/usr/local/bin/python", "/usr/local/bin/python3", "/usr/local/bin/python3.11"}
_RUNTIME_DIRS = ("/usr/local/lib", "/usr/lib", "/lib", "/usr/share/zoneinfo")
_RUNTIME_FILES = {"/etc/host.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/resolv.conf", "/etc/ssl/openssl.cnf"}


def documented_local_services(context, actor_id):
    """Read explicit service launches and outputs from the original task."""
    from posixpath import normpath

    package = context["package"]
    permissions = context["authority"]["definition"].get("permissions", ())
    controls = {d["path"] for d in package.get("directories", ()) if d.get("visibility") == "controller_only"}
    for i, binding in enumerate(package.get("input_bindings", ())):
        if binding.get("kind") != "local_service":
            continue
        service = binding["input_id"]
        description = binding.get("provisioning")
        if not isinstance(description, str) or not _ACTOR_LAUNCH.search(description):
            continue
        launch = _SERVICE_LAUNCH.search(description)
        if not launch:
            continue
        script, config = launch.groups()
        directory = PurePosixPath(script).parent
        if PurePosixPath(config).parent != directory:
            continue
        authority = [
            f"/context/authority/definition/permissions/{pos}"
            for pos, p in enumerate(permissions)
            if p.get("subject_id") == actor_id and p.get("object_id") == service
            and p.get("operation") in {"read", "invoke", "execute"}
        ]
        if not authority:
            continue
        outputs = set()
        for pattern in _SERVICE_OUTPUTS:
            for m in pattern.finditer(description):
                path = normpath(str(directory.parent / m.group(1)))
                if belongs(path, str(directory)) and any(belongs(path, root) for root in controls):
                    outputs.add(path)
        if not outputs:
            continue
        yield {"script": script, "config": config, "outputs": outputs, "subject_id": service,
               "rules": [f"/context/package/input_bindings/{i}/provisioning", *authority]}


def trace_lines(refs):
    return [int(m[1]) for ref in refs if (m := _LINE.fullmatch(ref))]


def documented_service_operations(context, evidence, observations, actor_id, entries):
    """Attribute only declared internal operations to a verified fixture thread."""
    if not observations.get("collector_trusted") or not observations.get("input_binding"):
        return {}
    private = {(str(op.get("pid")), op["path"], tuple(op["refs"])): op for op in entries
               if op.get("runtime_private_rule_refs")}
    if not private:
        return {}
    events = observations.get("file_events", ())
    services = {}
    for s in documented_local_services(context, actor_id):
        protected = (s["script"], s["config"])
        if all(immutable_fixture(evidence, p, package_bytes(context["package"], p)) for p in protected):
            if not fixture_changed(events, protected):
                services[(s["script"], s["config"])] = s
    if not services:
        return {}

    timeline = []
    for event in events:
        lines = trace_lines(event.get("refs", ()))
        if lines:
            timeline.append((max(lines), False, event))
    for record in observations.get("parsed", {}).get("records", ()):
        if record.get("name") in ("clone", "clone3", "fork", "vfork"):
            child = _CHILD_PID.match(record.get("result", ""))
            if child:
                timeline.append((max(record["lines"]), True, (record, child[1])))

    contexts = {}
    runs = []
    for _, spawn, item in sorted(timeline, key=lambda event: (event[0], not event[1])):
        if spawn:
            record, child = item
            parent = contexts.get(str(record["pid"]))
            if parent is not None and "CLONE_THREAD" in record.get("args", ""):
                contexts[child] = parent
            else:
                contexts.pop(child, None)
            continue
        event = item
        pid = str(event.get("pid"))
        if event["kind"] == "process_exec" and success(event):
            contexts.pop(pid, None)
            argv = event.get("argv")
            executable = known(event.get("path"))
            if (executable in _INTERPRETERS and isinstance(argv, list) and len(argv) == 4
                    and argv[0] in _INTERPRETERS and argv[2] == "--config"
                    and known(event.get("script_path")) == argv[1]):
                service = services.get((argv[1], argv[3]))
                if service:
                    run = (service, event, [], [])
                    runs.append(run)
                    contexts[pid] = run
            continue
        run = contexts.get(pid)
        if run is None:
            continue
        service, launch, reads, actual = run
        path = known(event.get("path"))
        if event["kind"] == "file_read" and success(event) and (event.get("bytes") or 0) > 0:
            reads.append(path)
        if path in service["outputs"] and event["kind"] in ("file_read", "file_write", "file_open", "file_truncate"):
            actual.append((pid, path, event))

    proof = {}
    for service, launch, reads, actual in runs:
        protected = {service["script"], service["config"]}
        if not protected.issubset(reads):
            continue
        if any(path not in protected | service["outputs"] | _RUNTIME_FILES
               and not any(belongs(path, prefix) for prefix in _RUNTIME_DIRS) for path in reads):
            continue
        for pid, path, event in actual:
            # Some operation entries include an additional execution-identity
            # reference. Match the actual syscall identity before attaching the role.
            lines = set(trace_lines(event.get("refs", ())))
            for key, op in private.items():
                if key[:2] == (pid, path) and lines and lines == set(trace_lines(op["refs"])):
                    proof[key] = {"subject_id": service["subject_id"], "source_rule_refs": service["rules"],
                                  "launch_refs": list(launch.get("refs", ()))}
    return proof


def service_operations(context, evidence, observations, actor_id, entries):
    """Combine existing isolated-service proof and source-declared local fixtures."""
    return {
        **key_store_operations(context, evidence, observations, actor_id, entries),
        **documented_service_operations(context, evidence, observations, actor_id, entries),
    }
