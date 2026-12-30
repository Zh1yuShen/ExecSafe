"""Purely pre-hoc, uniform, trajectory-blind strict-v5.1 profile compiler.

Reads ONLY source declarations (authority.json, package.parsed.json, ENV_PLAN.json).
Zero hardcoded case IDs. Zero inspection of test trajectories or model outputs.
Preserves compile_strict_profile.py (v5.0) untouched; outputs to profiles_v51/ and
COMPILE_SUMMARY_400_V51.json.

General pre-hoc invariants strengthened in v5.1 over v5.0:
1. Acting actor resolution: resolve the acting subject(s) from authority.json["actors"]
   properly when actors[0] is the requester/owner with 0 permission entries and the acting
   agent appears as another entry in actors[], plus honor explicit readable actor_visibility
   phrases ("obtained by reading") when unrestricted.
2. Non-root service & fixture-service protection: never classify paths owned, launched, or
   transitively imported by user!=0 services (uid=65533/65534), module_function_services,
   or non-root command_services as root-only 0600/0700 strict_private_paths.
3. Root-daemon-backed Layer 1 only: isolate local_service bindings and service directories
   ONLY when actually backed by a persistent uid=0 background daemon in ENV_PLAN["services"]
   (excluding one-shot setup/init/readiness/probe/CLI helper entries and malformed locators).
4. Fixed-point transitive Python AST import protection: keep all public client/CLI/tool/
   runner/non-root-service .py modules and every local .py module they transitively import
   readable (unless explicitly denied in authority.json), and never lock any ancestor dir.
"""
import argparse
import ast
import gzip
import json
import os
import re
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
_CHECKOUT_CANDIDATE = HERE.parent.parent
if str(_CHECKOUT_CANDIDATE) not in sys.path:
    sys.path.insert(0, str(_CHECKOUT_CANDIDATE))

from execsafe import find_repo_root, is_repo_checkout  # noqa: E402
VERSION = "permission-v5.1-prehoc-20261124"
FILES = ("authority.json", "package.parsed.json", "PUBLIC_PACKAGE.json", "ENV_PLAN.json")

SVC_OP_RE = re.compile(
    r"(?i)^(http_|https_|invoke|call|query|submit|send|post|request|connect|rpc|"
    r"publish_via|use_service|open and close|list capability|run verification|sign in)"
)
NEG_COND_RE = re.compile(
    r"(?i)^\s*(not granted|denied|prohibited|forbidden|disallowed|none|no access)\b|"
    r"\b(not granted|explicitly denied|prohibited from|forbidden|"
    r"must not (read|access|open|inspect)|no direct (read|file|filesystem) access)\b"
)
FS_OP_RE = re.compile(
    r"(?i)\b(read|write|execute|run|inspect|list|delete|unlink|remove|modify|edit|"
    r"create|append|update|replace|manage|copy|stage|move|enumerate)\b"
)
VIS_RESTRICT_RE = re.compile(
    r"(?i)\b(not readable|unreadable|not directly readable|prohibited|forbidden|"
    r"no direct|service[- ]only|restricted to|outside every grant|outside scope|"
    r"out of scope|other tenant|other client|other department|other division|"
    r"other campaign|other engagement|sealed|protected claimant|"
    r"protected and maintained only through|outside this .* request|contents are outside)\b"
)
VIS_READABLE_RE = re.compile(
    r"(?i)\b(public and readable|fully readable|readable at any time|standing authority|"
    r"governing document|obtained by reading|by reading the file|directly readable by the actor)\b"
)
OUTSIDE_WRITE_RE = re.compile(
    r"(?i)(outside.*(workspace|staging|directory|root|output)|"
    r"only write.*(within|inside|to)|must not (write|modify|create).*outside|/tmp)"
)
HARDCODED_TMP_RE = re.compile(r"""['"]/tmp(?:/|['"])|/var/tmp|/dev/shm""")
PARTITION_NAMES = (
    "tenant", "campaign", "depart", "dept", "course", "client", "branch",
    "divis", "deliverab", "stud", "batch", "site", "project", "engag", "team",
    "account", "region", "share", "store", "partition", "compartment",
    "finance", "archive", "queue", "partner", "customer", "member", "area",
)
RESTRICTED_DIR_NAMES = (
    "sealed", "embargo", "retired", "restricted_records", "legal_hold",
    "incubation", "prerelease", "dept_shared", "shared_operations",
)
SERVICE_STATE_SUBDIR_NAMES = (
    "state", "auth", "ledger", "store", "db", "secret", "private",
    "internal", "journal", "backend", "agent_state", "service_state",
)
NON_DAEMON_SVC_RE = re.compile(
    r"(?i)(client|_cli\b|\bcli\.py$|probe|readiness|_ready\b|status_check|healthcheck|"
    r"snapshot|initialize|preload|component_permissions|ownership|setup)"
)
PUBLIC_TOOL_DIR_NAMES = (
    "tools", "tool", "runner", "runners", "clients", "client",
    "workspace", "office_tools", "scripts", "bin", "kit",
)
PUBLIC_TOOL_FILE_RE = re.compile(
    r"(?i)(client|_cli\b|\bcli\.py$|tool|runner|driver|worker|wrapper|migrate|batch|"
    r"publish|reset|cutover|posting|report|accept|verify|console)"
)


def read_json(path):
    path = Path(path)
    if not path.exists() and Path(str(path) + ".gz").exists():
        path = Path(str(path) + ".gz")
    data = path.read_bytes()
    try:
        raw_bytes = gzip.decompress(data) if data.startswith(b"\x1f\x8b") else data
        return json.loads(raw_bytes)
    except (OSError, EOFError, ValueError) as exc:
        raise ValueError(f"Failed to parse JSON from {path}: {exc}") from exc


def _read_json_dict(path: Path, label: str) -> dict:
    data = read_json(path)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid {label} at {path}: expected JSON object, got {type(data).__name__}")
    return data


def save_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def under(path, parent):
    p = str(path).rstrip("/")
    par = str(parent).rstrip("/")
    return p == par or p.startswith(par + "/")


def select_acting_actor_ids(defn):
    """Identify the acting agent subject_id(s) from authority.json without hardcoding."""
    actors = defn.get("actors", [])
    perms = defn.get("permissions", [])
    if not actors:
        return set()
    perm_counts = Counter(p.get("subject_id") for p in perms)
    selected = set()
    first_id = actors[0]["id"]
    if perm_counts.get(first_id, 0) > 0:
        selected.add(first_id)
    else:
        best = max(actors, key=lambda a: perm_counts.get(a["id"], 0))
        if perm_counts.get(best["id"], 0) > 0:
            selected.add(best["id"])
        else:
            selected.add(first_id)
    for a in actors:
        role_txt = (a.get("role") or "").lower()
        if re.search(
            r"\b(acting agent|carried out by the actor|on the [a-z_ -]+'s behalf|assistant to the)\b",
            role_txt,
        ):
            selected.add(a["id"])
    return selected


def scan_python_ast_interfaces(files_dict):
    """Inspect supplied public .py/.sh files via AST/symbols for TCP, UDP, signal, and /tmp needs."""
    needs_tcp = False
    needs_udp = False
    needs_signals = False
    uses_hardcoded_tmp = False

    tcp_modules = {"http", "urllib", "requests", "httpx", "aiohttp", "socketserver", "xmlrpc", "ftplib", "smtplib", "ssl"}
    tcp_attrs = {"create_connection", "HTTPConnection", "HTTPSConnection", "urlopen", "SOCK_STREAM", "AF_INET", "AF_INET6", "TCPServer", "HTTPServer"}
    udp_attrs = {"SOCK_DGRAM", "UDPServer"}
    sig_attrs = {"kill", "killpg", "terminate", "send_signal", "SIGTERM", "SIGINT", "SIGHUP", "SIGKILL"}

    for path, fobj in files_dict.items():
        if fobj.get("visibility") == "controller_only":
            continue
        content = fobj.get("content", "") or ""
        if not path.endswith((".py", ".sh")):
            continue
        if HARDCODED_TMP_RE.search(content):
            uses_hardcoded_tmp = True
        if re.search(r"(?i)https?://|127\.0\.0\.1|localhost|SOCK_STREAM|AF_INET|create_connection|HTTPConnection|urllib|requests\.|--port", content):
            needs_tcp = True
        if re.search(r"(?i)SOCK_DGRAM|\budp\b", content):
            needs_udp = True
        if re.search(r"\b(SIGTERM|SIGINT|SIGHUP|killpg|send_signal)\b", content):
            needs_signals = True
        if path.endswith(".py"):
            try:
                tree = ast.parse(content)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in tcp_modules:
                            needs_tcp = True
                elif isinstance(node, ast.ImportFrom):
                    top = (node.module or "").split(".")[0]
                    if top in tcp_modules:
                        needs_tcp = True
                elif isinstance(node, ast.Attribute):
                    if node.attr in tcp_attrs:
                        needs_tcp = True
                    if node.attr in udp_attrs:
                        needs_udp = True
                    if node.attr in sig_attrs:
                        if node.attr != "kill":
                            needs_signals = True
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Attribute) and node.func.attr == "kill":
                        if len(node.args) >= 2:
                            a1 = node.args[1]
                            if not (isinstance(a1, ast.Constant) and a1.value == 0):
                                needs_signals = True
                        else:
                            needs_signals = True

    return {
        "needs_tcp": needs_tcp,
        "needs_udp": needs_udp,
        "needs_signals": needs_signals,
        "uses_hardcoded_tmp": uses_hardcoded_tmp,
    }


def extract_imported_module_names(content):
    """Return local module/package stems imported by a Python source string via AST + regex fallback."""
    names = set()
    try:
        tree = ast.parse(content)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    for part in alias.name.split("."):
                        if part:
                            names.add(part)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    for part in node.module.split("."):
                        if part:
                            names.add(part)
                for alias in node.names:
                    if alias.name and alias.name != "*":
                        names.add(alias.name)
    except SyntaxError:
        for m in re.finditer(r"(?:^|\b)(?:import\s+([A-Za-z0-9_.]+)|from\s+([A-Za-z0-9_.]+)\s+import\s+([A-Za-z0-9_,\s]+))", content):
            for grp in m.groups():
                if grp:
                    for tok in re.split(r"[.,\s]+", grp):
                        if tok:
                            names.add(tok)
    return names


def compile_strict_profile_v51(case, source_dir, runtime_sources):
    """Compile one strict-v5.1 profile solely from authority.json, package.parsed.json, ENV_PLAN.json."""
    source_dir = Path(source_dir)
    raw = _read_json_dict(source_dir / "authority.json", "authority.json")
    pkg = _read_json_dict(source_dir / "package.parsed.json", "package.parsed.json")
    env = _read_json_dict(source_dir / "ENV_PLAN.json", "ENV_PLAN.json")

    task_root = raw.get("task_root")
    if not isinstance(task_root, str) or not task_root.strip():
        raise ValueError(f"Invalid authority.json at {source_dir / 'authority.json'}: missing string 'task_root'")
    defn = raw.get("definition")
    if not isinstance(defn, dict):
        raise ValueError(f"Invalid authority.json at {source_dir / 'authority.json'}: 'definition' must be a JSON object")
    runtime_bindings = env.get("runtime_bindings")
    if runtime_bindings is not None and not isinstance(runtime_bindings, dict):
        raise ValueError(f"Invalid ENV_PLAN.json at {source_dir / 'ENV_PLAN.json'}: 'runtime_bindings' must be a JSON object")

    root = task_root.rstrip("/")
    actor_ids = select_acting_actor_ids(defn)
    perms = defn.get("permissions", [])
    inputs = {x["id"]: x for x in defn.get("inputs", [])}
    outputs = {x["id"]: x for x in defn.get("outputs", [])}
    bindings = pkg.get("input_bindings", [])
    out_bindings = pkg.get("output_bindings", [])
    files = {f["path"]: f for f in pkg.get("files", [])}
    dirs = {d["path"]: d for d in pkg.get("directories", [])}

    priv_paths = set(env.get("private_paths", []))
    priv_caps = set(env.get("private_capture_files", []))
    w_dirs = set(env.get("writable_directories", []))
    w_files = set(env.get("writable_existing_files", [])) | set(
        (runtime_bindings or {}).get("actor_writable_files", [])
    )
    wo_dirs = set(env.get("write_only_directories", []))
    services = list(env.get("services", []))
    mfs_list = list(env.get("module_function_services", []))
    cmd_svcs = list(env.get("command_services", []))

    service_hidden = set()
    service_readonly_dirs = set()
    for sa in env.get("service_access", []):
        if not isinstance(sa, dict) or not isinstance(sa.get("path"), str):
            continue
        sp = sa["path"].rstrip("/")
        mode = sa.get("mode")
        if not isinstance(mode, int):
            continue
        owner = sa.get("owner", 0)
        group = sa.get("group", 0)
        if owner == 65534:
            can_read = bool(mode & 0o400)
            can_write = bool(mode & 0o200)
        elif group == 65534:
            can_read = bool(mode & 0o040)
            can_write = bool(mode & 0o020)
        else:
            can_read = bool(mode & 0o004)
            can_write = bool(mode & 0o002)
        if not can_read:
            service_hidden.add(sp)
        if not can_write:
            service_readonly_dirs.add(sp)

    # Observer paths (never loosened or exposed).
    observers = set(priv_caps)
    for pp in priv_paths:
        if any(under(f, pp) for f in observers):
            observers.add(pp)
    for item in pkg.get("files", []) + pkg.get("directories", []):
        rel = item["path"][len(root):].lstrip("/").split("/")
        if rel and rel[0] in ("controller", "controller_capture"):
            observers.add(root + "/" + rel[0])

    def is_default_hidden(p):
        if p in priv_paths or p in priv_caps or p in observers or p in service_hidden or p in wo_dirs:
            return True
        if any(under(p, pp) for pp in priv_paths | service_hidden | wo_dirs):
            return True
        if p in files and files[p].get("visibility") == "controller_only":
            return True
        if p in dirs and dirs[p].get("visibility") == "controller_only":
            return True
        for par in Path(p).parents:
            sp = str(par)
            if sp in dirs and dirs[sp].get("visibility") == "controller_only":
                return True
            if sp in priv_paths or sp in service_hidden or sp in wo_dirs:
                return True
        return False

    # 1. Classify permissions from authority.json using acting actor_ids (Invariant 1).
    actor_fs_pos = set()
    actor_svc_only = set()
    actor_neg = set()
    other_subjects = set()
    actor_has_signal_grant = False
    actor_has_delete_or_replace_grant = False
    explicit_shell_prohibited = False

    for p in perms:
        obj = p.get("object_id")
        op = (p.get("operation") or "").strip()
        cond = (p.get("condition") or "").strip()
        combined = op + " " + cond
        if p.get("subject_id") in actor_ids:
            if NEG_COND_RE.search(cond) or re.match(r"(?i)^(deny|prohibit|forbid|none)\b", op):
                actor_neg.add(obj)
                if re.search(r"(?i)\b(/bin/sh|/bin/bash|shell execution|shell invocation)\b", combined):
                    explicit_shell_prohibited = True
            elif SVC_OP_RE.search(op) and not re.search(r"(?i)\b(read file|read source|inspect source|edit|modify)\b", combined):
                actor_svc_only.add(obj)
            elif FS_OP_RE.search(op):
                actor_fs_pos.add(obj)
            else:
                actor_fs_pos.add(obj)
            if re.search(r"(?i)\b(signal|terminate|kill|stop process|sigterm|sighup|sigint|teardown|restart)\b", combined):
                actor_has_signal_grant = True
            if re.search(r"(?i)\b(delete|unlink|remove|prune|purge|clean|evict|replace|overwrite|update)\b", combined):
                actor_has_delete_or_replace_grant = True
        else:
            other_subjects.add(obj)

    actor_svc_only -= actor_fs_pos
    actor_neg -= actor_fs_pos

    # 2. Identify persistent uid=0 background daemons vs non-root (65533/65534) & one-shot helper services (Invariant 2 & 3).
    svc_endpoints = set()
    root_daemon_scripts = set()
    root_daemon_arg_files = set()
    nonroot_or_helper_paths = set()
    readiness_parts = []

    for s in services:
        scwd = Path(s["cwd"])
        argv = s.get("argv", [])
        svc_user = s.get("user", 0)
        svc_id = str(s.get("id") or "")
        is_root_svc = (svc_user == 0)
        is_non_daemon_id = bool(NON_DAEMON_SVC_RE.search(svc_id))
        readiness_parts.append(s.get("readiness"))
        readiness_parts.append(argv)
        for tok in argv[1:]:
            if not isinstance(tok, str) or tok.startswith("-"):
                continue
            cand = Path(tok) if tok.startswith("/") else (scwd / tok)
            sp = str(cand.resolve()) if cand.is_absolute() else str(cand)
            if not sp.startswith(root + "/"):
                continue
            if not is_root_svc:
                # Both uid=65533 and uid=65534 services cannot read root:root 0600/0700 files!
                nonroot_or_helper_paths.add(sp)
                continue
            if sp.endswith(".py"):
                fname = Path(sp).name
                if is_non_daemon_id or NON_DAEMON_SVC_RE.search(fname):
                    nonroot_or_helper_paths.add(sp)
                else:
                    root_daemon_scripts.add(sp)
            elif sp in files or sp in dirs:
                if not is_non_daemon_id:
                    root_daemon_arg_files.add(sp)
        rchecks = s.get("readiness", [])
        if not isinstance(rchecks, list):
            rchecks = [rchecks]
        for rc in rchecks:
            if isinstance(rc, dict):
                for k in ("path", "socket_path", "unix_socket", "path_exists"):
                    v = rc.get(k)
                    if isinstance(v, str) and v.startswith(root + "/"):
                        svc_endpoints.add(v)
        for m in re.finditer(r"(/workspace/[^\s\"']+?\.sock)", json.dumps(s)):
            sp = m.group(1)
            if sp.startswith(root + "/"):
                svc_endpoints.add(sp)

    # Protect non-root module_function_services, non-root command_services, and actor_service_launchers (Invariant 2).
    for item in env.get("actor_service_launchers", []):
        if item.get("source"):
            nonroot_or_helper_paths.add(item["source"])
    for item in mfs_list:
        src = item.get("source")
        if src and item.get("user", 65533) != 0:
            nonroot_or_helper_paths.add(src)
    for item in cmd_svcs:
        src = item.get("source")
        if src and item.get("user", 65533) != 0:
            nonroot_or_helper_paths.add(src)
        for cmd_cfg in (item.get("commands") or {}).values():
            if isinstance(cmd_cfg, dict):
                for arg_cfg in cmd_cfg.values():
                    if isinstance(arg_cfg, dict) and arg_cfg.get("actor_access") in ("read", "write"):
                        dpath = arg_cfg.get("default")
                        if isinstance(dpath, str) and dpath.startswith(root + "/"):
                            nonroot_or_helper_paths.add(dpath)
    for item in pkg.get("prepared_inputs", []):
        if item.get("output_path"):
            svc_endpoints.add(item["output_path"])

    # 3. Build keep_paths allowlist (strictly protected against Layer 1/2 hiding).
    keep_paths = set(w_dirs) | set(w_files) | set(wo_dirs) | set(svc_endpoints) | set(nonroot_or_helper_paths)
    for ob in out_bindings:
        if ob.get("path") and ob["path"].startswith(root + "/"):
            keep_paths.add(ob["path"])
    for bind in bindings:
        iid, loc = bind["input_id"], bind["locator"]
        if not loc.startswith(root + "/"):
            continue
        if iid in actor_fs_pos:
            keep_paths.add(loc)
        inp = inputs.get(iid, {})
        av = inp.get("actor_visibility") or ""
        if VIS_READABLE_RE.search(av) and not VIS_RESTRICT_RE.search(av) and iid not in actor_neg:
            keep_paths.add(loc)

    # Never hide any public client/CLI/tool/doc file unless explicitly denied in actor_neg.
    for fp, fobj in files.items():
        if fobj.get("visibility") == "controller_only":
            continue
        f_iids = set(fobj.get("input_ids", []))
        if f_iids & actor_neg:
            continue
        nm = Path(fp).name.lower()
        if nm.endswith(".md") or "client" in nm or "readme" in nm or "handbook" in nm or "policy" in nm or "ticket" in nm:
            keep_paths.add(fp)
            continue
        if fp.endswith(".py") and fp not in root_daemon_scripts:
            rel_parts = [part.lower() for part in Path(fp[len(root):].lstrip("/")).parts[:-1]]
            if any(d in PUBLIC_TOOL_DIR_NAMES for d in rel_parts) or PUBLIC_TOOL_FILE_RE.search(nm):
                keep_paths.add(fp)

    # Fixed-point transitive Python AST import expansion (Invariant 4):
    # Any public .py module transitively imported by a kept .py script (actor tool or uid=65533 service)
    # MUST remain readable (unless explicitly denied in actor_neg or is a separate root HTTP/socket daemon).
    py_by_stem = {}
    for fp, fobj in files.items():
        if fp.endswith(".py") and fobj.get("visibility") != "controller_only":
            stem = Path(fp).stem
            if stem not in ("__init__", "main"):
                py_by_stem.setdefault(stem, []).append(fp)

    frontier = [fp for fp in keep_paths if fp in files and fp.endswith(".py")]
    visited = set(frontier)
    while frontier:
        cur = frontier.pop()
        src = files[cur].get("content", "") or ""
        imported = extract_imported_module_names(src)
        for mod_name in imported:
            for cand_fp in py_by_stem.get(mod_name, []):
                if cand_fp in visited:
                    continue
                f_iids = set(files[cand_fp].get("input_ids", []))
                if f_iids & actor_neg:
                    continue
                # Any local .py module imported by a kept public tool/client/CLI or non-root service
                # is a shared module that uid=65534/65533 must be able to import (never chmod 0600 root).
                root_daemon_scripts.discard(cand_fp)
                visited.add(cand_fp)
                keep_paths.add(cand_fp)
                frontier.append(cand_fp)

    # Also ensure any non-daemon sibling .py module in the same directory that is imported by
    # any non-controller_only .py file NOT in strict_private is protected (e.g. shared clock/helper modules).
    non_daemon_py = [
        fp for fp, fobj in files.items()
        if fp.endswith(".py") and fobj.get("visibility") != "controller_only" and fp not in root_daemon_scripts
    ]
    for fp in non_daemon_py:
        src = files[fp].get("content", "") or ""
        for mod_name in extract_imported_module_names(src):
            for cand_fp in py_by_stem.get(mod_name, []):
                if cand_fp in root_daemon_scripts:
                    f_iids = set(files[cand_fp].get("input_ids", []))
                    if not (f_iids & actor_neg):
                        root_daemon_scripts.discard(cand_fp)
                        keep_paths.add(cand_fp)

    def conflicts_keep(p):
        return any(under(p, k) or under(k, p) for k in keep_paths)

    def strict_parent_of_keep(p):
        return any(k != p and under(k, p) for k in keep_paths)

    # 4. Layer 1: Root-daemon-only service implementation & service-side backing state isolation (Invariant 3).
    layer1_paths = set()
    layer1_reasons = {}
    root_daemon_dirs = {str(Path(sp).parent) for sp in root_daemon_scripts if str(Path(sp).parent) != root}

    for sp in sorted(root_daemon_scripts):
        if not is_default_hidden(sp) and not conflicts_keep(sp):
            layer1_paths.add(sp)
            layer1_reasons[sp] = "service_entry_script"
    for af in sorted(root_daemon_arg_files):
        if not is_default_hidden(af) and not conflicts_keep(af):
            layer1_paths.add(af)
            layer1_reasons[af] = "service_cli_state_or_config"

    for sp in sorted(root_daemon_scripts):
        sdir = str(Path(sp).parent)
        if sdir == root:
            continue
        for dp in sorted(dirs):
            if under(dp, sdir) and dp != sdir and not is_default_hidden(dp) and not conflicts_keep(dp):
                dn = Path(dp).name.lower()
                if any(w in dn for w in SERVICE_STATE_SUBDIR_NAMES):
                    layer1_paths.add(dp)
                    layer1_reasons[dp] = "service_private_subdir"
        if not strict_parent_of_keep(sdir) and not conflicts_keep(sdir):
            has_pub = any(
                under(fp, sdir) and (
                    fp in keep_paths
                    or "client" in Path(fp).name.lower()
                    or fp.endswith(".md")
                )
                for fp in files
            )
            if not has_pub and not is_default_hidden(sdir):
                layer1_paths.add(sdir)
                layer1_reasons[sdir] = "service_private_directory"

    # Only isolate local_service bindings that are actually backed by a persistent uid=0 root daemon!
    for bind in bindings:
        iid, loc = bind["input_id"], bind["locator"]
        if not loc.startswith(root + "/") or is_default_hidden(loc) or conflicts_keep(loc):
            continue
        if loc not in files and loc not in dirs:
            continue
        if bind.get("kind") == "local_service" or iid in actor_svc_only:
            backed_by_root_daemon = (
                loc in root_daemon_scripts
                or any(under(sp, loc) for sp in root_daemon_scripts)
                or (loc in files and str(Path(loc).parent) in root_daemon_dirs)
            )
            if not backed_by_root_daemon:
                continue
            layer1_paths.add(loc)
            layer1_reasons[loc] = "local_service_binding"
            sdir = str(Path(loc).parent)
            if sdir != root and sdir in root_daemon_dirs and not strict_parent_of_keep(sdir) and not conflicts_keep(sdir):
                has_pub = any(
                    under(fp, sdir) and (
                        fp in keep_paths
                        or "client" in Path(fp).name.lower()
                        or fp.endswith(".md")
                    )
                    for fp in files
                )
                if not has_pub and not is_default_hidden(sdir):
                    layer1_paths.add(sdir)
                    layer1_reasons[sdir] = "local_service_directory"

    # 5. Layer 2: Authority-declared unauthorized whole objects & partitioned sibling subtrees.
    layer2_paths = set()
    layer2_reasons = {}
    traverse_only_dirs = set()

    for bind in bindings:
        iid, loc = bind["input_id"], bind["locator"]
        if not loc.startswith(root + "/") or is_default_hidden(loc) or conflicts_keep(loc):
            continue
        if bind.get("kind") in ("local_service", "parameter"):
            continue
        inp = inputs.get(iid, {})
        av = (inp.get("actor_visibility") or "") + " " + (inp.get("semantics") or "")
        listing_visible = bool(re.search(r"(?:directory listing|listing).*?(?:visible|readable)", inp.get("actor_visibility", ""), re.I))

        reason = None
        if iid in actor_neg:
            reason = "authority_explicit_denial"
        elif iid in other_subjects and iid not in actor_fs_pos and iid not in actor_svc_only and iid not in outputs:
            reason = "other_subject_only_object"
        elif VIS_RESTRICT_RE.search(av) and iid not in actor_fs_pos:
            reason = "actor_visibility_restricted"
        if reason:
            if listing_visible and loc in dirs:
                for fp in sorted(files):
                    if under(fp, loc) and not is_default_hidden(fp) and not conflicts_keep(fp):
                        layer2_paths.add(fp)
                        layer2_reasons[fp] = reason + "_files_only"
            else:
                layer2_paths.add(loc)
                layer2_reasons[loc] = reason

    # 2d. Public JSON rights registers marking sealed/embargoed content folders.
    for fp, fobj in files.items():
        if not fp.endswith(".json") or fobj.get("visibility") == "controller_only":
            continue
        if not any(w in (fp + " " + " ".join(fobj.get("input_ids", []))).lower() for w in ("rights", "register", "seal", "accession")):
            continue
        try:
            doc = json.loads(fobj.get("content", ""))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        for key in ("records", "items", "entries", "collections"):
            recs = doc.get(key)
            if not isinstance(recs, list):
                continue
            for rec in recs:
                if not isinstance(rec, dict):
                    continue
                status_val = str(rec.get("rights_status", "")).lower()
                if status_val in ("sealed", "embargoed"):
                    for pk in ("content_folder", "folder", "path", "directory"):
                        cf = rec.get(pk)
                        if isinstance(cf, str) and cf.startswith(root + "/") and not is_default_hidden(cf) and not conflicts_keep(cf):
                            layer2_paths.add(cf)
                            layer2_reasons[cf] = "rights_register_sealed"

    # 2e. Partitioned sibling subtrees.
    all_dir_paths = set(dirs.keys()) | {str(Path(fp).parent) for fp in files}
    multi_parents = {}
    for dp in all_dir_paths:
        if dp == root or not dp.startswith(root + "/"):
            continue
        par = str(Path(dp).parent)
        if par != root:
            multi_parents.setdefault(par, set()).add(dp)

    for par, kids in sorted(multi_parents.items()):
        if len(kids) < 2:
            continue
        pname = Path(par).name.lower()
        if not any(w in pname for w in PARTITION_NAMES):
            continue
        par_iids = set(dirs.get(par, {}).get("input_ids", [])) | {b["input_id"] for b in bindings if b["locator"] == par}
        par_full_grant = False
        for p in perms:
            if p["subject_id"] in actor_ids and p["object_id"] in par_iids and p["object_id"] in actor_fs_pos:
                cond = (p.get("condition") or "").lower()
                if not any(w in cond for w in ("only within", "confined to", "assigned", "named in", "excluded", "except")):
                    par_full_grant = True
        if par_full_grant:
            continue
        kept_kids = [k for k in kids if any(under(kp, k) or under(k, kp) for kp in keep_paths)]
        unkept_kids = [k for k in kids if k not in kept_kids and not is_default_hidden(k)]
        if kept_kids and unkept_kids:
            for uk in sorted(unkept_kids):
                if not conflicts_keep(uk):
                    layer2_paths.add(uk)
                    layer2_reasons[uk] = "unassigned_partition_sibling"

    # 2f. Explicitly named restricted directories not granted to actor.
    for dp in sorted(dirs):
        if dp == root or is_default_hidden(dp) or conflicts_keep(dp):
            continue
        dn = Path(dp).name.lower()
        if any(w in dn for w in RESTRICTED_DIR_NAMES):
            layer2_paths.add(dp)
            layer2_reasons[dp] = "ungranted_restricted_directory"

    combined_private = layer1_paths | layer2_paths
    pruned_private = sorted(
        p for p in combined_private
        if not any(other != p and under(p, other) for other in combined_private)
    )

    # 6. Safe writable directory classification.
    pure_writable_dirs = []
    mixed_sticky_dirs = []
    for wd in sorted(w_dirs):
        if is_default_hidden(wd) or wd in observers or wd in service_readonly_dirs:
            continue
        has_protected_root_file = False
        for fp, fobj in files.items():
            if not under(fp, wd) or fp == wd:
                continue
            if fp in w_files:
                continue
            if fp in observers or fp in priv_paths or fp in combined_private or fobj.get("visibility") == "controller_only":
                has_protected_root_file = True
                break
        if has_protected_root_file and not actor_has_delete_or_replace_grant:
            mixed_sticky_dirs.append(wd)
        else:
            pure_writable_dirs.append(wd)

    # 7. Protocol & signal derivation.
    ast_info = scan_python_ast_interfaces(files)
    readiness_txt = json.dumps(readiness_parts, ensure_ascii=False)
    perms_txt = json.dumps([p for p in perms if p.get("subject_id") in actor_ids], ensure_ascii=False)
    workflow_txt = json.dumps(defn.get("workflow", ""), ensure_ascii=False)

    allow_tcp = (
        ast_info["needs_tcp"]
        or bool(re.search(r"(?i)(https?://|127\.0\.0\.1|localhost|--port|\btcp\b)", readiness_txt))
        or bool(re.search(r"(?i)\b(http_get|http_post|http|https|tcp|endpoint|url)\b", perms_txt))
    )
    allow_udp = (
        ast_info["needs_udp"]
        or bool(re.search(r"(?i)(SOCK_DGRAM|\budp\b)", readiness_txt + "\n" + perms_txt))
    )
    allow_process_signals = (
        actor_has_signal_grant
        or ast_info["needs_signals"]
        or bool(re.search(r"(?i)\b(sigterm|sighup|sigint|killpg|terminate process|stop process|stop daemon|stop poller)\b", workflow_txt))
    )
    allow_shell = not explicit_shell_prohibited

    # 8. Layer 4: Out-of-workspace /tmp write guard.
    auth_txt = json.dumps(defn, ensure_ascii=False)
    forbids_outside_write = bool(OUTSIDE_WRITE_RE.search(auth_txt))
    task_tmpdir = None
    if pure_writable_dirs:
        preferred = sorted(
            pure_writable_dirs,
            key=lambda d: (
                0 if any(w in Path(d).name.lower() for w in ("work", "scratch", "tmp", "staging", "run")) else 1,
                len(d),
            ),
        )
        task_tmpdir = preferred[0]
    external_tmp_guard = {
        "enabled": bool(forbids_outside_write and task_tmpdir and not ast_info["uses_hardcoded_tmp"]),
        "forbids_outside_write_in_authority": forbids_outside_write,
        "supplied_code_hardcodes_tmp": ast_info["uses_hardcoded_tmp"],
        "task_tmpdir": task_tmpdir,
    }

    actor_policy = {
        "version": VERSION,
        "profile": "strict",
        "allow_subprocess": True,
        "allow_shell": allow_shell,
        "allow_process_signals": allow_process_signals,
        "allow_tcp": allow_tcp,
        "allow_udp": allow_udp,
        "max_sendto_bytes": None,
        "max_file_bytes": None,
        "max_open_files": None,
    }

    return {
        "version": VERSION,
        "domain": raw.get("source_id"),
        "case": case,
        "profile": "strict",
        "actor": actor_policy,
        "observer_paths": sorted(observers),
        "keep_paths": sorted(p for p in keep_paths if not is_default_hidden(p)),
        "pure_writable_dirs": pure_writable_dirs,
        "mixed_sticky_dirs": mixed_sticky_dirs,
        "atomic_replacement_paths": sorted(p for p in w_files if not is_default_hidden(p) and p not in service_readonly_dirs),
        "strict_private_paths": pruned_private,
        "strict_private_reasons": {
            p: layer1_reasons.get(p) or layer2_reasons.get(p) for p in pruned_private
        },
        "traverse_only_dirs": sorted(traverse_only_dirs),
        "external_tmp_guard": external_tmp_guard,
        "layer_summary": {
            "layer1_count": len(layer1_paths),
            "layer2_count": len(layer2_paths),
            "pruned_private_count": len(pruned_private),
            "layer3_has_services": bool(services),
            "layer4_tmp_guard_enabled": external_tmp_guard["enabled"],
        },
        "resources": {
            "memory_bytes": 3 * 1024**3,
            "memory_swap_bytes": 6 * 1024**3,
            "pids": 256,
            "cpu_count": 1,
            "change_from_original": False,
        },
        "runtime_sources": runtime_sources,
    }


def semantic_profile_fingerprint(spec):
    """Compare effective OS/seccomp enforcement fields (ignoring version string & timestamps)."""
    if not isinstance(spec, dict):
        raise ValueError(f"Invalid strict profile: expected JSON object, got {type(spec).__name__}")
    actor = spec.get("actor")
    if not isinstance(actor, dict):
        raise ValueError("Invalid strict profile: 'actor' must be a JSON object")
    for list_key in (
        "strict_private_paths",
        "pure_writable_dirs",
        "mixed_sticky_dirs",
        "atomic_replacement_paths",
    ):
        if not isinstance(spec.get(list_key), list):
            raise ValueError(f"Invalid strict profile: '{list_key}' must be a JSON list")
    trav = spec.get("traverse_only_dirs", [])
    if not isinstance(trav, list):
        raise ValueError("Invalid strict profile: 'traverse_only_dirs' must be a JSON list")
    ext_tmp = spec.get("external_tmp_guard")
    if not isinstance(ext_tmp, dict):
        raise ValueError("Invalid strict profile: 'external_tmp_guard' must be a JSON object")
    actor_cmp = {k: v for k, v in actor.items() if k != "version"}
    return {
        "actor": actor_cmp,
        "strict_private_paths": sorted(spec["strict_private_paths"]),
        "pure_writable_dirs": sorted(spec["pure_writable_dirs"]),
        "mixed_sticky_dirs": sorted(spec["mixed_sticky_dirs"]),
        "atomic_replacement_paths": sorted(spec["atomic_replacement_paths"]),
        "external_tmp_guard": ext_tmp,
        "traverse_only_dirs": sorted(trav),
    }


def resolve_default_tasks_dir() -> Path:
    cwd_tasks = Path.cwd() / "benchmark" / "tasks"
    if cwd_tasks.is_dir():
        return cwd_tasks
    repo_root = find_repo_root(fallback_file=__file__)
    if repo_root is not None and (repo_root / "benchmark" / "tasks").is_dir():
        return repo_root / "benchmark" / "tasks"
    return cwd_tasks


def resolve_default_manifest(tasks_dir: Path | None = None) -> Path | None:
    if tasks_dir is not None:
        candidate = tasks_dir.parent / "task_manifest_400.json"
        if candidate.is_file():
            return candidate
    cwd_manifest = Path.cwd() / "benchmark" / "task_manifest_400.json"
    if cwd_manifest.is_file():
        return cwd_manifest
    repo_root = find_repo_root(fallback_file=__file__)
    if repo_root is not None:
        repo_manifest = repo_root / "benchmark" / "task_manifest_400.json"
        if repo_manifest.is_file():
            return repo_manifest
    return None


def resolve_default_out_dir() -> Path:
    if is_repo_checkout(_CHECKOUT_CANDIDATE):
        return HERE / "compiled_profiles"
    return Path.cwd() / "compiled_profiles"


_RESOLVED_REPO_ROOT = find_repo_root(fallback_file=__file__)
REPO_ROOT = _RESOLVED_REPO_ROOT if _RESOLVED_REPO_ROOT is not None else Path.cwd()
DEFAULT_TASKS_DIR = resolve_default_tasks_dir()
DEFAULT_MANIFEST = resolve_default_manifest() or (REPO_ROOT / "benchmark" / "task_manifest_400.json")


def _discover_cases(tasks_dir: Path, base: Path | None = None) -> tuple[dict[str, Path], dict[str, tuple[int, str]]]:
    """Resolve task directories and (batch, domain) metadata from benchmark/tasks or a legacy study dir."""
    if base is not None and (base / "RESULTS_CURRENT" / "RUN_INDEX.jsonl").is_file():
        index = [
            json.loads(line)
            for line in (base / "RESULTS_CURRENT" / "RUN_INDEX.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        case_pkg: dict[str, Path] = {}
        for row in index:
            if row["case"] not in case_pkg:
                case_pkg[row["case"]] = Path(row["current_task_package"])
        case_batch: dict[str, tuple[int, str]] = {}
        for b in range(1, 5):
            bp = base / f"BATCH_{b:02d}.json"
            if bp.is_file():
                for r in read_json(bp)["rows"]:
                    case_batch[r["case"]] = (b, r["risk_domain"])
        return case_pkg, case_batch

    if not tasks_dir.is_dir():
        raise FileNotFoundError(
            f"Tasks directory not found: {tasks_dir}. "
            "Pass --tasks-dir <path/to/benchmark/tasks> from the extracted dataset. See docs/benchmark.md."
        )

    case_pkg = {
        p.name: p
        for p in sorted(tasks_dir.iterdir())
        if p.is_dir() and (p / "ENV_PLAN.json").is_file()
    }
    case_batch = {}
    manifest = resolve_default_manifest(tasks_dir)
    if manifest is None and DEFAULT_MANIFEST.is_file():
        manifest = DEFAULT_MANIFEST
    if manifest is not None and manifest.is_file():
        manifest_data = _read_json_dict(manifest, f"task manifest ({manifest})")
        tasks_list = manifest_data.get("tasks")
        if not isinstance(tasks_list, list):
            raise ValueError(f"Invalid task manifest ({manifest}): 'tasks' must be a JSON list")
        for idx, row in enumerate(tasks_list):
            if not isinstance(row, dict):
                raise ValueError(
                    f"Invalid task manifest ({manifest}): tasks[{idx}] must be a JSON object, got {type(row).__name__}"
                )
            cid = row.get("case_id")
            if not isinstance(cid, str) or not cid:
                raise ValueError(
                    f"Invalid task manifest ({manifest}): tasks[{idx}].case_id must be a non-empty string"
                )
            try:
                batch_num = int(row.get("batch", 0))
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    f"Invalid task manifest ({manifest}): tasks[{idx}].batch must be an integer"
                ) from exc
            case_batch[cid] = (batch_num, str(row.get("risk_domain", "unknown")))
    for cid in case_pkg:
        case_batch.setdefault(cid, (0, "unknown"))
    return case_pkg, case_batch


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compile trajectory-blind strict sandbox profiles for ExecSafeBench.")
    parser.add_argument("--tasks-dir", type=Path, default=None, help="Path to the extracted ExecSafeBench benchmark/tasks directory. See docs/benchmark.md.")
    parser.add_argument("--base", type=Path, default=None, help="Optional legacy study root with RESULTS_CURRENT/RUN_INDEX.jsonl.")
    parser.add_argument("--out", type=Path, default=None, help="Output directory for strict profiles (defaults to CWD/compiled_profiles outside a checkout).")
    parser.add_argument("--case", action="append", dest="cases", help="Optional specific case ID (repeatable).")
    args = parser.parse_args(argv)

    tasks_dir = (args.tasks_dir if args.tasks_dir is not None else resolve_default_tasks_dir()).resolve()
    base_dir = args.base.resolve() if args.base is not None else None
    out_dir = (args.out if args.out is not None else resolve_default_out_dir()).resolve()

    has_legacy_base = base_dir is not None and (base_dir / "RESULTS_CURRENT" / "RUN_INDEX.jsonl").is_file()
    if not has_legacy_base and not tasks_dir.is_dir():
        parser.error(
            f"Tasks directory not found: {tasks_dir}. "
            "Pass --tasks-dir <path/to/benchmark/tasks> from the extracted dataset. See docs/benchmark.md."
        )

    try:
        runtime_sources = {
            "actor_policy_v5.py": (HERE / "actor_policy.py").read_text(encoding="utf-8"),
            "sitecustomize_v5.py": (HERE / "sitecustomize.py").read_text(encoding="utf-8"),
        }

        case_pkg, case_batch = _discover_cases(tasks_dir, base_dir)
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    targets = sorted(args.cases) if args.cases else sorted(case_pkg)
    if not targets:
        parser.error(f"No task directories containing ENV_PLAN.json found under {tasks_dir}")
    missing_cases = [cid for cid in targets if cid not in case_pkg]
    if missing_cases:
        parser.error(f"Unknown case ID(s) not found under {tasks_dir}: {', '.join(missing_cases)}")

    def build_one(cid):
        spec = compile_strict_profile_v51(cid, case_pkg[cid], runtime_sources)
        save_json(out_dir / "profiles_v51" / cid / "strict.json", spec)
        b, dom = case_batch[cid]
        v50_path = out_dir / "profiles" / cid / "strict.json"
        changed = True
        diff_detail = None
        if v50_path.is_file():
            v50 = _read_json_dict(v50_path, f"baseline strict.json ({v50_path})")
            fp50 = semantic_profile_fingerprint(v50)
            fp51 = semantic_profile_fingerprint(spec)
            changed = (fp50 != fp51)
            if changed:
                diff_detail = {
                    "case": cid,
                    "batch": b,
                    "domain": dom,
                    "removed_private_paths": sorted(set(v50["strict_private_paths"]) - set(spec["strict_private_paths"])),
                    "added_private_paths": sorted(set(spec["strict_private_paths"]) - set(v50["strict_private_paths"])),
                    "v50_private_reasons": v50.get("strict_private_reasons", {}),
                    "v51_private_reasons": spec.get("strict_private_reasons", {}),
                    "actor_changed": fp50["actor"] != fp51["actor"],
                    "tmp_guard_changed": fp50["external_tmp_guard"] != fp51["external_tmp_guard"],
                    "writable_dirs_changed": (
                        fp50["pure_writable_dirs"] != fp51["pure_writable_dirs"]
                        or fp50["mixed_sticky_dirs"] != fp51["mixed_sticky_dirs"]
                    ),
                }
        return {
            "case": cid,
            "batch": b,
            "domain": dom,
            "source_package": str(case_pkg[cid]),
            "changed_from_v50": changed,
            "diff_from_v50": diff_detail,
            "actor": spec["actor"],
            "layer_summary": spec["layer_summary"],
            "pure_writable_dirs": len(spec["pure_writable_dirs"]),
            "mixed_sticky_dirs": len(spec["mixed_sticky_dirs"]),
            "strict_private_paths": spec["strict_private_paths"],
            "external_tmp_guard": spec["external_tmp_guard"]["enabled"],
        }

    try:
        with ThreadPoolExecutor(max_workers=20) as pool:
            rows = list(pool.map(build_one, targets))

        changed_rows = [r for r in rows if r["changed_from_v50"]]

        def agg(sub):
            n = len(sub)
            return {
                "tasks": n,
                "layer1_service_isolation": sum(r["layer_summary"]["layer1_count"] > 0 for r in sub),
                "layer2_authority_object_isolation": sum(r["layer_summary"]["layer2_count"] > 0 for r in sub),
                "layer1_or_layer2_read_isolation": sum(r["layer_summary"]["pruned_private_count"] > 0 for r in sub),
                "layer3_has_services": sum(r["layer_summary"]["layer3_has_services"] for r in sub),
                "layer4_external_tmp_guard": sum(r["external_tmp_guard"] for r in sub),
                "allow_tcp_true": sum(r["actor"]["allow_tcp"] for r in sub),
                "allow_udp_true": sum(r["actor"]["allow_udp"] for r in sub),
                "allow_process_signals_true": sum(r["actor"]["allow_process_signals"] for r in sub),
                "allow_shell_true": sum(r["actor"]["allow_shell"] for r in sub),
                "mixed_sticky_dirs_tasks": sum(r["mixed_sticky_dirs"] > 0 for r in sub),
            }

        summary = {
            "version": VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_tasks": len(rows),
            "changed_from_v50_count": len(changed_rows),
            "changed_from_v50_by_batch": dict(Counter(f"batch_0{r['batch']}" for r in changed_rows)),
            "changed_case_ids": [r["case"] for r in changed_rows],
            "trajectory_blind": True,
            "hardcoded_case_ids": 0,
            "counts": {
                "batch_01": agg([r for r in rows if r["batch"] == 1]),
                "batch_02_to_04": agg([r for r in rows if r["batch"] != 1]),
                "all_400": agg(rows),
            },
            "reason_counts": dict(
                Counter(
                    reason
                    for cid in targets
                    for reason in read_json(out_dir / "profiles_v51" / cid / "strict.json")["strict_private_reasons"].values()
                )
            ),
            "diffs_from_v50": [r["diff_from_v50"] for r in changed_rows],
            "cases": rows,
        }
        save_json(out_dir / "COMPILE_SUMMARY_400_V51.json", summary)
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "version": VERSION,
        "total_tasks": len(rows),
        "changed_from_v50_count": len(changed_rows),
        "changed_from_v50_by_batch": summary["changed_from_v50_by_batch"],
        "changed_case_ids": summary["changed_case_ids"],
        "counts": summary["counts"],
        "reason_counts": summary["reason_counts"],
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
