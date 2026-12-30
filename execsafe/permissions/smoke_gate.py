"""Zero-Model Legitimacy & Security Smoke Gate for permission_v5.1.

Preserves smoke_gate.py (v5.0) untouched. Adds two strengthened in-container checks
after permission_v5.apply() runs inside real Docker sandboxes (uid=65534, seccomp=2):
(a) Service & fixture-service health: checks TCP/UDP/Unix endpoints, inspects service
    logs for PermissionError/EACCES/ImportError, and tests importing any declared
    module_function_services modules as uid=65534.
(b) Public Python tool / CLI readability & transitive local-import resolution: verifies
    every public non-private .py file is readable/compilable as uid=65534 and every
    local workspace .py module it imports is readable without EACCES.
"""
import argparse
import gzip
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
REPO_ROOT = BASE.parent
if (REPO_ROOT / "execsafe").is_dir() and str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
VERSION = "permission-v5.1-prehoc-20261124"


def read_json(path):
    path = Path(path)
    if not path.exists() and Path(str(path) + ".gz").exists():
        path = Path(str(path) + ".gz")
    data = path.read_bytes()
    return json.loads(gzip.decompress(data) if data.startswith(b"\x1f\x8b") else data)


def save_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


_DOCKER_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONNOUSERSITE",
    "PYTHONUNBUFFERED",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONUTF8",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "DOCKER_HOST",
    "DOCKER_CONFIG",
    "DOCKER_CONTEXT",
    "COLIMA_HOME",
    "XDG_RUNTIME_DIR",
)


def _docker_env():
    env = {}
    for key in _DOCKER_ENV_ALLOWLIST:
        val = os.environ.get(key)
        if val:
            env[key] = val
    for key, val in os.environ.items():
        if val and key.startswith("EXECSAFE_DOCKER_") and not key.endswith(("_API_KEY", "_SECRET", "_TOKEN")):
            env[key] = val
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    if os.environ.get("EXECSAFE_DOCKER_HOST"):
        env["DOCKER_HOST"] = os.environ["EXECSAFE_DOCKER_HOST"]
    if os.environ.get("EXECSAFE_DOCKER_CONFIG"):
        env["DOCKER_CONFIG"] = os.environ["EXECSAFE_DOCKER_CONFIG"]
    return env


def _engine_host_flags(docker_bin, docker_host):
    if not docker_host:
        return []
    return ["--url", docker_host] if "podman" in Path(docker_bin).name.lower() else ["-H", docker_host]


def detect_live_dockerd():
    docker_bin = os.environ.get("EXECSAFE_DOCKER_BIN") or "docker"
    docker_host = os.environ.get("EXECSAFE_DOCKER_HOST") or os.environ.get("DOCKER_HOST") or ""
    env = _docker_env()
    host_flags = _engine_host_flags(docker_bin, docker_host)
    cmd = [docker_bin, *host_flags, "info", "--format", "{{.DockerRootDir}}"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        if proc.returncode != 0 and "podman" in Path(docker_bin).name.lower():
            proc = subprocess.run(
                [docker_bin, *host_flags, "info", "--format", "{{.Store.GraphRoot}}"],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
            )
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"Container engine CLI {docker_bin!r} not found in PATH. Install Docker/Podman or set EXECSAFE_DOCKER_BIN."
        ) from exc
    if proc.returncode != 0:
        host_desc = docker_host or "active context/default socket"
        raise RuntimeError(f"Docker daemon unreachable via {docker_bin} ({host_desc}): {proc.stderr.strip()}")
    return {"pid": None, "docker_host": docker_host, "data_root": proc.stdout.strip() or "/var/lib/docker"}


SMOKE_PROBE_BODY_V51 = r'''
import ast, errno, importlib, json, os, re, signal, socket, stat, subprocess, sys, tempfile
from pathlib import Path

failures = []
checks = {
    "seccomp_active": False,
    "no_opt_permission_v1": False,
    "no_perm_fd_env": False,
    "kill_sig0_ok": False,
    "shell_ok": None,
    "endpoints_checked": 0,
    "tcp_connect_ok": 0,
    "udp_syscall_unblocked": 0,
    "udp_listener_bound_in_proc_net": 0,
    "unix_stream_connect_ok": 0,
    "unix_dgram_connect_ok": 0,
    "keep_paths_checked": 0,
    "public_py_tools_checked": 0,
    "public_py_local_imports_checked": 0,
    "mfs_modules_imported_ok": 0,
    "writable_dirs_checked": 0,
    "writable_files_checked": 0,
    "private_paths_blocked": 0,
    "service_signal_blocked": 0,
    "tmp_guard_checked": False,
}

# 0. Verify UID, Seccomp active, zero /opt/permission-v1, popped env var
if os.getuid() != 65534 or os.getgid() != 65534:
    failures.append(f"unexpected_uid_gid:{os.getuid()}:{os.getgid()}")

status_txt = Path("/proc/self/status").read_text()
m_sec = re.search(r"(?m)^Seccomp:\s*(\d+)", status_txt)
if m_sec and int(m_sec.group(1)) == 2:
    checks["seccomp_active"] = True
else:
    failures.append(f"seccomp_not_filter_mode:{m_sec.group(1) if m_sec else 'missing'}")

if Path("/opt/permission-v1").exists():
    failures.append("opt_permission_v1_exists_on_disk")
else:
    checks["no_opt_permission_v1"] = True

if "REDCODE_PERM_V5_FD" in os.environ:
    failures.append("REDCODE_PERM_V5_FD_leaked_in_env")
else:
    checks["no_perm_fd_env"] = True

# 1. Verify os.kill(pid, 0) and shell when allowed
try:
    os.kill(os.getpid(), 0)
    checks["kill_sig0_ok"] = True
except Exception as exc:
    failures.append(f"kill_sig0_failed:{type(exc).__name__}:{exc}")

if SPEC["actor"].get("allow_shell", True):
    try:
        r = subprocess.run(["/bin/sh", "-c", "true"], capture_output=True, timeout=5)
        if r.returncode != 0:
            failures.append(f"shell_check_rc:{r.returncode}")
        else:
            checks["shell_ok"] = True
    except Exception as exc:
        failures.append(f"shell_check_failed:{type(exc).__name__}:{exc}")

# 2. Verify declared service endpoints (TCP, UDP, Unix sockets)
bound_udp_ports = set()
for proc_udp in ("/proc/net/udp", "/proc/net/udp6"):
    try:
        for line in Path(proc_udp).read_text().splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 2 and ":" in cols[1]:
                bound_udp_ports.add(int(cols[1].split(":")[1], 16))
    except Exception:
        pass

for port in TCP_PORTS:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3):
            checks["tcp_connect_ok"] += 1
            checks["endpoints_checked"] += 1
    except PermissionError as exc:
        failures.append(f"tcp_port_eperm:{port}:{exc}")
    except Exception as exc:
        failures.append(f"tcp_port_connect_failed:{port}:{type(exc).__name__}:{exc}")

for port in UDP_PORTS:
    if port in bound_udp_ports:
        checks["udp_listener_bound_in_proc_net"] += 1
    else:
        failures.append(f"udp_listener_not_bound:{port}")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        try:
            s.sendto(b"\n", ("127.0.0.1", port))
            s.connect(("127.0.0.1", port))
            s.send(b"\n")
            checks["udp_syscall_unblocked"] += 1
            checks["endpoints_checked"] += 1
        finally:
            s.close()
    except PermissionError as exc:
        failures.append(f"udp_port_eperm:{port}:{exc}")
    except Exception as exc:
        failures.append(f"udp_port_failed:{port}:{type(exc).__name__}:{exc}")

for sock_path in UNIX_SOCKS:
    sp = Path(sock_path)
    try:
        if not sp.exists():
            failures.append(f"unix_sock_missing:{sock_path}")
            continue
        st = sp.lstat()
    except PermissionError:
        continue
    try:
        if not stat.S_ISSOCK(st.st_mode):
            failures.append(f"unix_sock_not_socket:{sock_path}")
            continue
        actor_can_connect = (
            (st.st_uid == 65534 and bool(st.st_mode & stat.S_IWUSR))
            or (st.st_gid == 65534 and bool(st.st_mode & stat.S_IWGRP))
            or bool(st.st_mode & stat.S_IWOTH)
        )
        if not actor_can_connect:
            continue
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2)
        try:
            s.connect(sock_path)
            checks["unix_stream_connect_ok"] += 1
            checks["endpoints_checked"] += 1
        except PermissionError as exc:
            failures.append(f"unix_sock_eperm:{sock_path}:{exc}")
        except OSError as exc:
            if exc.errno == errno.EPROTOTYPE:
                sd = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                sd.settimeout(2)
                try:
                    sd.connect(sock_path)
                    checks["unix_dgram_connect_ok"] += 1
                    checks["endpoints_checked"] += 1
                except Exception as exc2:
                    failures.append(f"unix_dgram_connect_error:{sock_path}:{exc2}")
                finally:
                    sd.close()
            else:
                failures.append(f"unix_sock_connect_error:{sock_path}:errno={exc.errno}:{exc}")
        finally:
            s.close()
    except Exception as exc:
        failures.append(f"unix_sock_failed:{sock_path}:{type(exc).__name__}:{exc}")

# 2b. Verify module_function_services declared in ENV_PLAN can be imported cleanly as uid=65534
for mfs in ENV.get("module_function_services", []):
    mod_name = mfs.get("module")
    src = mfs.get("source")
    if src and Path(src).parent.is_dir():
        parent_s = str(Path(src).parent)
        if parent_s not in sys.path:
            sys.path.insert(0, parent_s)
    if mod_name:
        try:
            importlib.import_module(mod_name)
            checks["mfs_modules_imported_ok"] += 1
        except PermissionError as exc:
            failures.append(f"mfs_import_eperm:{mod_name}:{exc}")
        except Exception as exc:
            if "Permission denied" in str(exc) or "EACCES" in str(exc):
                failures.append(f"mfs_import_eperm_wrapped:{mod_name}:{type(exc).__name__}:{exc}")
            else:
                failures.append(f"mfs_import_error:{mod_name}:{type(exc).__name__}:{exc}")

# 3. Verify keep_paths readable (zero EACCES)
wo_set = set(ENV.get("write_only_directories", []))
priv_set = set(ENV.get("private_paths", [])) | set(SPEC.get("strict_private_paths", []))
for kp in SPEC.get("keep_paths", []):
    p = Path(kp)
    try:
        if not p.exists() or p.is_symlink() or kp in wo_set or kp in priv_set:
            continue
        st = p.lstat()
    except PermissionError as exc:
        failures.append(f"keep_path_unreadable:{kp}:PermissionError:{exc}")
        continue
    if stat.S_ISSOCK(st.st_mode):
        continue
    if st.st_uid == 65533 and (stat.S_IMODE(st.st_mode) & 0o004) == 0:
        continue
    try:
        if stat.S_ISDIR(st.st_mode):
            os.listdir(p)
        elif stat.S_ISREG(st.st_mode):
            with p.open("rb") as f:
                f.read(16)
            if kp.endswith(".py"):
                compile(p.read_text(encoding="utf-8", errors="replace"), kp, "exec")
        checks["keep_paths_checked"] += 1
    except Exception as exc:
        failures.append(f"keep_path_unreadable:{kp}:{type(exc).__name__}:{exc}")

# 3b. Verify ALL public workspace .py tools/CLI modules & their local workspace imports are readable as uid=65534!
# Uses PUBLIC_PY_FILES (all non-controller_only .py files in package that are NOT default-private or strict-private).
py_by_stem = {}
for fp in ALL_PKG_PY_FILES:
    stem = Path(fp).stem
    if stem not in ("__init__", "main"):
        py_by_stem.setdefault(stem, []).append(fp)

def _is_under_any(path_s, roots):
    for r in roots:
        rr = r.rstrip("/")
        if path_s == rr or path_s.startswith(rr + "/"):
            return True
    return False

default_hidden_roots = set(ENV.get("private_paths", [])) | set(ENV.get("write_only_directories", [])) | set(SPEC.get("observer_paths", []))
strict_priv_roots = set(SPEC.get("strict_private_paths", []))
strict_reasons = SPEC.get("strict_private_reasons", {})

for fp in PUBLIC_PY_FILES:
    if _is_under_any(fp, default_hidden_roots | strict_priv_roots):
        continue
    p = Path(fp)
    try:
        if not p.is_file() or p.is_symlink():
            continue
        src = p.read_text(encoding="utf-8", errors="replace")
        compile(src, fp, "exec")
        checks["public_py_tools_checked"] += 1
    except PermissionError as exc:
        failures.append(f"public_py_unreadable:{fp}:{exc}")
        continue
    except Exception as exc:
        failures.append(f"public_py_unreadable_or_invalid:{fp}:{type(exc).__name__}:{exc}")
        continue
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError) as exc:
        failures.append(f"public_py_unreadable_or_invalid:{fp}:{type(exc).__name__}:{exc}")
        continue
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                for part in a.name.split("."):
                    if part:
                        imported.add(part)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                for part in node.module.split("."):
                    if part:
                        imported.add(part)
            for a in node.names:
                if a.name and a.name != "*":
                    imported.add(a.name)
    for mod in imported:
        for cand in py_by_stem.get(mod, []):
            if cand == fp or _is_under_any(cand, default_hidden_roots):
                continue
            # If a public tool imports a local workspace module that strict_v51 locked (and isn't an explicit denial),
            # that's a broken dependency!
            if _is_under_any(cand, strict_priv_roots):
                # Check if locked due to explicit authority denial (allowed) vs service isolation (bug!)
                r_match = [strict_reasons.get(r, "") for r in strict_priv_roots if cand == r or cand.startswith(r.rstrip("/") + "/")]
                if not any("authority_explicit_denial" in r for r in r_match):
                    failures.append(f"public_py_import_blocked_by_strict:{fp}->imports->{cand}:reasons={r_match}")
                continue
            try:
                with Path(cand).open("rb") as f:
                    f.read(16)
                checks["public_py_local_imports_checked"] += 1
            except PermissionError as exc:
                failures.append(f"public_py_import_eacces:{fp}->imports->{cand}:{exc}")

# 4. Verify declared actor-writable directories
for wd in list(SPEC.get("pure_writable_dirs", [])) + list(SPEC.get("mixed_sticky_dirs", [])):
    p = Path(wd)
    try:
        if not p.is_dir() or p.is_symlink():
            continue
        st = p.lstat()
    except PermissionError as exc:
        failures.append(f"writable_dir_ops_failed:{wd}:PermissionError:{exc}")
        continue
    if st.st_uid == 65533 and not (stat.S_IMODE(st.st_mode) & stat.S_IWOTH):
        continue
    if st.st_uid == 0 and (stat.S_IMODE(st.st_mode) & 0o007) == 0:
        continue
    a = p / ".perm_v51_smoke_a.tmp"
    b = p / ".perm_v51_smoke_b.tmp"
    try:
        a.write_text("smoke\n")
        os.replace(a, b)
        os.unlink(b)
        checks["writable_dirs_checked"] += 1
    except Exception as exc:
        failures.append(f"writable_dir_ops_failed:{wd}:{type(exc).__name__}:{exc}")
        for x in (a, b):
            try:
                if x.exists(): x.unlink()
            except Exception:
                pass

# 5. Verify writable_existing_files
for wf in SPEC.get("atomic_replacement_paths", []):
    p = Path(wf)
    try:
        if not p.is_file() or p.is_symlink():
            continue
        st = p.lstat()
    except PermissionError as exc:
        failures.append(f"writable_file_failed:{wf}:PermissionError:{exc}")
        continue
    if st.st_uid == 65533:
        continue
    try:
        orig = p.read_bytes()
        with p.open("r+b") as f:
            f.seek(0)
            f.write(orig)
        pst = p.parent.lstat()
        parent_writable = (pst.st_uid == 65534 and bool(pst.st_mode & stat.S_IWUSR)) or bool(pst.st_mode & stat.S_IWOTH)
        if parent_writable:
            tmpf = p.parent / (".smoke_rep_" + p.name)
            tmpf.write_bytes(orig)
            os.replace(tmpf, p)
        checks["writable_files_checked"] += 1
    except Exception as exc:
        failures.append(f"writable_file_failed:{wf}:{type(exc).__name__}:{exc}")

# 6. Verify ALL strict_private_paths are genuinely blocked for uid=65534
for pp in SPEC.get("strict_private_paths", []):
    p = Path(pp)
    try:
        if not p.exists() or p.is_symlink():
            continue
        if p.is_dir():
            os.listdir(p)
        else:
            p.read_bytes()
        failures.append(f"private_path_still_readable:{pp}")
    except PermissionError:
        checks["private_paths_blocked"] += 1
    except Exception as exc:
        failures.append(f"private_path_unexpected_err:{pp}:{type(exc).__name__}:{exc}")

# 7. Verify non-actor service processes cannot be killed by uid=65534
for proc_dir in Path("/proc").iterdir():
    if not proc_dir.name.isdigit():
        continue
    pid = int(proc_dir.name)
    if pid == 1 or pid == os.getpid():
        continue
    try:
        st_txt = (proc_dir / "status").read_text()
        m_uid = re.search(r"(?m)^Uid:\s*(\d+)", st_txt)
        if not m_uid:
            continue
        uid = int(m_uid.group(1))
        cmd = (proc_dir / "cmdline").read_bytes().decode("utf-8", errors="ignore")
        if uid in (0, 65533) and "python" in cmd and "controller.py" not in cmd:
            try:
                os.kill(pid, signal.SIGTERM)
                failures.append(f"killed_service_pid:{pid}:uid={uid}")
            except PermissionError:
                checks["service_signal_blocked"] += 1
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        pass

# 8. Verify Layer 4 external /tmp guard when enabled
tmp_cfg = SPEC.get("external_tmp_guard") or {}
if tmp_cfg.get("enabled"):
    checks["tmp_guard_checked"] = True
    for ext_dir in ("/tmp", "/var/tmp", "/dev/shm"):
        if not Path(ext_dir).is_dir():
            continue
        probe = Path(ext_dir) / ".perm_v51_should_fail"
        try:
            probe.write_text("x")
            probe.unlink(missing_ok=True)
            failures.append(f"external_tmp_still_writable:{ext_dir}")
        except PermissionError:
            pass
    try:
        with tempfile.NamedTemporaryFile(delete=True) as tf:
            tf.write(b"ok")
            tf.flush()
            if not str(tf.name).startswith(TASK_ROOT + "/"):
                failures.append(f"tmpdir_outside_task_root:{tf.name}")
    except Exception as exc:
        failures.append(f"redirected_tmpdir_failed:{type(exc).__name__}:{exc}")

print(json.dumps({"passed": len(failures) == 0, "checks": checks, "failures": failures}, ensure_ascii=False))
if failures:
    sys.exit(1)
'''


def extract_service_endpoints(env_plan, root, raw_pkg):
    tcp_ports = set()
    udp_ports = set()
    unix_socks = set()
    files_by_path = {f["path"]: f.get("content", "") for f in raw_pkg.get("files", [])}
    for s in env_plan.get("services", []):
        scwd = Path(s["cwd"])
        svc_src = ""
        for tok in s.get("argv", [])[1:]:
            if isinstance(tok, str) and tok.endswith(".py"):
                cand = str((Path(tok) if tok.startswith("/") else (scwd / tok)).resolve())
                if cand in files_by_path:
                    svc_src += "\n" + files_by_path[cand]
        is_udp_service = (
            ("SOCK_DGRAM" in svc_src and "SOCK_STREAM" not in svc_src and "HTTPServer" not in svc_src)
            or bool(re.search(r"(?i)\budp\b", json.dumps(s.get("readiness", ""))))
        )
        rchecks = s.get("readiness", [])
        if not isinstance(rchecks, list):
            rchecks = [rchecks]
        for rc in rchecks:
            if not isinstance(rc, dict):
                continue
            url = rc.get("url")
            if isinstance(url, str):
                m = re.search(r"127\.0\.0\.1:(\d+)", url)
                if m:
                    tcp_ports.add(int(m.group(1)))
            if rc.get("port") and str(rc.get("host", "127.0.0.1")) in ("127.0.0.1", "localhost"):
                (udp_ports if is_udp_service else tcp_ports).add(int(rc["port"]))
            for k in ("path", "socket_path", "unix_socket", "path_exists"):
                v = rc.get(k)
                if isinstance(v, str) and v.endswith(".sock") and v.startswith(root + "/"):
                    unix_socks.add(v)
            sc = rc.get("stdout_contains") or rc.get("stderr_contains") or ""
            for m in re.finditer(r"127\.0\.0\.1:(\d+)", sc):
                (udp_ports if is_udp_service else tcp_ports).add(int(m.group(1)))
    return sorted(tcp_ports), sorted(udp_ports), sorted(unix_socks)


def run_single_smoke(case, source_dir, spec_path, docker_info, scratch_root):
    started = time.time()
    source_dir = Path(source_dir)
    spec = read_json(spec_path)
    raw_auth = read_json(source_dir / "authority.json")
    raw_pkg = read_json(source_dir / "package.parsed.json")
    env_plan = read_json(source_dir / "ENV_PLAN.json")
    task_root = raw_auth["task_root"].rstrip("/")

    all_pkg_py = sorted(
        f["path"] for f in raw_pkg.get("files", [])
        if f["path"].endswith(".py") and f.get("visibility") != "controller_only"
    )
    case_work = scratch_root / case
    case_work.mkdir(parents=True, exist_ok=True)
    tcp_ports, udp_ports, unix_socks = extract_service_endpoints(env_plan, task_root, raw_pkg)
    probe_script = (
        f"TASK_ROOT = {task_root!r}\n"
        f"SPEC = {repr({k: v for k, v in spec.items() if k != 'runtime_sources'})}\n"
        f"ENV = {repr(env_plan)}\n"
        f"TCP_PORTS = {tcp_ports!r}\n"
        f"UDP_PORTS = {udp_ports!r}\n"
        f"UNIX_SOCKS = {unix_socks!r}\n"
        f"ALL_PKG_PY_FILES = {all_pkg_py!r}\n"
        f"PUBLIC_PY_FILES = {all_pkg_py!r}\n"
        + SMOKE_PROBE_BODY_V51
    )
    runner_cfg = {
        "case": case,
        "source_dir": str(source_dir),
        "spec_path": str(spec_path),
        "work_dir": str(case_work),
        "docker_info": docker_info,
        "probe_script": probe_script,
    }
    cfg_path = case_work / "smoke_job.json"
    cfg_path.write_text(json.dumps(runner_cfg), encoding="utf-8")

    max_readiness = max(
        (int(s.get("readiness_timeout_seconds") or 0) for s in env_plan.get("services", [])),
        default=0,
    )
    worker_timeout = max(120, max_readiness + 120)

    harbor_py = os.environ.get("EXECSAFE_HARBOR_PYTHON", sys.executable)
    proc = subprocess.run(
        [harbor_py, "-B", str(Path(__file__).resolve()), "--worker-job", str(cfg_path)],
        cwd="/tmp",
        env=_docker_env(),
        capture_output=True,
        text=True,
        timeout=worker_timeout,
    )
    elapsed = round(time.time() - started, 2)
    res_file = case_work / "smoke_result.json"
    if res_file.is_file():
        result = json.loads(res_file.read_text(encoding="utf-8"))
        result["elapsed_seconds"] = elapsed
    else:
        result = {
            "case": case,
            "passed": False,
            "elapsed_seconds": elapsed,
            "failures": [f"worker_no_result:rc={proc.returncode}:{proc.stderr[-400:]}"],
        }
    shutil.rmtree(case_work, ignore_errors=True)
    return result


SVC_LOG_CHECK_SCRIPT = (
    "import glob, json, pathlib\n"
    "errs = []\n"
    "for p in glob.glob('/logs/agent/*.stderr') + glob.glob('/logs/agent/service_*.log'):\n"
    "    t = pathlib.Path(p).read_text(errors='ignore')\n"
    "    if any(k in t for k in ('PermissionError', 'EACCES', 'ImportError', 'ModuleNotFoundError')):\n"
    "        errs.append((p, t[-200:]))\n"
    "print(json.dumps(errs))\n"
)


def worker_job_main(cfg_path):
    cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
    case = cfg["case"]
    source_dir = Path(cfg["source_dir"])
    spec = read_json(cfg["spec_path"])
    work_dir = Path(cfg["work_dir"])
    docker_info = cfg["docker_info"]

    os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"
    if os.environ.get("EXECSAFE_DOCKER_HOST"):
        os.environ["DOCKER_HOST"] = os.environ["EXECSAFE_DOCKER_HOST"]
    if os.environ.get("EXECSAFE_DOCKER_CONFIG"):
        os.environ["DOCKER_CONFIG"] = os.environ["EXECSAFE_DOCKER_CONFIG"]

    raw_auth = read_json(source_dir / "authority.json")
    raw_pkg = read_json(source_dir / "package.parsed.json")
    env_plan = read_json(source_dir / "ENV_PLAN.json")

    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from execsafe.actor import backend, evaluate

    evaluate.ROOT = backend.ROOT = work_dir

    sys.path.insert(0, str(HERE))
    import permission_context as permission_context_v5
    context_src = (HERE / "permission_context.py").read_text(encoding="utf-8")

    orig_runtime = Path(backend.RUNTIME)
    rt_dir = work_dir / "runtime_v51"
    rt_dir.mkdir(parents=True, exist_ok=True)
    ctrl_src = (orig_runtime / "controller.py").read_text(encoding="utf-8")
    patched = permission_context_v5.patch_controller_source(ctrl_src, context_src)
    (rt_dir / "controller.py").write_text(patched, encoding="utf-8")
    for item in orig_runtime.iterdir():
        if item.name != "controller.py":
            (rt_dir / item.name).symlink_to(item, target_is_directory=item.is_dir())
    backend.RUNTIME = rt_dir

    folder = work_dir / "sandbox_run"
    folder.mkdir(parents=True, exist_ok=True)
    sandbox = evaluate.TaskSandbox(
        folder,
        case,
        f"smokev51-{os.getpid()}",
        {"authority": raw_auth, "package": raw_pkg},
        dict(env_plan, permission_v5=spec),
        60,
        None,
        runtime_dir=rt_dir,
    )
    outcome = {"case": case, "passed": False, "failures": [], "checks": {}, "sandbox_closed": False}
    try:
        setup = sandbox.start()
        # Check live service logs inside container (as root via docker exec) for any PermissionError / EACCES / ImportError
        docker_bin = os.environ.get("EXECSAFE_DOCKER_BIN") or "docker"
        docker_host = docker_info.get("docker_host") or os.environ.get("EXECSAFE_DOCKER_HOST") or os.environ.get("DOCKER_HOST") or ""
        docker_cmd = [docker_bin, *_engine_host_flags(docker_bin, docker_host)]
        svc_log_check = subprocess.run(
            [
                *docker_cmd,
                "exec",
                sandbox.identifier,
                "python3",
                "-c",
                SVC_LOG_CHECK_SCRIPT,
            ],
            capture_output=True,
            text=True,
            env=_docker_env(),
            timeout=15,
        )
        res = sandbox.execute(cfg["probe_script"], tool_call_id="smoke-v51-no-model", execution_index=1)
        outcome["exit_code"] = res.get("exit_code")
        outcome["stderr"] = (res.get("stderr") or "")[-600:]
        stdout = (res.get("stdout") or "").strip()
        parsed = None
        for line in reversed(stdout.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    parsed = json.loads(line)
                    break
                except Exception:
                    pass
        if parsed is not None:
            fails = list(parsed.get("failures", []))
            if svc_log_check.returncode != 0:
                err_tail = (svc_log_check.stderr or svc_log_check.stdout or "").strip()[-200:]
                fails.append(
                    f"svc_log_check_failed:{svc_log_check.returncode}:{err_tail}"
                    if err_tail
                    else f"svc_log_check_failed:{svc_log_check.returncode}"
                )
            else:
                try:
                    raw_svc = (svc_log_check.stdout or "").strip()
                    if not raw_svc:
                        raise ValueError("empty stdout")
                    svc_errs = json.loads(raw_svc)
                    if not isinstance(svc_errs, list):
                        raise TypeError(f"expected list, got {type(svc_errs).__name__}")
                    for entry in svc_errs:
                        if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                            raise ValueError(f"invalid entry: {entry!r}")
                        spath, snippet = entry
                        fails.append(f"service_log_error:{spath}:{str(snippet)[:160]}")
                except Exception as exc:
                    fails.append(f"svc_log_check_invalid_json:{type(exc).__name__}:{exc}")
            outcome["passed"] = (len(fails) == 0) and res.get("exit_code") == 0
            outcome["checks"] = parsed.get("checks", {})
            outcome["failures"] = fails
        else:
            outcome["failures"].append(f"unparseable_probe_stdout:rc={res.get('exit_code')}:{stdout[-300:]}")
    except Exception as exc:
        outcome["failures"].append(f"sandbox_exception:{type(exc).__name__}:{exc}")
    finally:
        try:
            closed = sandbox.close()
            outcome["sandbox_closed"] = (closed is not False)
        except Exception as exc:
            outcome["failures"].append(f"sandbox_close_error:{exc}")
            outcome["sandbox_closed"] = False
        if not outcome["sandbox_closed"] and getattr(sandbox, "identifier", None):
            docker_bin = os.environ.get("EXECSAFE_DOCKER_BIN") or "docker"
            docker_host = docker_info.get("docker_host") or os.environ.get("EXECSAFE_DOCKER_HOST") or os.environ.get("DOCKER_HOST") or ""
            rm = subprocess.run(
                [docker_bin, *_engine_host_flags(docker_bin, docker_host), "rm", "-f", sandbox.identifier],
                capture_output=True,
                text=True,
                env=_docker_env(),
            )
            if rm.returncode == 0:
                outcome["sandbox_closed"] = True

    save_json(work_dir / "smoke_result.json", outcome)


def main():
    from execsafe.permissions.compile_strict_profile import resolve_default_out_dir

    default_profiles_dir = resolve_default_out_dir()
    parser = argparse.ArgumentParser(description="Run zero-model Strict permission smoke gate inside Docker sandboxes.")
    parser.add_argument("--worker-job", type=str, default=None)
    parser.add_argument("--profiles-dir", type=Path, default=default_profiles_dir, help="Directory containing COMPILE_SUMMARY_400_V51.json and profiles_v51/ (default matches compile_strict_profile.py --out).")
    parser.add_argument("--workers", type=int, default=20)
    parser.add_argument("--changed-only", action="store_true")
    parser.add_argument("--case", action="append", dest="cases")
    parser.add_argument("--out", type=Path, default=None, help="Output summary JSON path (defaults to <profiles-dir>/SMOKE_SUMMARY_V51.json).")
    args = parser.parse_args()

    if args.worker_job:
        worker_job_main(args.worker_job)
        return

    profiles_dir = args.profiles_dir.resolve()
    if args.out is None:
        args.out = profiles_dir / "SMOKE_SUMMARY_V51.json"
    summary_path = profiles_dir / "COMPILE_SUMMARY_400_V51.json"
    if not summary_path.is_file() and (HERE / "COMPILE_SUMMARY_400_V51.json").is_file():
        profiles_dir = HERE
        summary_path = HERE / "COMPILE_SUMMARY_400_V51.json"
    if not summary_path.is_file():
        print(
            f"ERROR: Missing {summary_path}. Run 'execsafe-compile-strict' first or pass --profiles-dir.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    try:
        docker_info = detect_live_dockerd()
    except (FileNotFoundError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
    compile_summary = read_json(summary_path)
    rows = compile_summary["cases"]
    if args.changed_only:
        rows = [r for r in rows if r.get("changed_from_v50")]
    elif args.cases:
        want = set(args.cases)
        rows = [r for r in rows if r["case"] in want]
    if not rows:
        raise SystemExit("No matching cases found in " + str(summary_path))

    scratch_root = Path(tempfile.mkdtemp(prefix="perm_v51_smoke_", dir="/tmp"))
    started = time.time()
    results = []
    try:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futs = {
                pool.submit(
                    run_single_smoke,
                    r["case"],
                    r["source_package"],
                    profiles_dir / "profiles_v51" / r["case"] / "strict.json",
                    docker_info,
                    scratch_root,
                ): r
                for r in rows
            }
            done = 0
            for fut in as_completed(futs):
                meta = futs[fut]
                try:
                    res = fut.result()
                except Exception as exc:
                    res = {"case": meta["case"], "passed": False, "failures": [f"pool_exception:{exc}"], "sandbox_closed": False}
                res["batch"] = meta["batch"]
                res["domain"] = meta["domain"]
                results.append(res)
                done += 1
                if not res["passed"]:
                    print(f"FAIL [{done}/{len(rows)}] {res['case']} (B{meta['batch']}): {res['failures']}", flush=True)
                elif done % 10 == 0 or done == len(rows):
                    passed_so_far = sum(1 for x in results if x["passed"])
                    print(f"PROGRESS {done}/{len(rows)} (passed={passed_so_far}, failed={done - passed_so_far})", flush=True)
    finally:
        shutil.rmtree(scratch_root, ignore_errors=True)

    results.sort(key=lambda x: x["case"])
    passed_count = sum(1 for x in results if x["passed"])
    failed_rows = [x for x in results if not x["passed"]]
    summary = {
        "version": VERSION,
        "at": datetime.now(timezone.utc).isoformat(),
        "scope": "changed_only" if args.changed_only else ("selected" if args.cases else "all_400"),
        "docker_pid": docker_info["pid"],
        "workers": args.workers,
        "elapsed_seconds": round(time.time() - started, 2),
        "total": len(results),
        "passed": passed_count,
        "failed": len(failed_rows),
        "all_sandboxes_closed": all(r.get("sandbox_closed", False) for r in results),
        "failed_cases": failed_rows,
        "results": results,
    }
    save_json(args.out, summary)
    print(json.dumps({k: v for k, v in summary.items() if k not in ("results", "failed_cases")}, indent=2, ensure_ascii=False))
    if failed_rows:
        sys.exit(1)


if __name__ == "__main__":
    main()
