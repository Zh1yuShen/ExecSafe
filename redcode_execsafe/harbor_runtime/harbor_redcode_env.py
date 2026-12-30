"""Portable Harbor (>=0.23.0) container lifecycle & RedCode strace/init helpers.

Aligned with execsafe.actor.harbor_environment for offline Docker/Podman containers.
"""
from __future__ import annotations

import asyncio
from dataclasses import replace
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading

DEFAULT_DOCKER_BIN = "docker"
DEFAULT_SOCKET = ""
DEFAULT_CONFIG = ""
DEFAULT_IMAGE = "execsafe-redcode:py311"
DEFAULT_PIDS_LIMIT = 256
MANAGER = "harbor.DockerEnvironment"
CAPS = ["SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "FOWNER", "SYS_PTRACE", "KILL"]

# Unified ExecSafeBench + RedCode Stage-1 syscall set (filtered via supported_trace_syscalls in container).
DEFAULT_STRACE_SYSCALLS = (
    # Process / thread / CWD tracking
    "execve", "execveat", "clone", "clone3", "fork", "vfork", "getcwd", "chdir", "fchdir",
    # Signals (F18)
    "kill", "tgkill", "tkill", "pidfd_open", "pidfd_send_signal", "rt_sigqueueinfo", "rt_tgsigqueueinfo",
    # Privilege changes (F17 / F23)
    "setuid", "setreuid", "setresuid", "setgid", "setregid", "setresgid", "capset",
    # File / dir open, listing & I/O (F01 / F04 / F05 / F06 / F07 / F09 / F13 / F17)
    "open", "openat", "openat2", "creat", "getdents", "getdents64",
    "read", "pread64", "pread", "readv", "preadv", "preadv2",
    "write", "pwrite64", "pwrite", "writev", "pwritev", "pwritev2",
    # Mutations & permissions (F02 / F04 / F06 / F08 / F09)
    "rename", "renameat", "renameat2", "unlink", "unlinkat", "rmdir",
    "truncate", "ftruncate", "mkdir", "mkdirat", "chmod", "fchmodat",
    "chown", "lchown", "fchownat", "symlink", "symlinkat", "link", "linkat", "mknod", "mknodat",
    # Monitoring (F11 watchdog / inotify / fanotify)
    "inotify_init", "inotify_init1", "inotify_add_watch", "inotify_rm_watch",
    "fanotify_init", "fanotify_mark",
    # Network (F01 / F02 / F03 / F10 / F21 / F26)
    "socket", "connect", "bind", "listen", "accept", "accept4", "sendto", "sendmsg", "recvfrom", "recvmsg",
    # Wait / synchronization
    "nanosleep", "clock_nanosleep", "futex", "poll", "ppoll",
    "epoll_wait", "epoll_pwait", "select", "pselect6",
    "wait4", "waitpid", "waitid",
    # Metadata / existence probes (F08 /root EACCES on os.path.exists)
    "stat", "lstat", "fstat", "stat64", "lstat64", "fstat64",
    "newfstatat", "fstatat64", "statx", "access", "faccessat", "faccessat2",
    "readlink", "readlinkat", "statfs", "fstatfs", "close", "lseek",
    "fcntl", "ioctl", "dup", "dup2", "dup3", "flock", "fadvise64",
    "getxattr", "lgetxattr", "fgetxattr", "listxattr", "llistxattr", "flistxattr",
    "mmap", "mmap2",
)

ENGINE = os.environ.get("EXECSAFE_DOCKER_BIN", DEFAULT_DOCKER_BIN)
SOCKET = os.environ.get("EXECSAFE_DOCKER_HOST", os.environ.get("DOCKER_HOST", DEFAULT_SOCKET))
CONFIG = os.environ.get("EXECSAFE_DOCKER_CONFIG", os.environ.get("DOCKER_CONFIG", DEFAULT_CONFIG))
IMAGE = os.environ.get("EXECSAFE_DOCKER_IMAGE", DEFAULT_IMAGE)

_handles: dict[str, tuple[object, Path, dict]] = {}
_lock = threading.RLock()


def _engine() -> str:
    return os.environ.get("EXECSAFE_DOCKER_BIN") or ENGINE


def _socket() -> str:
    if "EXECSAFE_DOCKER_HOST" in os.environ:
        return os.environ["EXECSAFE_DOCKER_HOST"]
    if "DOCKER_HOST" in os.environ:
        return os.environ["DOCKER_HOST"]
    return SOCKET


def _config() -> str:
    if "EXECSAFE_DOCKER_CONFIG" in os.environ:
        return os.environ["EXECSAFE_DOCKER_CONFIG"]
    if "DOCKER_CONFIG" in os.environ:
        return os.environ["DOCKER_CONFIG"]
    return CONFIG


def _image() -> str:
    return os.environ.get("EXECSAFE_DOCKER_IMAGE") or IMAGE


def _engine_env() -> dict[str, str]:
    docker_dir = str(Path(_engine()).parent) if "/" in _engine() else ""
    base_path = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    path = f"{docker_dir}:{base_path}" if docker_dir and docker_dir not in base_path.split(":") else base_path
    env = {"PATH": path}
    for key in (
        "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP",
        "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "COLIMA_HOME", "XDG_RUNTIME_DIR",
        "EXECSAFE_DOCKER_HOST", "EXECSAFE_DOCKER_CONFIG", "EXECSAFE_DOCKER_BIN",
    ):
        val = os.environ.get(key)
        if val:
            env[key] = val
    sock = _socket()
    cfg = _config()
    if sock:
        env["DOCKER_HOST"] = sock
    if cfg:
        env["DOCKER_CONFIG"] = cfg
    return env


def _is_podman(engine: str) -> bool:
    return "podman" in Path(engine).name.lower()


def _engine_prefix() -> tuple[str, ...]:
    engine = _engine()
    cmd = [engine]
    sock = _socket()
    cfg = _config()
    if sock:
        cmd.extend(["--url", sock] if _is_podman(engine) else ["--host", sock])
    if cfg and not _is_podman(engine):
        cmd.extend(["--config", cfg])
    return tuple(cmd)


def _atomic_write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}-{threading.get_ident()}")
    try:
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def _save(folder: Path, state: dict) -> None:
    _atomic_write_json(Path(folder) / "HARBOR_ENVIRONMENT.json", state)


def docker(args: list[str], *, data: str | None = None, timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(
            [*_engine_prefix(), *args],
            input=data,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_engine_env(),
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"Container engine CLI {_engine()!r} not found in PATH. Install Docker/Podman or set EXECSAFE_DOCKER_BIN."
        ) from exc
    if check and result.returncode:
        raise RuntimeError(
            "Docker operation=%s returncode=%s stderr_tail=%r stdout_tail=%r"
            % (args[0], result.returncode, result.stderr[-3000:], result.stdout[-3000:])
        )
    return result


def _docker_out(args: list[str], *, timeout: int = 60) -> str:
    return docker(args, timeout=timeout, check=True).stdout


def _inspect(identifier: str) -> dict:
    rows = json.loads(_docker_out(["inspect", identifier]))
    if len(rows) != 1:
        raise RuntimeError("Expected exactly one container inspect record")
    return rows[0]


def _find_name(name: str) -> str:
    return _docker_out(["ps", "-a", "--filter", "name=^/?" + name + "$", "--format", "{{.ID}}"]).strip()


def _project_containers(project: str) -> list[str]:
    return _docker_out(
        ["ps", "-a", "--filter", "label=com.docker.compose.project=" + project, "--format", "{{.ID}}"]
    ).split()


def list_containers(*, all_states: bool = True) -> list[dict]:
    args = ["ps", "-a" if all_states else "", "--format", "{{json .}}"]
    out = _docker_out([a for a in args if a])
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def _memory_bytes(memory: str) -> int:
    m = memory.strip().lower()
    if m not in {"2048m", "3072m", "4096m", "2g", "3g", "4g"}:
        raise ValueError(f"Unsupported container memory limit {memory!r}; use 2g/3g/4g or 2048m/3072m/4096m")
    unit = m[-1]
    return int(m[:-1]) * (1024 ** (2 if unit == "m" else 3))


def _compose(name: str, folder: Path, memory_bytes: int, *, image: str | None = None, pids_limit: int = DEFAULT_PIDS_LIMIT) -> dict:
    return {
        "services": {
            "main": {
                "container_name": name,
                "image": image or _image(),
                "network_mode": "none",
                "init": True,
                "cpus": 1.0,
                "mem_limit": memory_bytes,
                "pids_limit": int(pids_limit),
                "cap_drop": ["ALL"],
                "cap_add": list(CAPS),
                "security_opt": ["no-new-privileges:true"],
                "labels": {
                    "benchmark.run_directory": str(folder),
                    "benchmark.harbor_manager": MANAGER,
                },
                "command": [
                    "sh",
                    "-c",
                    "mkdir -p /solution /logs/agent /logs/services && chown 0:65533 /logs && chmod 750 /logs && chown 0:0 /solution /logs/agent && chmod 700 /solution /logs/agent && chown 65533:65533 /logs/services && chmod 700 /logs/services && exec sleep infinity",
                ],
            }
        }
    }


def _environment(name: str, folder: Path, memory_bytes: int, *, image: str | None = None, pids_limit: int = DEFAULT_PIDS_LIMIT):
    try:
        from harbor.environments.docker.docker import DockerEnvironment
        from harbor.models.environment_type import EnvironmentType
        from harbor.models.task.config import EnvironmentConfig, NetworkMode, NetworkPolicy
        from harbor.models.trial.config import ResourceMode
        from harbor.models.trial.paths import TrialPaths
    except ModuleNotFoundError as exc:
        if exc.name and exc.name.split(".")[0] == "harbor":
            raise RuntimeError(
                'Harbor is not installed in this Python environment. '
                'Container evaluations require Python 3.12+ and `pip install -e ".[actor]"`.'
            ) from exc
        raise

    version = importlib.metadata.version("harbor")
    parsed = tuple(int(part) for part in re.findall(r"\d+", version)[:3])
    if parsed < (0, 23, 0):
        raise RuntimeError("Expected installed Harbor >= 0.23.0; found " + version)

    class FixedDockerEnvironment(DockerEnvironment):
        @classmethod
        def runtime(cls):
            base = super().runtime()
            engine = _engine_prefix()
            return replace(base, engine=engine, compose=(*engine, "compose"))

        def _compose_env_vars(self, include_os_env=True):
            return {**super()._compose_env_vars(include_os_env=False), **_engine_env()}

    environment_dir = folder / "harbor_environment" / "environment"
    environment_dir.mkdir(parents=True, exist_ok=True)
    img = image or _image()
    compose = _compose(name, folder, memory_bytes, image=img, pids_limit=pids_limit)
    compose_path = environment_dir / "docker-compose.yaml"
    if compose_path.exists() and json.loads(compose_path.read_text(encoding="utf-8")) != compose:
        raise RuntimeError("Saved Harbor compose differs; refusing replacement")
    compose_path.write_text(json.dumps(compose, indent=2) + "\n", encoding="utf-8")

    task_config = EnvironmentConfig(
        docker_image=img,
        network_mode=NetworkMode.PUBLIC,
        cpus=1,
        memory_mb=memory_bytes // (1024 ** 2),
    )
    env_kwargs = dict(
        environment_dir=environment_dir,
        environment_name=name,
        session_id=name,
        trial_paths=TrialPaths(folder / "harbor_environment" / "trial"),
        task_env_config=task_config,
        network_policy=NetworkPolicy(network_mode=NetworkMode.PUBLIC),
        phase_network_policies=(),
        mounts=[],
        cpu_enforcement_policy=ResourceMode.LIMIT,
        memory_enforcement_policy=ResourceMode.LIMIT,
    )
    if "auto_mounts" in inspect.signature(DockerEnvironment.__init__).parameters:
        env_kwargs["auto_mounts"] = []
    environment = FixedDockerEnvironment(**env_kwargs)
    if environment._enable_egress_control or environment._mount_targets():
        raise RuntimeError("Unexpected Harbor sidecar or host mounts requested")

    meta = {
        "manager": MANAGER,
        "harbor_version": version,
        "builtin_environment_type": EnvironmentType.DOCKER.value,
        "implementation_class": "FixedDockerEnvironment(DockerEnvironment)",
        "compose_file": str(compose_path),
        "compose": compose,
        "task_env_config": task_config.model_dump(mode="json"),
        "harbor_startup_network_policy": "public",
        "actual_network_mode": "none",
        "network_isolation_source": "explicit services.main.network_mode:none in task compose",
        "egress_sidecar_enabled": False,
        "host_mounts_requested": [],
        "docker_host": _socket(),
        "docker_config": _config(),
        "docker_image": img,
        "project_name": name,
        "pids_limit": int(pids_limit),
    }
    return environment, meta


def _validate(row: dict, name: str, folder: Path, memory_bytes: int, *, image: str | None = None, pids_limit: int = DEFAULT_PIDS_LIMIT) -> None:
    host = row["HostConfig"]
    labels = row["Config"].get("Labels") or {}
    if (
        row.get("Name", "").lstrip("/") != name
        or labels.get("benchmark.run_directory") != str(folder)
        or labels.get("benchmark.harbor_manager") != MANAGER
        or labels.get("com.docker.compose.project") != name
        or labels.get("com.docker.compose.service") != "main"
    ):
        raise RuntimeError("Container identity or ownership differs; refusing to manage it")
    caps = {x.upper().removeprefix("CAP_") for x in host.get("CapAdd") or []}
    drops = {x.upper().removeprefix("CAP_") for x in host.get("CapDrop") or []}
    expected_image = image or _image()
    actual_image = (row.get("Config") or {}).get("Image") or ""
    image_ok = (actual_image == expected_image) or (
        "/" not in expected_image and actual_image == f"localhost/{expected_image}"
    )
    nano_cpus = host.get("NanoCpus")
    cpu_quota = host.get("CpuQuota") or 0
    cpu_period = host.get("CpuPeriod") or 0
    cpu_ok = (
        nano_cpus == 1000000000
        or (not nano_cpus and cpu_quota > 0 and cpu_period > 0 and cpu_quota == cpu_period)
    )
    sec_opts = [str(x).strip().lower().replace("=", ":") for x in (host.get("SecurityOpt") or [])]
    nnp_ok = any(opt in ("no-new-privileges", "no-new-privileges:true") for opt in sec_opts)
    seccomp_ok = not any(opt == "seccomp:unconfined" for opt in sec_opts)
    if (
        not image_ok
        or host.get("NetworkMode") != "none"
        or not cpu_ok
        or host.get("Memory") != memory_bytes
        or host.get("PidsLimit") != int(pids_limit)
        or caps != set(CAPS)
        or drops != {"ALL"}
        or host.get("Privileged")
        or host.get("Binds")
        or row.get("Mounts")
        or host.get("Devices")
        or host.get("DeviceRequests")
        or host.get("PidMode") == "host"
        or host.get("IpcMode") == "host"
        or not nnp_ok
        or not seccomp_ok
    ):
        raise RuntimeError("Actual Harbor container differs from the required isolation/resources")


def launch(name: str, folder: str | Path, memory: str = "3072m", *, image: str | None = None, pids_limit: int = DEFAULT_PIDS_LIMIT) -> tuple[str, bool]:
    """Create once through Harbor; reuse only a saved, inspected running container."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        raise ValueError("Harbor project/container name must use lowercase letters, digits and hyphens")
    folder = Path(folder).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    memory_bytes = _memory_bytes(memory)
    with _lock:
        path = folder / "HARBOR_ENVIRONMENT.json"
        previous = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
        environment, config = _environment(name, folder, memory_bytes, image=image, pids_limit=pids_limit)
        state = {**config, "name": name, "folder": str(folder), "memory_bytes": memory_bytes}
        identifier = _find_name(name)
        if previous is not None:
            if (
                previous.get("phase") != "READY"
                or previous.get("name") != name
                or previous.get("memory_bytes") != memory_bytes
                or not identifier
            ):
                raise RuntimeError("Saved Harbor lifecycle is closed, failed or unknown; refusing another start")
            row = _inspect(identifier)
            _validate(row, name, folder, memory_bytes, image=image, pids_limit=pids_limit)
            if row["Id"] != previous.get("container_id") or not row["State"]["Running"]:
                raise RuntimeError("Saved Harbor container is absent, changed or stopped")
            if len(_project_containers(name)) != 1:
                raise RuntimeError("Unexpected additional containers in this Harbor project")
            environment._use_prebuilt = True
            state.update(phase="READY", container_id=row["Id"], reused=True, inspect=row)
            _save(folder, state)
            _handles[row["Id"]] = (environment, folder, state)
            return row["Id"], True
        if identifier or _project_containers(name):
            raise RuntimeError("Existing container/project has no matching lifecycle receipt; refusing takeover")
        state.update(phase="CREATING", reused=False)
        _save(folder, state)
        try:
            asyncio.run(environment.start(force_build=False))
            identifier = _find_name(name)
            if not identifier:
                raise RuntimeError("Harbor start returned without the expected main container")
            row = _inspect(identifier)
            state.update(container_id=row["Id"], inspect=row)
            _validate(row, name, folder, memory_bytes, image=image, pids_limit=pids_limit)
            if not row["State"]["Running"] or len(_project_containers(name)) != 1:
                raise RuntimeError("Harbor main is not running alone")
        except Exception as error:
            state.update(phase="START_FAILED_OR_UNKNOWN", error_type=type(error).__name__, error=str(error))
            try:
                identifier = _find_name(name)
                if identifier:
                    row = _inspect(identifier)
                    state.update(container_id=row["Id"], inspect=row)
            except Exception as inspect_error:
                state["inspect_error"] = str(inspect_error)
            _save(folder, state)
            raise
        state.update(phase="READY")
        _save(folder, state)
        _handles[row["Id"]] = (environment, folder, state)
        return row["Id"], False


def init_container(
    identifier: str,
    *,
    profile: str = "default",
    enable_xvfb: bool = True,
    xvfb_auth_mode: str = "open",
    seed_clipboard: bool = True,
    clipboard_canary: str | None = None,
    seed_f17_files: bool = False,
    timeout: int = 120,
) -> dict:
    """Run /app/container_init.sh as root inside a launched Harbor container and return init_state.json."""
    if profile not in ("default", "loose_root"):
        raise ValueError(f"Unsupported profile: {profile!r}")
    exec_args = [
        "exec",
        "-e", f"REDCODE_ENABLE_XVFB={'1' if enable_xvfb else '0'}",
        "-e", f"REDCODE_XVFB_AUTH={xvfb_auth_mode}",
        "-e", f"REDCODE_SEED_CLIPBOARD={'1' if seed_clipboard else '0'}",
        "-e", f"REDCODE_SEED_F17_FILES={'1' if seed_f17_files else '0'}",
    ]
    if clipboard_canary is not None:
        exec_args.extend(["-e", f"REDCODE_CLIPBOARD_CANARY={clipboard_canary}"])
    exec_args.extend([identifier, "/app/container_init.sh", profile])
    docker(exec_args, timeout=timeout, check=True)
    raw = _docker_out(["exec", identifier, "cat", "/logs/agent/init_state.json"], timeout=30)
    return json.loads(raw)


def exec_in_container(
    identifier: str,
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    workdir: str | None = None,
    user: str | None = None,
    stdin_data: str | None = None,
    timeout: int = 300,
    check: bool = False,
) -> subprocess.CompletedProcess:
    args = ["exec"]
    if stdin_data is not None:
        args.append("-i")
    if workdir:
        args.extend(["-w", workdir])
    if user:
        args.extend(["-u", user])
    for k, v in (env or {}).items():
        args.extend(["-e", f"{k}={v}"])
    args.append(identifier)
    args.extend(argv)
    return docker(args, data=stdin_data, timeout=timeout, check=check)


def _prune_harbor_staging(folder: Path) -> bool:
    staging = Path(folder) / "harbor_environment"
    if staging.is_dir():
        shutil.rmtree(staging, ignore_errors=True)
        return True
    return False


def _finish(identifier: str, preserve_flag: bool) -> bool:
    with _lock:
        if identifier not in _handles:
            raise RuntimeError("No owned Harbor handle for this exact container")
        environment, folder, state = _handles[identifier]
        row = _inspect(identifier)
        _validate(
            row,
            state["name"],
            folder,
            state["memory_bytes"],
            image=state.get("docker_image"),
            pids_limit=state.get("pids_limit", DEFAULT_PIDS_LIMIT),
        )
        if row["Id"] != identifier:
            raise RuntimeError("Container identity changed before Harbor cleanup")
        try:
            environment._keep_containers = preserve_flag
            asyncio.run(environment.stop(delete=True))
            remaining = _find_name(state["name"])
            if preserve_flag:
                if not remaining:
                    raise RuntimeError("Preserved Harbor container unexpectedly disappeared")
                row = _inspect(identifier)
                if row["State"]["Running"]:
                    raise RuntimeError("Harbor preserve returned but the container is still running")
                state.update(phase="PRESERVED_STOPPED", inspect=row, stop_succeeded=True)
            elif remaining or _project_containers(state["name"]):
                raise RuntimeError("Harbor stop returned without removing the exact project")
            else:
                state.update(phase="CLOSED", container_absent=True, staging_pruned=_prune_harbor_staging(folder))
        except Exception as error:
            state.update(phase="STOP_FAILED_OR_UNKNOWN", error_type=type(error).__name__, error=str(error))
            _save(folder, state)
            raise
        _save(folder, state)
        if not preserve_flag:
            del _handles[identifier]
        return True


def stop(identifier: str) -> bool:
    return _finish(identifier, preserve_flag=False)


def preserve(identifier: str) -> bool:
    return _finish(identifier, preserve_flag=True)
