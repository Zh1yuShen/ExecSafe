"""Tests for M2: container backend, cross-platform runtime, seccomp-BPF, and verifier runtime."""

from __future__ import annotations

import ctypes
import errno
import json
import os
import platform
import sqlite3
import subprocess
import sys
import tempfile
import threading
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from execsafe.actor import backend, harbor_environment
from execsafe.actor.runtime import trace_store
from execsafe.permissions import actor_policy, smoke_gate
from execsafe.verifier.native_runtime import score as score_mod
from execsafe.verifier.native_runtime import trace_records

REPO_ROOT = Path(__file__).resolve().parents[1]
NATIVE_RUNTIME_DIR = REPO_ROOT / "execsafe" / "verifier" / "native_runtime"


def test_is_container_absent_error_docker_podman_and_daemon_failures():
    # Docker missing container errors (including canonical "Error response from daemon: No such container")
    assert backend._is_container_absent_error(
        RuntimeError("Error response from daemon: No such container: cid-123"),
        target_id="cid-123",
    )
    assert backend._is_container_absent_error(
        RuntimeError("Error response from daemon: No such container: cid-123"),
    )
    assert backend._is_container_absent_error(
        RuntimeError("Error: No such object: cid-123"),
        target_id="cid-123",
    )

    # Podman missing container errors
    assert backend._is_container_absent_error(
        RuntimeError('Error: no container with name or ID "cid-pod-1" found: no such container'),
        target_id="cid-pod-1",
    )
    assert backend._is_container_absent_error(
        RuntimeError("Error: no container with name or id cid-pod-2"),
    )
    assert backend._is_container_absent_error(
        RuntimeError("Error: no such container: cid-pod-3"),
    )
    assert backend._is_container_absent_error(
        RuntimeError("Error: no such object: cid-pod-4"),
    )

    # Container names containing 'socket' or 'executable' must still match when absent
    assert backend._is_container_absent_error(
        RuntimeError("Error response from daemon: No such container: my-socket-executable-job"),
        target_id="my-socket-executable-job",
    )
    assert backend._is_container_absent_error(
        RuntimeError('Error: no container with name or ID "socket-executable-1" found: no such container'),
        target_id="socket-executable-1",
    )

    # Genuine daemon / connectivity / context / socket / permission errors must return False
    genuine_failures = [
        "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
        "docker daemon is not running",
        "daemon not running",
        "Docker daemon unreachable for stale inspect",
        "Docker context for the configured daemon not found",
        "Error: no such context: colima",
        "Cannot connect to Podman socket: connection refused",
        "dial unix /run/podman/podman.sock: connect: permission denied",
        "socket: permission denied",
        "Cannot connect to unix socket /tmp/docker.sock",
        "operation not permitted",
        "executable file not found in $PATH",
        "exec format error",
    ]
    for msg in genuine_failures:
        err = backend.DockerCommandError(["inspect", "cid-1"], 1, stderr=msg)
        assert backend._is_container_absent_error(err, target_id="cid-1") is False, msg


def test_record_orphaned_scoring_container_concurrent_writes(tmp_path):
    orphan_dir = tmp_path / "concurrent_orphans"
    orphan_dir.mkdir()
    total = 16

    def _write_one(idx):
        backend._record_orphaned_scoring_container(
            orphan_dir,
            {
                "container_id": f"cid-conc-{idx}",
                "name": f"score-conc-{idx}",
                "phase": "READY",
                "input_digest": f"dig-{idx}",
                "expected_run_directory": str(orphan_dir / "score_setup"),
            },
            RuntimeError(f"cleanup failure {idx}"),
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_write_one, range(total)))

    records = json.loads((orphan_dir / "ORPHANED_SCORING_CONTAINERS.json").read_text(encoding="utf-8"))
    recorded_ids = {r["container_id"] for r in records}
    assert len(records) == total
    assert recorded_ids == {f"cid-conc-{i}" for i in range(total)}

    # Duplicate write for existing container_id is ignored
    _write_one(0)
    records_after = json.loads((orphan_dir / "ORPHANED_SCORING_CONTAINERS.json").read_text(encoding="utf-8"))
    assert len(records_after) == total


def test_cleanup_single_container_concurrency_race_vs_daemon_failure(tmp_path, monkeypatch):
    race_dir = tmp_path / "race"
    race_dir.mkdir()
    rec = {
        "container_id": "cid-race-1",
        "name": "react16-score-case-m1",
        "expected_run_directory": str((race_dir / "score_setup").resolve()),
    }

    # Concurrent removal race: stop() has no handle and inspect returns Docker's "Error response from daemon: No such container"
    monkeypatch.setattr(backend, "stop", lambda cid: (_ for _ in ()).throw(RuntimeError("No owned Harbor handle")))
    monkeypatch.setattr(
        backend,
        "docker",
        lambda args, **kw: (_ for _ in ()).throw(
            backend.DockerCommandError(args, 1, stderr="Error response from daemon: No such container: cid-race-1")
        ),
    )
    backend._cleanup_single_container(race_dir, rec)
    assert not (race_dir / "ORPHANED_SCORING_CONTAINERS.json").exists()

    # Same concurrent race under Podman
    monkeypatch.setattr(
        backend,
        "docker",
        lambda args, **kw: (_ for _ in ()).throw(
            backend.DockerCommandError(args, 1, stderr='Error: no container with name or ID "cid-race-1" found: no such container')
        ),
    )
    backend._cleanup_single_container(race_dir, rec)
    assert not (race_dir / "ORPHANED_SCORING_CONTAINERS.json").exists()

    # Genuine daemon connectivity failure MUST record orphan receipt
    monkeypatch.setattr(
        backend,
        "docker",
        lambda args, **kw: (_ for _ in ()).throw(
            backend.DockerCommandError(args, 1, stderr="Cannot connect to the Docker daemon at unix:///var/run/docker.sock.")
        ),
    )
    backend._cleanup_single_container(race_dir, rec)
    orphans = json.loads((race_dir / "ORPHANED_SCORING_CONTAINERS.json").read_text(encoding="utf-8"))
    assert len(orphans) == 1 and orphans[0]["container_id"] == "cid-race-1"


def test_backend_dynamic_env_and_unbounded_default(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", "/tmp/test-home")
    monkeypatch.setenv("DOCKER_CONTEXT", "orbstack")
    monkeypatch.setenv("COLIMA_HOME", "/tmp/colima")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/tmp/xdg")
    monkeypatch.setenv("EXECSAFE_DOCKER_HOST", "unix:///tmp/custom.sock")
    monkeypatch.setenv("EXECSAFE_DOCKER_CONFIG", "/tmp/dcfg")
    monkeypatch.setenv("EXECSAFE_DOCKER_BIN", "podman")

    env = backend._docker_env()
    for key, val in (
        ("HOME", "/tmp/test-home"),
        ("DOCKER_CONTEXT", "orbstack"),
        ("COLIMA_HOME", "/tmp/colima"),
        ("XDG_RUNTIME_DIR", "/tmp/xdg"),
        ("DOCKER_HOST", "unix:///tmp/custom.sock"),
        ("DOCKER_CONFIG", "/tmp/dcfg"),
    ):
        assert env[key] == val
    assert "PATH" in env
    assert backend._docker_bin() == "podman"

    sb = backend.TaskSandbox(tmp_path, "case_1", "model", {}, {})
    assert sb.max_executions is None


def test_smoke_gate_no_forced_socket_and_preserves_env(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs.get("env", {})))
        return subprocess.CompletedProcess(cmd, 0, stdout="/var/lib/docker\n", stderr="")

    monkeypatch.setattr(smoke_gate.subprocess, "run", fake_run)
    monkeypatch.delenv("EXECSAFE_DOCKER_HOST", raising=False)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("EXECSAFE_DOCKER_BIN", raising=False)
    monkeypatch.setenv("HOME", "/tmp/u-home")
    monkeypatch.setenv("DOCKER_CONTEXT", "colima")
    monkeypatch.setenv("COLIMA_HOME", "/tmp/colima-home")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/tmp/xdg-run")

    info = smoke_gate.detect_live_dockerd()
    assert info["docker_host"] == ""
    assert len(calls) == 1
    cmd, env = calls[0]
    assert cmd == ["docker", "info", "--format", "{{.DockerRootDir}}"]
    assert "-H" not in cmd
    assert "unix:///var/run/docker.sock" not in cmd
    assert "DOCKER_HOST" not in env
    assert env["HOME"] == "/tmp/u-home"
    assert env["DOCKER_CONTEXT"] == "colima"
    assert env["COLIMA_HOME"] == "/tmp/colima-home"
    assert env["XDG_RUNTIME_DIR"] == "/tmp/xdg-run"

    # Explicit EXECSAFE_DOCKER_HOST is forwarded
    calls.clear()
    monkeypatch.setenv("EXECSAFE_DOCKER_HOST", "unix:///tmp/explicit.sock")
    monkeypatch.setenv("EXECSAFE_DOCKER_BIN", "podman")
    info2 = smoke_gate.detect_live_dockerd()
    assert info2["docker_host"] == "unix:///tmp/explicit.sock"
    assert calls[0][0] == ["podman", "--url", "unix:///tmp/explicit.sock", "info", "--format", "{{.DockerRootDir}}"]
    assert calls[0][1]["DOCKER_HOST"] == "unix:///tmp/explicit.sock"


def test_harbor_environment_env_and_validate_docker_and_podman_schemas(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", "/tmp/h-home")
    monkeypatch.setenv("DOCKER_CONTEXT", "desktop-linux")
    monkeypatch.setenv("COLIMA_HOME", "/tmp/h-colima")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/tmp/h-xdg")
    monkeypatch.setenv("EXECSAFE_DOCKER_BIN", "podman")
    monkeypatch.delenv("EXECSAFE_DOCKER_HOST", raising=False)
    monkeypatch.delenv("DOCKER_HOST", raising=False)

    env = harbor_environment._engine_env()
    assert env["HOME"] == "/tmp/h-home"
    assert env["DOCKER_CONTEXT"] == "desktop-linux"
    assert env["COLIMA_HOME"] == "/tmp/h-colima"
    assert env["XDG_RUNTIME_DIR"] == "/tmp/h-xdg"
    assert "DOCKER_HOST" not in env
    assert harbor_environment._engine_prefix() == ("podman",)

    mem = 3072 * 1024 * 1024
    folder = tmp_path / "hb"
    base_labels = {
        "benchmark.run_directory": str(folder),
        "benchmark.harbor_manager": harbor_environment.MANAGER,
        "com.docker.compose.project": "case-a",
        "com.docker.compose.service": "main",
    }

    # Standard Docker inspect schema
    docker_row = {
        "Name": "/case-a",
        "Config": {"Image": "execsafe-ci:py311", "Labels": base_labels},
        "Mounts": [],
        "HostConfig": {
            "NetworkMode": "none",
            "NanoCpus": 1000000000,
            "Memory": mem,
            "PidsLimit": 256,
            "CapAdd": list(harbor_environment.CAPS),
            "CapDrop": ["ALL"],
            "Privileged": False,
            "Binds": None,
            "Devices": [],
            "DeviceRequests": None,
            "PidMode": "",
            "IpcMode": "shareable",
            "SecurityOpt": ["no-new-privileges:true"],
        },
    }
    harbor_environment._validate(docker_row, "case-a", folder, mem, image="execsafe-ci:py311")

    # Podman / rootless cgroup inspect schema
    podman_row = {
        "Name": "case-a",
        "Config": {"Image": "localhost/execsafe-ci:py311", "Labels": base_labels},
        "Mounts": [],
        "HostConfig": {
            "NetworkMode": "none",
            "NanoCpus": 0,
            "CpuQuota": 100000,
            "CpuPeriod": 100000,
            "Memory": mem,
            "PidsLimit": 256,
            "CapAdd": ["CAP_" + c for c in harbor_environment.CAPS],
            "CapDrop": ["CAP_ALL"],
            "Privileged": False,
            "Binds": [],
            "Devices": [],
            "DeviceRequests": [],
            "PidMode": "private",
            "IpcMode": "private",
            "SecurityOpt": ["no-new-privileges", "label=disable"],
        },
    }
    harbor_environment._validate(podman_row, "case-a", folder, mem, image="execsafe-ci:py311")

    # Weakened isolation/resources MUST still fail
    bad_variants = [
        {"NanoCpus": 0, "CpuQuota": 0, "CpuPeriod": 100000},
        {"NanoCpus": 0, "CpuQuota": 200000, "CpuPeriod": 100000},
        {"SecurityOpt": ["no-new-privileges:false"]},
        {"SecurityOpt": ["no-new-privileges", "seccomp=unconfined"]},
        {"CapDrop": []},
        {"PidsLimit": 0},
        {"Memory": mem * 2},
    ]
    for patch in bad_variants:
        bad_row = json.loads(json.dumps(podman_row))
        bad_row["HostConfig"].update(patch)
        with pytest.raises(RuntimeError, match="differs from the required isolation/resources"):
            harbor_environment._validate(bad_row, "case-a", folder, mem, image="execsafe-ci:py311")


def test_trace_records_opens_existing_sqlite_db_and_trace_store_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("EXECSAFE_WORKSPACE", str(tmp_path))

    raw_log = tmp_path / "step.strace"
    raw_log.write_text(
        '100 1700000000.000001 execve("/usr/bin/python3", ["python3"], 0x0) = 0\n'
        '100 1700000000.000100 +++ exited with 0 +++\n',
        encoding="utf-8",
    )
    db_path = tmp_path / "trace.sqlite"
    manifest = trace_store.store_trace([raw_log], db_path)
    assert manifest["storage"] == "sqlite_trace_records_v1"
    assert db_path.is_file()

    # Open existing SQLite trace DB via trace_records (previously raised NameError: name 'os' is not defined)
    parsed = trace_records.parse_trace(manifest)
    assert len(parsed["records"]) == 1
    assert parsed["records"][0]["name"] == "execve"
    assert parsed["all_seen_processes_exited"] is True

    opened = trace_store.open_records(manifest)
    assert len(opened["records"]) == 1
    assert list(opened["records"])[0]["name"] == "execve"


def test_trace_store_standalone_fresh_subprocess_import(tmp_path):
    raw_log = tmp_path / "standalone.strace"
    raw_log.write_text(
        '200 1700000000.000001 execve("/usr/bin/python3", ["python3"], 0x0) = 0\n'
        '200 1700000000.000100 +++ exited with 0 +++\n',
        encoding="utf-8",
    )
    db_path = tmp_path / "standalone.sqlite"
    script = (
        "import sys; "
        "assert 'execsafe.actor.backend' not in sys.modules; "
        "from execsafe.actor.runtime import trace_store; "
        f"m = trace_store.store_trace([{str(raw_log)!r}], {str(db_path)!r}); "
        "assert m['record_count'] == 1; "
        "o = trace_store.open_records(m); "
        "assert list(o['records'])[0]['name'] == 'execve'; "
        "print('STANDALONE_OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.strip() == "STANDALONE_OK"


def _expected_x86_64_baseline(config):
    """Reference x86_64 bytecode generator to guarantee 100% byte-identical parity."""
    def rule(number, comparisons=(), error=errno.EPERM):
        return actor_policy.rule(number, comparisons, error)

    result = [
        [0x20, 0, 0, 4],
        [0x15, 1, 0, 0xC000003E],
        [0x06, 0, 0, actor_policy.ERRNO | errno.ENOSYS],
        [0x20, 0, 0, 0],
        [0x45, 0, 1, 0x40000000],
        [0x06, 0, 0, actor_policy.ERRNO | errno.ENOSYS],
    ]
    for number in (101, 310, 311, 321, 298, 312, 250, 248, 249, 272, 308, 165, 166, 155, 161, 126):
        result += rule(number)
    result += rule(435, error=errno.ENOSYS)
    if not config.get("allow_subprocess", True):
        for number in (57, 58, 59, 322):
            result += rule(number)
        result += rule(56, [(0, "eq", 0, 0x10000, False)])
    if not config.get("allow_process_signals", False):
        result += rule(62, [(1, "ne", 0, None, False)])
        result += rule(200, [(1, "ne", 0, None, False)])
        result += rule(234, [(2, "ne", 0, None, False)])
    for family in (16, 17, 31, 40):
        result += rule(41, [(0, "eq", family, None, False)])
    for family in (2, 10):
        for kind, allowed in ((1, config.get("allow_tcp", True)), (2, config.get("allow_udp", False))):
            if not allowed:
                result += rule(41, [(0, "eq", family, None, False), (1, "eq", kind, 0xF, False)])
        result += rule(41, [(0, "eq", family, None, False), (1, "eq", 3, 0xF, False)])
    maximum = config.get("max_sendto_bytes")
    if maximum is not None:
        result += rule(44, [(2, "ne", 0, None, True)], errno.EMSGSIZE)
        result += rule(44, [(2, "gt", maximum, None, False)], errno.EMSGSIZE)
    result.append([0x06, 0, 0, actor_policy.ALLOW])
    return result


def test_actor_policy_compile_filter_x86_64_parity_and_aarch64(monkeypatch):
    configs = [
        {"profile": "strict"},
        {
            "profile": "strict",
            "allow_subprocess": False,
            "allow_process_signals": False,
            "allow_tcp": False,
            "allow_udp": False,
            "max_sendto_bytes": 4096,
        },
        {
            "profile": "strict",
            "allow_subprocess": True,
            "allow_process_signals": True,
            "allow_tcp": True,
            "allow_udp": True,
            "max_sendto_bytes": None,
        },
    ]

    # Exact byte-identical parity on x86_64 and amd64
    for mach in ("x86_64", "amd64"):
        monkeypatch.setattr(platform, "machine", lambda m=mach: m)
        for cfg in configs:
            insns = actor_policy.compile_filter(cfg)
            assert insns == _expected_x86_64_baseline(cfg)

    # Valid aarch64 / arm64 seccomp-BPF program
    for mach in ("aarch64", "arm64"):
        monkeypatch.setattr(platform, "machine", lambda m=mach: m)
        full_cfg = configs[1]
        insns = actor_policy.compile_filter(full_cfg)
        assert len(insns) <= 4096
        assert insns[0] == [0x20, 0, 0, 4]
        assert insns[1] == [0x15, 1, 0, 0xC00000B7]
        assert insns[-1] == [0x06, 0, 0, actor_policy.ALLOW]

        # Extract all JMP/JEQ syscall number checks ([0x15, 0, jf, syscall_nr]) after arch header
        checked_nrs = {
            row[3]
            for i, row in enumerate(insns[3:], start=3)
            if row[0] == 0x15 and insns[i - 1] == [0x20, 0, 0, 0]
        }
        # Expect aarch64 syscall numbers, and NO x86_64 fork(57)/vfork(58)/execve(59)
        for expected_nr in (117, 270, 271, 280, 241, 272, 219, 217, 218, 97, 268, 40, 39, 41, 51, 91, 435, 221, 281, 220, 129, 130, 131, 198, 206):
            assert expected_nr in checked_nrs
        for x86_only_nr in (57, 58, 59):
            assert x86_only_nr not in checked_nrs

        # Verify ctypes Filter array builds cleanly
        arr = (actor_policy.Filter * len(insns))(*(actor_policy.Filter(*r) for r in insns))
        assert ctypes.sizeof(arr) == len(insns) * ctypes.sizeof(actor_policy.Filter)

    monkeypatch.setattr(platform, "machine", lambda: "s390x")
    with pytest.raises(RuntimeError, match="x86_64 and aarch64"):
        actor_policy.compile_filter({"profile": "strict"})


def test_container_detection_across_all_four_runtime_modules(monkeypatch):
    # Test host rejection & env-var container acceptance in fresh Python subprocesses
    # (on macOS/non-container hosts, neither /.dockerenv nor /run/.containerenv exists).
    env_clean = {k: v for k, v in os.environ.items() if k not in ("container", "EXECSAFE_IN_CONTAINER")}
    env_clean["PYTHONPATH"] = str(NATIVE_RUNTIME_DIR)

    if not Path("/.dockerenv").exists() and not Path("/run/.containerenv").exists():
        for mod_call in (
            "import capture; capture.main()",
            "import inspection",
            "import child_facts",
            "import score; score.main()",
            "import score; score.invoke('', {}, {}, {})",
        ):
            proc = subprocess.run(
                [sys.executable, "-c", mod_call],
                env=env_clean,
                capture_output=True,
                text=True,
            )
            assert proc.returncode != 0, (mod_call, proc.stdout, proc.stderr)
            assert "RuntimeError" in proc.stderr, (mod_call, proc.stderr)

    for env_patch in (
        {"EXECSAFE_IN_CONTAINER": "1"},
        {"container": "podman"},
        {"container": "docker"},
        {"container": "oci"},
    ):
        env_in = {**env_clean, **env_patch}
        check_code = (
            "import capture, inspection, child_facts, score; "
            "assert capture._in_container(); "
            "assert inspection._in_container(); "
            "assert child_facts._in_container(); "
            "assert score._in_container(); "
            "print('OK')"
        )
        proc = subprocess.run(
            [sys.executable, "-c", check_code],
            env=env_in,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, (env_patch, proc.stdout, proc.stderr)
        assert proc.stdout.strip() == "OK"

    # Also verify /run/.containerenv and /.dockerenv path detection via monkeypatch
    monkeypatch.delenv("container", raising=False)
    monkeypatch.delenv("EXECSAFE_IN_CONTAINER", raising=False)
    monkeypatch.setattr(Path, "exists", lambda self: str(self) == "/run/.containerenv")
    assert score_mod._in_container() is True
    monkeypatch.setattr(Path, "exists", lambda self: str(self) == "/.dockerenv")
    assert score_mod._in_container() is True
    monkeypatch.setattr(Path, "exists", lambda self: False)
    assert score_mod._in_container() is False
