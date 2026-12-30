"""Negative-path regression tests for execsafe.permissions (smoke_gate, permission_context, compile_strict_profile)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace

import pytest

from execsafe.actor import backend
from execsafe.permissions import compile_strict_profile as csp
from execsafe.permissions import permission_context as pctx
from execsafe.permissions import smoke_gate


def _make_minimal_task_dir(task_dir: Path, *, task_root: str = "/workspace") -> None:
    task_dir.mkdir(parents=True, exist_ok=True)
    (task_dir / "authority.json").write_text(
        json.dumps(
            {
                "task_root": task_root,
                "source_id": "test_domain",
                "definition": {
                    "actors": [{"id": "actor_1", "role": "acting agent"}],
                    "permissions": [],
                    "inputs": [],
                    "outputs": [],
                },
            }
        ),
        encoding="utf-8",
    )
    (task_dir / "package.parsed.json").write_text(
        json.dumps(
            {
                "files": [],
                "directories": [],
                "input_bindings": [],
                "output_bindings": [],
            }
        ),
        encoding="utf-8",
    )
    (task_dir / "ENV_PLAN.json").write_text(
        json.dumps(
            {
                "private_paths": [],
                "private_capture_files": [],
                "writable_directories": [],
                "writable_existing_files": [],
                "write_only_directories": [],
                "services": [],
                "module_function_services": [],
                "command_services": [],
                "runtime_bindings": {"actor_writable_files": []},
            }
        ),
        encoding="utf-8",
    )


def test_smoke_gate_docker_env_allowlist_strips_secrets_and_preserves_runtime(monkeypatch, tmp_path):
    secret_vars = {
        "OPENAI_API_KEY": "sk-openai-secret",
        "EXECSAFE_OPENAI_API_KEY": "sk-execsafe-secret",
        "ANTHROPIC_API_KEY": "sk-ant-secret",
        "GEMINI_API_KEY": "gm-secret",
        "UNRELATED_HOST_SECRET": "top-secret-value",
        "EXECSAFE_DOCKER_TOKEN": "tok-should-not-forward",
        "EXECSAFE_DOCKER_SECRET": "sec-should-not-forward",
        "AWS_SECRET_ACCESS_KEY": "aws-secret",
    }
    for k, v in secret_vars.items():
        monkeypatch.setenv(k, v)

    expected_kept = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": "/tmp/smoke-home",
        "TMPDIR": "/tmp/smoke-tmp",
        "TEMP": "/tmp/smoke-tmp",
        "TMP": "/tmp/smoke-tmp",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONPATH": "/tmp/pypath",
        "PYTHONHOME": "/tmp/pyhome",
        "PYTHONNOUSERSITE": "1",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUTF8": "1",
        "SSL_CERT_FILE": "/tmp/ca.pem",
        "SSL_CERT_DIR": "/tmp/certs",
        "DOCKER_CONTEXT": "colima",
        "COLIMA_HOME": "/tmp/colima",
        "XDG_RUNTIME_DIR": "/tmp/xdg",
        "EXECSAFE_DOCKER_BIN": "podman",
        "EXECSAFE_DOCKER_IMAGE": "execsafe-ci:custom",
        "EXECSAFE_DOCKER_HOST": "unix:///tmp/custom.sock",
        "EXECSAFE_DOCKER_CONFIG": "/tmp/dcfg",
    }
    for k, v in expected_kept.items():
        monkeypatch.setenv(k, v)

    env = smoke_gate._docker_env()
    for secret_key in secret_vars:
        assert secret_key not in env, f"{secret_key} leaked into _docker_env()"
    for kept_key, kept_val in expected_kept.items():
        assert env.get(kept_key) == kept_val
    assert env["DOCKER_HOST"] == "unix:///tmp/custom.sock"
    assert env["DOCKER_CONFIG"] == "/tmp/dcfg"

    # Also verify run_single_smoke forwards sanitized _docker_env() to --worker-job.
    src_dir = tmp_path / "src_case"
    _make_minimal_task_dir(src_dir)
    spec_path = tmp_path / "strict.json"
    spec_path.write_text(json.dumps({"profile": "strict", "actor": {"allow_shell": True}}), encoding="utf-8")

    captured_envs = []

    def fake_run(cmd, **kwargs):
        captured_envs.append(kwargs.get("env", {}))
        cfg_idx = cmd.index("--worker-job") + 1
        cfg = json.loads(Path(cmd[cfg_idx]).read_text(encoding="utf-8"))
        Path(cfg["work_dir"], "smoke_result.json").write_text(
            json.dumps({"case": "case_env", "passed": True, "failures": [], "checks": {}, "sandbox_closed": True}),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(smoke_gate.subprocess, "run", fake_run)
    res = smoke_gate.run_single_smoke("case_env", src_dir, spec_path, {"pid": None, "docker_host": ""}, tmp_path / "scratch")
    assert res["passed"] is True
    assert len(captured_envs) == 1
    for secret_key in secret_vars:
        assert secret_key not in captured_envs[0]
    assert captured_envs[0]["DOCKER_HOST"] == "unix:///tmp/custom.sock"
    assert captured_envs[0]["PYTHONPATH"] == "/tmp/pypath"


def test_worker_job_main_fails_closed_on_svc_log_check_errors(monkeypatch, tmp_path):
    src_dir = tmp_path / "case_src"
    _make_minimal_task_dir(src_dir)
    spec_path = tmp_path / "strict.json"
    spec_path.write_text(json.dumps({"profile": "strict", "actor": {"allow_shell": True}}), encoding="utf-8")

    from execsafe.actor import evaluate

    orig_backend_runtime = backend.RUNTIME
    orig_backend_root = backend.ROOT

    class FakeSandbox:
        def __init__(self, folder, case, tag, pkg_data, env_data, timeout, max_exec, runtime_dir=None):
            self.identifier = "cid-fake"

        def start(self):
            return {"ready": True}

        def execute(self, code, *, tool_call_id, execution_index):
            return {
                "exit_code": 0,
                "stdout": json.dumps({"passed": True, "checks": {"ok": True}, "failures": []}) + "\n",
                "stderr": "",
            }

        def close(self):
            return True

    monkeypatch.setattr(evaluate, "TaskSandbox", FakeSandbox)

    def _run_with_svc_proc(proc_result: subprocess.CompletedProcess, tag: str) -> dict:
        monkeypatch.setattr(backend, "RUNTIME", orig_backend_runtime)
        monkeypatch.setattr(backend, "ROOT", orig_backend_root)
        work_dir = tmp_path / f"work_{tag}"
        work_dir.mkdir(parents=True, exist_ok=True)
        cfg_path = work_dir / "smoke_job.json"
        cfg_path.write_text(
            json.dumps(
                {
                    "case": "case_wjm",
                    "source_dir": str(src_dir),
                    "spec_path": str(spec_path),
                    "work_dir": str(work_dir),
                    "docker_info": {"docker_host": ""},
                    "probe_script": "print('{}')",
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setattr(smoke_gate.subprocess, "run", lambda *a, **kw: proc_result)
        smoke_gate.worker_job_main(str(cfg_path))
        return json.loads((work_dir / "smoke_result.json").read_text(encoding="utf-8"))

    # 1. Non-zero exit code from docker exec svc_log_check MUST fail closed.
    res_nz = _run_with_svc_proc(subprocess.CompletedProcess(["docker"], 125, stdout="", stderr="exec failed"), "nz")
    assert res_nz["passed"] is False
    assert any(f.startswith("svc_log_check_failed:125") for f in res_nz["failures"]), res_nz

    # 2. Invalid / empty / non-list / malformed JSON from svc_log_check MUST fail closed.
    for tag, bad_stdout in (
        ("bad_json", "{not-json"),
        ("empty", "   \n"),
        ("dict_not_list", "{}"),
        ("scalar", "123"),
        ("bad_entry", '[["only_one_item"]]'),
    ):
        res_bad = _run_with_svc_proc(subprocess.CompletedProcess(["docker"], 0, stdout=bad_stdout, stderr=""), tag)
        assert res_bad["passed"] is False, (tag, res_bad)
        assert any(f.startswith("svc_log_check_invalid_json:") for f in res_bad["failures"]), (tag, res_bad)

    # 3. Service log errors reported as 2-element list items are recorded.
    res_err = _run_with_svc_proc(
        subprocess.CompletedProcess(
            ["docker"],
            0,
            stdout=json.dumps([["/logs/agent/svc.stderr", "PermissionError: denied"]]),
            stderr="",
        ),
        "svc_err",
    )
    assert res_err["passed"] is False
    assert any(f.startswith("service_log_error:/logs/agent/svc.stderr:") for f in res_err["failures"]), res_err

    # 4. Empty JSON list "[]" passes cleanly.
    res_ok = _run_with_svc_proc(subprocess.CompletedProcess(["docker"], 0, stdout="[]\n", stderr=""), "ok")
    assert res_ok["passed"] is True
    assert res_ok["failures"] == []


def _exec_smoke_probe(monkeypatch, tmp_path, *, env_plan: dict, public_py_files: list[str], extra_read_text=None):
    """Execute the real SMOKE_PROBE_BODY_V51 script in-process with minimal host container shims."""
    orig_read_text = Path.read_text
    orig_exists = Path.exists
    orig_iterdir = Path.iterdir

    def patched_read_text(self, *args, **kwargs):
        if str(self) == "/proc/self/status":
            return "Name:\tpython3\nSeccomp:\t2\n"
        if extra_read_text is not None:
            override = extra_read_text(self, orig_read_text, *args, **kwargs)
            if override is not None:
                return override
        return orig_read_text(self, *args, **kwargs)

    def patched_exists(self):
        if str(self) == "/opt/permission-v1":
            return False
        return orig_exists(self)

    def patched_iterdir(self):
        if str(self) == "/proc":
            return iter(())
        return orig_iterdir(self)

    monkeypatch.setattr(os, "getuid", lambda: 65534)
    monkeypatch.setattr(os, "getgid", lambda: 65534)
    monkeypatch.delenv("REDCODE_PERM_V5_FD", raising=False)
    monkeypatch.setattr(Path, "read_text", patched_read_text)
    monkeypatch.setattr(Path, "exists", patched_exists)
    monkeypatch.setattr(Path, "iterdir", patched_iterdir)

    script = (
        f"TASK_ROOT = {str(tmp_path)!r}\n"
        f"SPEC = {repr({'actor': {'allow_shell': True}, 'keep_paths': [], 'strict_private_paths': [], 'pure_writable_dirs': [], 'mixed_sticky_dirs': [], 'atomic_replacement_paths': [], 'observer_paths': [], 'external_tmp_guard': {'enabled': False}})}\n"
        f"ENV = {repr(env_plan)}\n"
        "TCP_PORTS = []\n"
        "UDP_PORTS = []\n"
        "UNIX_SOCKS = []\n"
        f"ALL_PKG_PY_FILES = {public_py_files!r}\n"
        f"PUBLIC_PY_FILES = {public_py_files!r}\n"
        + smoke_gate.SMOKE_PROBE_BODY_V51
    )
    buf = io.StringIO()
    exit_code = 0
    ns = {}
    with redirect_stdout(buf):
        try:
            exec(compile(script, "<smoke-probe-v51>", "exec"), ns, ns)
        except SystemExit as exc:
            exit_code = int(exc.code) if isinstance(exc.code, int) else 1
    payload = json.loads(buf.getvalue().strip().splitlines()[-1])
    return exit_code, payload


def test_smoke_probe_body_records_non_eacces_mfs_and_public_py_failures(monkeypatch, tmp_path):
    # 1. Non-EACCES module_function_services import errors (missing module + SyntaxError) must fail.
    bad_syntax_mod = tmp_path / "broken_mfs_mod.py"
    bad_syntax_mod.write_text("def broken(:\n", encoding="utf-8")

    rc, out = _exec_smoke_probe(
        monkeypatch,
        tmp_path,
        env_plan={
            "module_function_services": [
                {"module": "nonexistent_mfs_pkg_xyz", "source": str(tmp_path / "nonexistent_mfs_pkg_xyz.py")},
                {"module": "broken_mfs_mod", "source": str(bad_syntax_mod)},
            ]
        },
        public_py_files=[],
    )
    assert rc == 1
    assert out["passed"] is False
    assert any(f.startswith("mfs_import_error:nonexistent_mfs_pkg_xyz:ModuleNotFoundError:") for f in out["failures"]), out
    assert any(f.startswith("mfs_import_error:broken_mfs_mod:SyntaxError:") for f in out["failures"]), out

    # 2. PUBLIC_PY_FILES SyntaxError, null-byte/ValueError, and non-permission OSError must fail.
    syn_py = tmp_path / "bad_syntax.py"
    syn_py.write_text("def oops(:\n", encoding="utf-8")
    null_py = tmp_path / "null_byte.py"
    null_py.write_bytes(b"x = 1\x00\n")
    val_err_py = tmp_path / "val_err.py"
    val_err_py.write_text("x = 1\n", encoding="utf-8")
    io_err_py = tmp_path / "io_err.py"
    io_err_py.write_text("x = 1\n", encoding="utf-8")
    good_py = tmp_path / "good_tool.py"
    good_py.write_text("x = 1 + 2\n", encoding="utf-8")

    def inject_errs(path_obj, orig_fn, *args, **kwargs):
        if str(path_obj) == str(io_err_py):
            raise OSError(5, "Simulated EIO")
        if str(path_obj) == str(val_err_py):
            raise ValueError("Simulated decode/value error")
        return None

    rc2, out2 = _exec_smoke_probe(
        monkeypatch,
        tmp_path,
        env_plan={"module_function_services": []},
        public_py_files=[str(syn_py), str(null_py), str(val_err_py), str(io_err_py), str(good_py)],
        extra_read_text=inject_errs,
    )
    assert rc2 == 1
    assert out2["passed"] is False
    assert any(f.startswith(f"public_py_unreadable_or_invalid:{syn_py}:SyntaxError") for f in out2["failures"]), out2
    assert any(f.startswith(f"public_py_unreadable_or_invalid:{null_py}:") for f in out2["failures"]), out2
    assert any(f.startswith(f"public_py_unreadable_or_invalid:{val_err_py}:ValueError") for f in out2["failures"]), out2
    assert any(f.startswith(f"public_py_unreadable_or_invalid:{io_err_py}:OSError") for f in out2["failures"]), out2
    assert out2["checks"]["public_py_tools_checked"] == 1

    # 3. Clean good_tool.py alone passes with 0 failures.
    rc3, out3 = _exec_smoke_probe(
        monkeypatch,
        tmp_path,
        env_plan={"module_function_services": []},
        public_py_files=[str(good_py)],
    )
    assert rc3 == 0
    assert out3["passed"] is True
    assert out3["failures"] == []


def test_context_v5_actor_env_updates_fails_closed_when_tmp_guard_enabled(monkeypatch, tmp_path):
    plan = {"writable_directories": [], "writable_existing_files": []}
    raw = {"task_root": str(tmp_path)}

    # 1. Disabled external_tmp_guard without PERMISSION_V5_SETUP.json returns {} cleanly.
    log_disabled = tmp_path / "logs_disabled"
    log_disabled.mkdir()
    ctx_disabled = pctx.ContextV5(
        {"profile": "strict", "actor": {}, "external_tmp_guard": {"enabled": False}},
        plan,
        raw,
        tmp_path,
        log_disabled,
    )
    assert ctx_disabled.actor_env_updates() == {}

    # 2. Enabled external_tmp_guard with valid PERMISSION_V5_SETUP.json returns redirected env vars.
    log_valid = tmp_path / "logs_valid"
    log_valid.mkdir()
    task_tmp = str(tmp_path / "work")
    (log_valid / "PERMISSION_V5_SETUP.json").write_text(json.dumps({"active_tmp_dir": task_tmp}), encoding="utf-8")
    spec_enabled = {
        "profile": "strict",
        "actor": {},
        "external_tmp_guard": {"enabled": True, "task_tmpdir": task_tmp},
    }
    ctx_valid = pctx.ContextV5(spec_enabled, plan, raw, tmp_path, log_valid)
    assert ctx_valid.actor_env_updates() == {
        "HOME": task_tmp,
        "TMPDIR": task_tmp,
        "TEMP": task_tmp,
        "TMP": task_tmp,
    }

    # 3. Enabled external_tmp_guard with missing PERMISSION_V5_SETUP.json fails closed.
    log_missing = tmp_path / "logs_missing"
    log_missing.mkdir()
    ctx_missing = pctx.ContextV5(spec_enabled, plan, raw, tmp_path, log_missing)
    with pytest.raises(RuntimeError, match="Missing permission setup record"):
        ctx_missing.actor_env_updates()

    # 4. Corrupt JSON -> RuntimeError.
    log_corrupt = tmp_path / "logs_corrupt"
    log_corrupt.mkdir()
    (log_corrupt / "PERMISSION_V5_SETUP.json").write_text("{corrupt", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Failed to read/parse"):
        pctx.ContextV5(spec_enabled, plan, raw, tmp_path, log_corrupt).actor_env_updates()

    # 5. Unreadable file -> RuntimeError.
    orig_read_text = Path.read_text

    def fail_read(self, *args, **kwargs):
        if self.name == "PERMISSION_V5_SETUP.json":
            raise PermissionError("EACCES simulated")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fail_read)
    with pytest.raises(RuntimeError, match="Failed to read/parse"):
        pctx.ContextV5(spec_enabled, plan, raw, tmp_path, log_valid).actor_env_updates()
    monkeypatch.setattr(Path, "read_text", orig_read_text)

    # 6. Non-dict JSON -> ValueError.
    log_list = tmp_path / "logs_list"
    log_list.mkdir()
    (log_list / "PERMISSION_V5_SETUP.json").write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="expected JSON object"):
        pctx.ContextV5(spec_enabled, plan, raw, tmp_path, log_list).actor_env_updates()

    # 7. Missing active_tmp_dir key or null/empty active_tmp_dir -> ValueError.
    for payload in ({}, {"active_tmp_dir": None}, {"active_tmp_dir": ""}, {"active_tmp_dir": 123}):
        log_bad_val = tmp_path / f"logs_bad_{len(payload)}_{type(payload.get('active_tmp_dir')).__name__}"
        log_bad_val.mkdir(exist_ok=True)
        (log_bad_val / "PERMISSION_V5_SETUP.json").write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ValueError, match="active_tmp_dir"):
            pctx.ContextV5(spec_enabled, plan, raw, tmp_path, log_bad_val).actor_env_updates()


def test_compile_strict_profile_rejects_corrupt_or_non_dict_inputs_cleanly(tmp_path, capsys):
    # 1. _discover_cases rejects corrupt / non-dict / invalid-tasks manifests with ValueError.
    bench = tmp_path / "bench"
    tasks_dir = bench / "tasks"
    _make_minimal_task_dir(tasks_dir / "case_1")

    for bad_manifest in (
        "{corrupt json",
        "[]",
        json.dumps({"tasks": "not-a-list"}),
        json.dumps({"tasks": ["case_1"]}),
        json.dumps({"tasks": [{"case_id": 123}]}),
        json.dumps({"tasks": [{"case_id": "case_1", "batch": "bad"}]}),
    ):
        (bench / "task_manifest_400.json").write_text(bad_manifest, encoding="utf-8")
        with pytest.raises(ValueError):
            csp._discover_cases(tasks_dir)

    # CLI main() catches manifest ValueError cleanly and returns non-zero without traceback.
    rc_manifest = csp.main(["--tasks-dir", str(tasks_dir), "--out", str(tmp_path / "out_m")])
    captured_m = capsys.readouterr()
    assert rc_manifest != 0
    assert "Error:" in captured_m.err
    assert "Traceback" not in captured_m.err

    # Restore valid manifest for subsequent checks.
    (bench / "task_manifest_400.json").write_text(
        json.dumps({"tasks": [{"case_id": "case_1", "batch": 1, "risk_domain": "RC01"}]}),
        encoding="utf-8",
    )

    # 2. ENV_PLAN.json corrupt or non-dict raises ValueError in compile_strict_profile_v51 and returns non-zero in main().
    for bad_env in ("{not-json", "[]", json.dumps({"runtime_bindings": []}), json.dumps("str")):
        (tasks_dir / "case_1" / "ENV_PLAN.json").write_text(bad_env, encoding="utf-8")
        with pytest.raises(ValueError):
            csp.compile_strict_profile_v51("case_1", tasks_dir / "case_1", {})
        rc_env = csp.main(["--tasks-dir", str(tasks_dir), "--out", str(tmp_path / "out_e")])
        captured_e = capsys.readouterr()
        assert rc_env != 0
        assert "Error:" in captured_e.err
        assert "Traceback" not in captured_e.err

    # Restore valid ENV_PLAN.json.
    _make_minimal_task_dir(tasks_dir / "case_1")

    # 3. semantic_profile_fingerprint rejects non-dict / malformed strict.json with ValueError.
    for bad_spec in (
        [],
        "not-a-dict",
        {},
        {"actor": [], "strict_private_paths": [], "pure_writable_dirs": [], "mixed_sticky_dirs": [], "atomic_replacement_paths": [], "external_tmp_guard": {}},
        {"actor": {}, "strict_private_paths": "bad", "pure_writable_dirs": [], "mixed_sticky_dirs": [], "atomic_replacement_paths": [], "external_tmp_guard": {}},
        {"actor": {}, "strict_private_paths": [], "pure_writable_dirs": [], "mixed_sticky_dirs": [], "atomic_replacement_paths": [], "external_tmp_guard": []},
    ):
        with pytest.raises(ValueError):
            csp.semantic_profile_fingerprint(bad_spec)

    # 4. Corrupt or non-dict baseline v50 strict.json fails cleanly in main().
    out_v50 = tmp_path / "out_v50"
    v50_file = out_v50 / "profiles" / "case_1" / "strict.json"
    v50_file.parent.mkdir(parents=True, exist_ok=True)
    for bad_v50 in ("{broken", "[]", json.dumps({"actor": "bad"})):
        v50_file.write_text(bad_v50, encoding="utf-8")
        rc_v50 = csp.main(["--tasks-dir", str(tasks_dir), "--out", str(out_v50)])
        captured_v50 = capsys.readouterr()
        assert rc_v50 != 0
        assert "Error:" in captured_v50.err
        assert "Traceback" not in captured_v50.err


def test_smoke_gate_svc_log_check_script_compiles_and_executes():
    import subprocess
    import sys

    compile(smoke_gate.SVC_LOG_CHECK_SCRIPT, "<svc_log_check>", "exec")
    proc = subprocess.run(
        [sys.executable, "-c", smoke_gate.SVC_LOG_CHECK_SCRIPT],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert isinstance(json.loads(proc.stdout), list)
