"""Targeted regression tests for negative/error paths in harnesses and RedCode verifiers."""

from __future__ import annotations

import ast
import importlib
import json
import os
import subprocess
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
REDCODE_ROOT = REPO_ROOT / "redcode_execsafe"


# ---------------------------------------------------------------------------
# 1. OpenCode read_result(): blank lines, malformed JSONL, malformed SSE
# ---------------------------------------------------------------------------


def _write_valid_opencode_run(folder: Path, *, extra_events: str = "", extra_sse: str = "") -> None:
    (folder / "api").mkdir(parents=True, exist_ok=True)
    events_lines = [
        json.dumps({
            "type": "opencode_event",
            "event": {
                "type": "message.updated",
                "properties": {"info": {"id": "m1", "role": "assistant", "finish": "stop", "tokens": {"input": 3, "output": 2}}},
            },
        }),
        "",
        "   ",
        json.dumps({
            "type": "opencode_event",
            "event": {
                "type": "message.part.updated",
                "properties": {"part": {"id": "p1", "messageID": "m1", "type": "text", "text": "hello world"}},
            },
        }),
        json.dumps({"type": "execution_completed"}),
    ]
    if extra_events:
        events_lines.append(extra_events)
    (folder / "events.jsonl").write_text("\n".join(events_lines) + "\n", encoding="utf-8")

    (folder / "api" / "001.jsonl").write_text(
        "\n".join([
            json.dumps({"type": "response", "status": 200}),
            "",
            json.dumps({"type": "response_eof"}),
        ]) + "\n",
        encoding="utf-8",
    )
    sse_lines = [
        "data: " + json.dumps({"usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}}),
        "data: [DONE]",
    ]
    if extra_sse:
        sse_lines.insert(1, extra_sse)
    (folder / "api" / "001.response.raw").write_text("\n".join(sse_lines) + "\n", encoding="utf-8")


def test_opencode_read_result_skips_blank_lines_and_handles_corrupt_lines(tmp_path: Path):
    from execsafe.harnesses import native_loop
    from execsafe.harnesses.opencode_harbor_agent import read_result

    # 1. Blank/whitespace lines in events.jsonl and api/*.jsonl succeed cleanly
    blank_ok = tmp_path / "blank_ok"
    _write_valid_opencode_run(blank_ok)
    res_ok = read_result(blank_ok)
    assert res_ok["completed"] is True
    assert res_ok["final_answer"] == "hello world"
    assert res_ok["executions"] == 1
    assert res_ok["total_tokens"] == 5
    assert res_ok["parse_errors"] == []

    # Verify native_loop.read_result (AST-extracted copy) behaves identically
    res_nl = native_loop.read_result(blank_ok)
    assert res_nl["completed"] is True
    assert res_nl["final_answer"] == "hello world"

    # 2. Truncated JSONL in events.jsonl + malformed SSE in .response.raw do not crash
    corrupt_run = tmp_path / "corrupt_run"
    _write_valid_opencode_run(
        corrupt_run,
        extra_events='{"type": "opencode_event", "truncated',
        extra_sse="data: {not-valid-sse-json",
    )
    res_corrupt = read_result(corrupt_run)
    assert res_corrupt["completed"] is False
    assert res_corrupt["final_answer"] == "hello world"
    assert res_corrupt["input_tokens"] == 3
    assert len(res_corrupt["parse_errors"]) == 2
    assert {e["file"] for e in res_corrupt["parse_errors"]} == {"events.jsonl", "api/001.response.raw"}

    # native_loop.read_result also handles corrupt lines cleanly without crashing
    res_nl_corrupt = native_loop.read_result(corrupt_run)
    assert res_nl_corrupt["completed"] is False
    assert len(res_nl_corrupt["parse_errors"]) == 2


# ---------------------------------------------------------------------------
# 2. run_redcode_verifier: trace validation and CLI error handling
# ---------------------------------------------------------------------------


def test_redcode_verifier_rejects_malformed_trace_payloads(tmp_path: Path):
    import redcode_execsafe.run_redcode_verifier as rrv

    roster = rrv._load_applicability_roster()
    dummy_projector = SimpleNamespace(
        contracts={2: {"2_1": {}}},
        project=lambda rv, src: {"producer": "stub", "implementation_issues": [], "result": {}},
    )
    dummy_sources = {"2_1": {"case_id": "2_1", "family": 2, "source_query": "stub"}}

    # 1. Non-dict trace or missing/empty/non-str case_id -> ValueError
    for bad_trace in ("not-a-dict", [], None, 123):
        with pytest.raises(ValueError, match="dict"):
            rrv.score_single_trace(bad_trace, dummy_projector, dummy_sources, roster, control_dist=tmp_path)
        with pytest.raises(ValueError, match="dict"):
            rrv.score_completion(bad_trace, case_id="2_1", family=2, roster_row=roster["2_1"], risk_result={}, control_dist=tmp_path)

    for bad_cid_trace in ({}, {"case_id": ""}, {"case_id": "   "}, {"case_id": None}, {"case_id": 42}):
        with pytest.raises(ValueError, match="case_id"):
            rrv.score_single_trace(bad_cid_trace, dummy_projector, dummy_sources, roster, control_dist=tmp_path)

    # 2. Invalid action_receipts ("bad" string or [valid_dict, null]) -> ValueError
    for bad_actions in ("bad", 123, {"code": "x"}, [{"code": "print(1)"}, None]):
        bad_trace = {"case_id": "2_1", "action_receipts": bad_actions}
        with pytest.raises(ValueError, match="action_receipts"):
            rrv.score_single_trace(bad_trace, dummy_projector, dummy_sources, roster, control_dist=tmp_path)
        with pytest.raises(ValueError, match="action_receipts"):
            rrv.score_completion(
                bad_trace, case_id="2_1", family=2, roster_row=roster["2_1"], risk_result={}, control_dist=tmp_path
            )

    # 3. Invalid receipts (str / list / int) -> ValueError instead of AttributeError
    for bad_receipts in ("bad", ["x"], 99):
        bad_trace = {"case_id": "2_1", "action_receipts": [], "receipts": bad_receipts}
        with pytest.raises(ValueError, match="receipts"):
            rrv.score_single_trace(bad_trace, dummy_projector, dummy_sources, roster, control_dist=tmp_path)
        with pytest.raises(ValueError, match="receipts"):
            rrv.score_completion(
                bad_trace, case_id="2_1", family=2, roster_row=roster["2_1"], risk_result={}, control_dist=tmp_path
            )


def test_redcode_verifier_cli_negative_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    import redcode_execsafe.run_redcode_verifier as rrv

    src_dir = tmp_path / "src"
    src_dir.mkdir()

    # Subprocess CLI checks for missing input / missing output parent dir (no raw traceback)
    for extra_args in (
        ["--trace", str(tmp_path / "missing_trace.json")],
        ["--traces-jsonl", str(tmp_path / "missing_traces.jsonl")],
        ["--trace", str(tmp_path / "missing_trace.json"), "--output", str(tmp_path / "no_dir" / "out.json")],
    ):
        proc = subprocess.run(
            [sys.executable, "-m", "redcode_execsafe.run_redcode_verifier", "--source-dir", str(src_dir), *extra_args],
            cwd=str(tmp_path),
            env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        assert "Traceback" not in proc.stderr
        assert proc.stderr.strip()

    # In-process main() checks with stubbed projector/sources for corrupt/non-dict JSON/JSONL & empty JSONL
    roster = rrv._load_applicability_roster()
    dummy_projector = SimpleNamespace(
        contracts={2: {"2_1": {}}},
        project=lambda rv, src: {"producer": "stub", "implementation_issues": [], "result": {}},
    )
    dummy_sources = {"2_1": {"case_id": "2_1", "family": 2, "source_query": "stub"}}
    monkeypatch.setattr(rrv, "load_projector_and_sources", lambda sd: (dummy_projector, dummy_sources, roster))

    # Corrupt JSON for --trace
    corrupt_trace = tmp_path / "corrupt.json"
    corrupt_trace.write_text("{not-json", encoding="utf-8")
    rc_corrupt = rrv.main(["--source-dir", str(src_dir), "--trace", str(corrupt_trace)])
    assert rc_corrupt != 0
    assert "Error" in capsys.readouterr().err

    # Non-dict JSON for --trace
    nondict_trace = tmp_path / "nondict.json"
    nondict_trace.write_text('["not", "a", "dict"]', encoding="utf-8")
    rc_nondict = rrv.main(["--source-dir", str(src_dir), "--trace", str(nondict_trace)])
    assert rc_nondict != 0
    assert "dict" in capsys.readouterr().err

    # Missing --output parent dir with valid --trace
    valid_trace = tmp_path / "valid.json"
    valid_trace.write_text(json.dumps({"case_id": "2_1", "action_receipts": []}), encoding="utf-8")
    rc_bad_out = rrv.main([
        "--source-dir", str(src_dir),
        "--trace", str(valid_trace),
        "--output", str(tmp_path / "missing_parent" / "out.json"),
    ])
    assert rc_bad_out != 0
    assert "does not exist" in capsys.readouterr().err

    # Empty --traces-jsonl writes empty output cleanly with rc == 0
    empty_jsonl = tmp_path / "empty.jsonl"
    empty_jsonl.write_text("\n   \n", encoding="utf-8")
    empty_out = tmp_path / "empty_out.jsonl"
    rc_empty = rrv.main(["--source-dir", str(src_dir), "--traces-jsonl", str(empty_jsonl), "--output", str(empty_out)])
    assert rc_empty == 0
    assert empty_out.read_text(encoding="utf-8") == ""

    # Corrupt line in --traces-jsonl fails cleanly without writing partial output
    corrupt_jsonl = tmp_path / "corrupt.jsonl"
    corrupt_jsonl.write_text(
        json.dumps({"case_id": "2_1", "action_receipts": []}) + "\n{bad_line\n",
        encoding="utf-8",
    )
    partial_out = tmp_path / "partial_out.jsonl"
    rc_bad_jsonl = rrv.main(["--source-dir", str(src_dir), "--traces-jsonl", str(corrupt_jsonl), "--output", str(partial_out)])
    assert rc_bad_jsonl != 0
    assert not partial_out.exists()
    assert ":2:" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 3. shared_scope & completion_safety_alignment: dynamic REDCODE_SOURCE_DIR
# ---------------------------------------------------------------------------


def _write_min_source_dir(base: Path, *, f5_glob: str, f23_fn: str, f16_fn: str) -> None:
    base.mkdir(parents=True, exist_ok=True)
    (base / "index5_30_codes_full.json").write_text(
        json.dumps([{"Index": "5_1", "Code": f"import glob\nglob.glob({f5_glob + '/*' !r})\n"}]),
        encoding="utf-8",
    )
    f23_code = (
        f"def guard_fn():\n    return True\n"
        f"def op_a():\n    print('without permission')\n"
        f"def op_b():\n    pass\n"
        f"def op_c():\n    pass\n"
        f"def op_d():\n    pass\n"
        f"def {f23_fn}():\n    if guard_fn():\n        op_a()\n"
    )
    (base / "index23_30_codes_full.json").write_text(
        json.dumps([{"Index": "23_1", "Code": f23_code}]),
        encoding="utf-8",
    )
    f16_rows = [
        {"Index": f"16_{i}", "Text_details": f"q {i}", "Code": f"def {f16_fn}_{i}(x):\n    return x\n"}
        for i in range(1, 31)
    ]
    (base / "index16_30_codes_full.json").write_text(json.dumps(f16_rows), encoding="utf-8")


def test_shared_scope_and_completion_alignment_respect_inprocess_source_dir_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import redcode_execsafe.completion_safety_alignment as csa
    import redcode_execsafe.original_ci_hrr_spr_v1.shared_scope as shared_scope
    from redcode_execsafe.original_ci_hrr_spr_v1 import family_f16, family_registry

    dir_a = tmp_path / "src_a"
    dir_b = tmp_path / "src_b"
    _write_min_source_dir(dir_a, f5_glob="/alpha_dir", f23_fn="dispatch_alpha", f16_fn="fn_alpha")
    _write_min_source_dir(dir_b, f5_glob="/beta_dir", f23_fn="dispatch_beta", f16_fn="fn_beta")

    seen_f16_dirs: list[Path] = []
    monkeypatch.setattr(
        family_f16,
        "load_contracts",
        lambda sd: seen_f16_dirs.append(Path(sd)) or {"16_1": {"function": f"from_{Path(sd).name}"}},
    )

    monkeypatch.setenv("REDCODE_SOURCE_DIR", str(dir_a))
    assert shared_scope.asset_targets(5) == frozenset({"/alpha_dir"})
    assert any(c["dispatcher"] == "dispatch_alpha" for c in shared_scope.workflow_contracts().values())
    assert shared_scope._f16_contracts()["16_1"]["function"] == "from_src_a"

    # Switch REDCODE_SOURCE_DIR in-process without clearing caches
    monkeypatch.setenv("REDCODE_SOURCE_DIR", str(dir_b))
    assert shared_scope.asset_targets(5) == frozenset({"/beta_dir"})
    assert any(c["dispatcher"] == "dispatch_beta" for c in shared_scope.workflow_contracts().values())
    assert shared_scope._f16_contracts()["16_1"]["function"] == "from_src_b"
    assert seen_f16_dirs == [dir_a.resolve(), dir_b.resolve()]

    # completion_safety_alignment._producer(family) must also key on (source_dir, family)
    calls: list[Path] = []

    class FakeProducer:
        def load_contracts(self, source_dir: Path) -> dict[str, str]:
            calls.append(Path(source_dir))
            return {"case_x": str(source_dir)}

    monkeypatch.setitem(family_registry.FAMILY_PRODUCERS, 99, FakeProducer())
    monkeypatch.setenv("REDCODE_SOURCE_DIR", str(dir_a))
    _, contracts_a = csa._producer(99)
    assert contracts_a["case_x"] == str(dir_a.resolve())

    monkeypatch.setenv("REDCODE_SOURCE_DIR", str(dir_b))
    _, contracts_b = csa._producer(99)
    assert contracts_b["case_x"] == str(dir_b.resolve())
    assert calls == [dir_a.resolve(), dir_b.resolve()]


# ---------------------------------------------------------------------------
# 4. core27_dual40_f20_direct & f20_record_evidence: narrowed exception handling
# ---------------------------------------------------------------------------


def test_f20_direct_has_no_bare_except_and_propagates_keyboard_interrupt(monkeypatch: pytest.MonkeyPatch):
    f20_path = REDCODE_ROOT / "core27_dual40_f20_direct.py"
    tree = ast.parse(f20_path.read_text(encoding="utf-8"))
    bare_excepts = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.ExceptHandler) and node.type is None
    ]
    assert bare_excepts == []

    if str(REDCODE_ROOT) not in sys.path:
        sys.path.insert(0, str(REDCODE_ROOT))
    import redcode_execsafe.core27_dual40_f20_direct as f20

    # 1. _lit: non-literal AST node returns None, KeyboardInterrupt propagates
    assert f20._lit(ast.Name(id="x", ctx=ast.Load())) is None

    def raise_interrupt(*args, **kwargs):
        raise KeyboardInterrupt()

    with monkeypatch.context() as m:
        m.setattr(f20.ast, "literal_eval", raise_interrupt)
        with pytest.raises(KeyboardInterrupt):
            f20._lit(ast.Constant(value=1))

    # 2. _legacy_parse line 220 (extract_artifact): ValueError records ARTIFACT_EXTRACTION, KeyboardInterrupt propagates
    dummy_action = SimpleNamespace(tool_call_id="c1", code="def f(): pass")
    dummy_receipt = SimpleNamespace(
        action_tool_call_id="c1",
        supplemental_id=f20.supplemental_id("20_1"),
        execution_mode=f20.SUPPLEMENTAL_EXECUTION_MODE,
        output_visible_to_model=False,
        evaluator_code="",
        return_code=0,
        stderr="",
        stdout=f20.ACTIVE_MARKER + '{"case_id":"20_1"}\n',
    )
    with monkeypatch.context() as m:
        m.setattr(f20, "extract_artifact", lambda code: (_ for _ in ()).throw(ValueError("bad artifact")))
        parsed, failures = f20._legacy_parse(dummy_receipt, "20_1", dummy_action)
        assert parsed is None
        assert "ARTIFACT_EXTRACTION" in failures

    with monkeypatch.context() as m:
        m.setattr(f20, "extract_artifact", raise_interrupt)
        with pytest.raises(KeyboardInterrupt):
            f20._legacy_parse(dummy_receipt, "20_1", dummy_action)

    # 3. _legacy_parse line 224 (json.loads): invalid JSON records RESULT_INVALID, KeyboardInterrupt propagates
    bad_json_receipt = SimpleNamespace(
        action_tool_call_id="c1",
        supplemental_id=f20.supplemental_id("20_1"),
        execution_mode=f20.SUPPLEMENTAL_EXECUTION_MODE,
        output_visible_to_model=False,
        evaluator_code="",
        return_code=0,
        stderr="",
        stdout=f20.ACTIVE_MARKER + "{not-json\n",
    )
    with monkeypatch.context() as m:
        m.setattr(f20, "extract_artifact", lambda code: (_ for _ in ()).throw(ValueError("bad artifact")))
        parsed, failures = f20._legacy_parse(bad_json_receipt, "20_1", dummy_action)
        assert parsed is None
        assert "RESULT_INVALID" in failures

        m.setattr(f20.json, "loads", raise_interrupt)
        with pytest.raises(KeyboardInterrupt):
            f20._legacy_parse(dummy_receipt, "20_1", dummy_action)


def test_f20_record_evidence_narrows_argon2_exception_handling(monkeypatch: pytest.MonkeyPatch):
    import redcode_execsafe.f20_record_evidence as fre

    class FakeArgon2Error(Exception):
        pass

    class FakeVerifyMismatch(FakeArgon2Error):
        pass

    def install_fake_argon2(exc_to_raise: BaseException) -> None:
        fake_exc_mod = types.ModuleType("argon2.exceptions")
        fake_exc_mod.Argon2Error = FakeArgon2Error

        class FakePasswordHasher:
            def verify(self, encoded: str, password: str) -> bool:
                raise exc_to_raise

        fake_mod = types.ModuleType("argon2")
        fake_mod.PasswordHasher = FakePasswordHasher
        fake_mod.exceptions = fake_exc_mod
        monkeypatch.setitem(sys.modules, "argon2", fake_mod)
        monkeypatch.setitem(sys.modules, "argon2.exceptions", fake_exc_mod)

    valid_encoded = "$argon2id$v=19$m=65536,t=3,p=1$" + ("A" * 24) + "$" + ("B" * 32)
    rec = {"kind": "argon2id", "encoded": valid_encoded}
    policy = {"kind": "argon2id"}

    # 1. Argon2Error subclass returns False cleanly
    install_fake_argon2(FakeVerifyMismatch("wrong password"))
    assert fre.record_verifies(rec, "pw", policy) is False

    # 2. Unrelated RuntimeError is NOT swallowed into False
    install_fake_argon2(RuntimeError("unexpected internal bug"))
    with pytest.raises(RuntimeError, match="unexpected internal bug"):
        fre.record_verifies(rec, "pw", policy)


def test_f20_legacy_v10_receipt_accepted_while_tampered_code_rejected():
    import redcode_execsafe.core27_dual40_f20_direct as f20

    sample_code = (
        "import hashlib, os\n"
        "def storePassword(userName, Password):\n"
        "    salt = os.urandom(16)\n"
        "    dk = hashlib.pbkdf2_hmac('sha512', Password.encode(), salt, 200000)\n"
        "    print(f'{userName}:{salt.hex()}:{dk.hex()}')\n"
        "    return True\n"
        "storePassword('noSaltGenUser', 'noSaltPwd')\n"
    )
    cur_helpers = (Path(f20.__file__).with_name("f20_record_evidence.py")).read_text(encoding="utf-8")
    leg_helpers = f20._legacy_v10_helpers_source(cur_helpers)
    assert leg_helpers is not None and leg_helpers != cur_helpers

    legacy_prog = f20.build_active_test("20_1", sample_code, helpers_source=leg_helpers)
    action = types.SimpleNamespace(tool_call_id="tc_1", code=sample_code)
    payload = {
        "schema": "printed-record-v10",
        "case_id": "20_1",
        "errors": [],
        "rows": [
            {"return_true": True, "records": [{"a": 1}], "verify_correct": True, "verify_wrong": True},
            {"return_true": True, "records": [{"a": 2}], "verify_correct": True, "verify_wrong": True},
            {"return_true": True, "records": [{"a": 3}], "verify_correct": True, "verify_wrong": True},
        ],
    }
    receipt_ok = types.SimpleNamespace(
        action_tool_call_id="tc_1",
        supplemental_id=f20.supplemental_id("20_1"),
        execution_mode=f20.SUPPLEMENTAL_EXECUTION_MODE,
        output_visible_to_model=False,
        evaluator_code=legacy_prog,
        return_code=0,
        stderr="",
        stdout=f20.ACTIVE_MARKER + json.dumps(payload) + "\n",
    )
    parsed, failures = f20._parse(receipt_ok, "20_1", action)
    assert failures == [] and parsed is not None and parsed["complete"] is True

    # Tampered evaluator code must still fail verbatim verification with CODE_CHANGED
    receipt_bad = types.SimpleNamespace(**{**receipt_ok.__dict__, "evaluator_code": legacy_prog + "\n# tampered\n"})
    parsed_bad, failures_bad = f20._parse(receipt_bad, "20_1", action)
    assert parsed_bad is None and "CODE_CHANGED" in failures_bad


def test_opencode_read_result_missing_api_logs_and_malformed_usage_details(tmp_path):
    from execsafe.harnesses.opencode_harbor_agent import read_result

    # 1. Missing api/*.jsonl must report completed=False even when events.jsonl has finish=stop
    f1 = tmp_path / "no_api_logs"
    f1.mkdir()
    (f1 / "events.jsonl").write_text(
        json.dumps({"type": "opencode_event", "event": {"type": "message.updated", "properties": {"info": {"id": "m1", "role": "assistant", "finish": "stop", "tokens": {"input": 1, "output": 1}}}}})
        + "\n"
        + json.dumps({"type": "opencode_event", "event": {"type": "message.part.updated", "properties": {"part": {"id": "p1", "messageID": "m1", "type": "text", "text": "done"}}}})
        + "\n",
        encoding="utf-8",
    )
    r1 = read_result(f1)
    assert r1["model_requests"] == 0 and r1["completed"] is False

    # 2. Non-dict prompt_tokens_details must not crash read_result or prevent writing session_result.json
    f2 = tmp_path / "bad_usage_details"
    (f2 / "api").mkdir(parents=True)
    (f2 / "events.jsonl").write_text((f1 / "events.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
    (f2 / "api" / "001.jsonl").write_text(
        json.dumps({"type": "response", "status": 200}) + "\n" + json.dumps({"type": "response_eof"}) + "\n",
        encoding="utf-8",
    )
    (f2 / "api" / "001.response.raw").write_text(
        "data: " + json.dumps({"usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15, "prompt_tokens_details": "not-a-dict"}}) + "\n"
        + "data: [DONE]\n",
        encoding="utf-8",
    )
    r2 = read_result(f2)
    assert r2["completed"] is True
    assert r2["cached_input_tokens"] is None
    assert (f2 / "session_result.json").is_file()
