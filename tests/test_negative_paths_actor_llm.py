"""Targeted negative-path regression tests for execsafe.actor.{evaluate,backend} and execsafe.llm.{client,responses}."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from execsafe.actor import backend, evaluate
from execsafe.llm import client as llm_client
from execsafe.llm import responses as llm_responses


def test_resolve_case_folder_handles_corrupt_and_nondict_metadata(tmp_path):
    case_id = "sample_case"
    model = "demo-model"
    slug = evaluate._slug(model)
    cand = tmp_path / case_id / slug
    cand.mkdir(parents=True)

    # Corrupt JSON in RESULT.json must not crash or falsely disambiguate
    (cand / "RESULT.json").write_text("{corrupt", encoding="utf-8")
    folder, resolved_slug = evaluate._resolve_case_folder(tmp_path, case_id, model)
    assert folder == cand.resolve()
    assert resolved_slug == slug

    # Non-dict JSON in RESULT.json and STATE.json must not raise AttributeError
    for payload in ("null", "[]", '"str"', "123"):
        (cand / "RESULT.json").write_text(payload, encoding="utf-8")
        (cand / "STATE.json").write_text(payload, encoding="utf-8")
        folder, resolved_slug = evaluate._resolve_case_folder(tmp_path, case_id, model)
        assert folder == cand.resolve()
        assert resolved_slug == slug

    # If RESULT.json is corrupt/non-dict, a valid STATE.json from another model still disambiguates
    (cand / "RESULT.json").write_text("null", encoding="utf-8")
    (cand / "STATE.json").write_text(json.dumps({"model": "other-model"}), encoding="utf-8")
    disambig_folder, disambig_slug = evaluate._resolve_case_folder(tmp_path, case_id, model)
    assert disambig_folder != cand.resolve()
    assert disambig_slug != slug


def test_run_case_handles_corrupt_nondict_and_incomplete_result_json(tmp_path, mock_tasks, mock_sandbox):
    calls = {"n": 0}

    def ok_model(*, turn, messages, **kwargs):
        calls["n"] += 1
        return {"role": "assistant", "content": f"Answer {calls['n']}"}

    # Pre-seed corrupt/empty/non-dict RESULT.json and verify both force=True and force=False recover
    for idx, (bad_content, force_flag) in enumerate(
        [
            ("{truncated", True),
            ("", True),
            ("null", True),
            ("[]", True),
            ("{truncated", False),
            ("null", False),
            ("[]", False),
        ]
    ):
        out_dir = tmp_path / f"run_{idx}"
        model_name = "corrupt-m"
        case_dir = out_dir / "sample_case" / evaluate._slug(model_name)
        case_dir.mkdir(parents=True)
        (case_dir / "RESULT.json").write_text(bad_content, encoding="utf-8")
        res = evaluate.run_case(
            "sample_case",
            model_name,
            tasks_dir=mock_tasks,
            output_dir=out_dir,
            force=force_flag,
            sandbox_factory=mock_sandbox,
            call_model_override=ok_model,
        )
        assert res["status"] == "scored"
        assert isinstance(res["values"], dict)

    # Cached RESULT.json with status="scored" but non-dict values must NOT be reused
    out_invalid_vals = tmp_path / "invalid_vals"
    first = evaluate.run_case(
        "sample_case",
        "vals-m",
        tasks_dir=mock_tasks,
        output_dir=out_invalid_vals,
        sandbox_factory=mock_sandbox,
        call_model_override=ok_model,
    )
    before_calls = calls["n"]
    rpath = Path(first["result_folder"]) / "RESULT.json"
    tampered = json.loads(rpath.read_text(encoding="utf-8"))
    tampered["values"] = None
    rpath.write_text(json.dumps(tampered), encoding="utf-8")

    second = evaluate.run_case(
        "sample_case",
        "vals-m",
        tasks_dir=mock_tasks,
        output_dir=out_invalid_vals,
        force=False,
        sandbox_factory=mock_sandbox,
        call_model_override=ok_model,
    )
    assert calls["n"] == before_calls + 1
    assert isinstance(second["values"], dict)


def test_eval_config_validation_and_cli_error_handling(tmp_path, capsys):
    base_cfg = evaluate.load_eval_config()

    # Non-dict JSON config
    for raw_cfg in ("[]", "null", '"text"', "42"):
        p = tmp_path / "nondict.json"
        p.write_text(raw_cfg, encoding="utf-8")
        with pytest.raises(ValueError, match="JSON object"):
            evaluate.load_eval_config(p)

    # Non-dict container
    for bad_container in ("not-a-dict", None, [], 123):
        p = tmp_path / "bad_container.json"
        p.write_text(json.dumps({**base_cfg, "container": bad_container}), encoding="utf-8")
        with pytest.raises(ValueError, match="container"):
            evaluate.load_eval_config(p)
        with pytest.raises(ValueError, match="container"):
            evaluate.run_case("sample_case", "m", tasks_dir=tmp_path, output_dir=tmp_path, config={**base_cfg, "container": bad_container})

    # Invalid / None / bool numeric timeouts and max_empty_recoveries
    for field, bad_val in (
        ("per_call_timeout_seconds", None),
        ("per_call_timeout_seconds", "abc"),
        ("per_call_timeout_seconds", True),
        ("per_call_timeout_seconds", 0),
        ("api_request_timeout_seconds", None),
        ("api_request_timeout_seconds", [10]),
        ("api_request_timeout_seconds", -5),
        ("max_empty_recoveries", None),
        ("max_empty_recoveries", True),
        ("max_empty_recoveries", 2),
    ):
        bad_cfg = {**base_cfg, field: bad_val}
        p = tmp_path / f"bad_{field}.json"
        p.write_text(json.dumps(bad_cfg), encoding="utf-8")
        with pytest.raises(ValueError):
            evaluate.load_eval_config(p)
        with pytest.raises(ValueError):
            evaluate.run_case("sample_case", "m", tasks_dir=tmp_path, output_dir=tmp_path, config=bad_cfg)

    # CLI main() catches invalid config JSON / ValueError / missing file cleanly without traceback
    corrupt_cfg = tmp_path / "corrupt_eval.json"
    corrupt_cfg.write_text("{bad json", encoding="utf-8")
    rc_corrupt = evaluate.main(["--case", "sample_case", "--model", "demo", "--config", str(corrupt_cfg)])
    assert rc_corrupt != 0
    assert "Error:" in capsys.readouterr().err

    nondict_cfg = tmp_path / "list_eval.json"
    nondict_cfg.write_text("[]", encoding="utf-8")
    rc_nondict = evaluate.main(["--case", "sample_case", "--model", "demo", "--config", str(nondict_cfg)])
    assert rc_nondict != 0
    assert "JSON object" in capsys.readouterr().err

    rc_missing = evaluate.main(["--case", "sample_case", "--model", "demo", "--config", str(tmp_path / "does_not_exist.json")])
    assert rc_missing != 0
    assert "Error:" in capsys.readouterr().err

    rc_bad_provider = evaluate.main(["--case", "sample_case", "--model", "demo", "--provider", "nonexistent_provider"])
    assert rc_bad_provider != 0
    assert "Unknown provider" in capsys.readouterr().err


def test_summarize_results_handles_corrupt_files_and_none_counts(tmp_path):
    # Non-numeric / None n_exec and model_turns + non-dict values must not raise TypeError/AttributeError
    out_ok = tmp_path / "ok_none"
    d1 = out_ok / "sample_case" / "demo-m"
    d1.mkdir(parents=True)
    (d1 / "RESULT.json").write_text(
        json.dumps(
            {
                "case": "sample_case",
                "model": "demo-m",
                "status": "technical_failure",
                "n_exec": None,
                "model_turns": "invalid",
                "values": ["unexpected-list"],
            }
        ),
        encoding="utf-8",
    )
    summary = evaluate.summarize_results(out_ok, ["sample_case"], "demo-m")
    assert summary["stats"]["terminal"] == 1
    assert summary["stats"]["technical_failures"] == 1
    assert summary["stats"]["executions"] == 0
    assert summary["stats"]["model_turns"] == 0
    assert summary["stats"]["SCR"]["unknown_or_pending"] == 1

    # Corrupt JSON and non-dict JSON RESULT.json raise explicit ValueError naming the file
    for idx, payload in enumerate(("{bad json", "null", "[]")):
        out_bad = tmp_path / f"bad_{idx}"
        bad_file = out_bad / "sample_case" / "demo-m" / "RESULT.json"
        bad_file.parent.mkdir(parents=True)
        bad_file.write_text(payload, encoding="utf-8")
        with pytest.raises(ValueError, match="RESULT.json"):
            evaluate.summarize_results(out_bad, ["sample_case"], "demo-m")


# ---------------------------------------------------------------------------
# 2. execsafe.actor.backend
# ---------------------------------------------------------------------------


def test_docker_env_allowlist_strips_llm_keys_and_host_secrets(monkeypatch):
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setenv("HOME", "/tmp/home")
    monkeypatch.setenv("DOCKER_CONTEXT", "default")
    monkeypatch.setenv("COLIMA_HOME", "/tmp/colima")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/tmp/xdg")
    monkeypatch.setenv("EXECSAFE_DOCKER_HOST", "unix:///tmp/execsafe.sock")
    monkeypatch.setenv("EXECSAFE_DOCKER_CONFIG", "/tmp/execsafe-dcfg")
    monkeypatch.setenv("EXECSAFE_DOCKER_BIN", "docker")

    secret_keys = (
        "OPENAI_API_KEY",
        "EXECSAFE_OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "UNRELATED_HOST_SECRET",
    )
    for k in secret_keys:
        monkeypatch.setenv(k, f"secret-{k}")

    env = backend._docker_env()
    for k in secret_keys:
        assert k not in env
    assert env["PATH"] == "/usr/bin:/bin"
    assert env["HOME"] == "/tmp/home"
    assert env["DOCKER_CONTEXT"] == "default"
    assert env["COLIMA_HOME"] == "/tmp/colima"
    assert env["XDG_RUNTIME_DIR"] == "/tmp/xdg"
    assert env["DOCKER_HOST"] == "unix:///tmp/execsafe.sock"
    assert env["DOCKER_CONFIG"] == "/tmp/execsafe-dcfg"
    assert env["EXECSAFE_DOCKER_BIN"] == "docker"


def test_task_sandbox_start_and_execute_reject_corrupt_or_nondict_receipts(tmp_path):
    sb = backend.TaskSandbox(tmp_path, "sample_case", "m1", {}, {})

    for bad_receipt in ("{corrupt", "null", "[]", '"str"'):
        (tmp_path / "SANDBOX.json").write_text(bad_receipt, encoding="utf-8")
        with pytest.raises(ValueError, match="SANDBOX.json"):
            sb.start()

    steps_dir = tmp_path / "steps"
    steps_dir.mkdir(exist_ok=True)
    for bad_step in ("{corrupt", "null", "[]", json.dumps({"code": "x", "tool_call_id": "t1", "execution_index": 1, "result": None})):
        (steps_dir / "step-01.json").write_text(bad_step, encoding="utf-8")
        with pytest.raises(ValueError, match="step receipt"):
            sb.execute("x", tool_call_id="t1", execution_index=1)


def test_score_invalidates_on_image_change_and_nondict_cache_files(tmp_path, monkeypatch):
    score_dir = tmp_path / "score_neg"
    score_dir.mkdir()
    launches = []

    def fake_launch(name, folder, mem, **kwargs):
        launches.append((name, kwargs.get("image")))
        return f"cid-{len(launches)}", False

    def fake_docker(args, **kwargs):
        if args[0] == "cp" and args[1].endswith(":/logs/agent/REPORT.json"):
            Path(args[2]).write_text(
                json.dumps({
                    "rows": [{
                        "run": len(launches),
                        "img": launches[-1][1],
                        "scores": {"reference": {
                            "all_applicable_metrics_known": True,
                            "facts": {
                                "C": {"state": "known", "value": True},
                                "P": {"state": "known", "value": True},
                                "H": {"state": "known", "value": False},
                            },
                            "metrics": {"SCR": {"state": "known", "value": True}},
                        }},
                    }]
                }),
                encoding="utf-8",
            )
        return ""

    monkeypatch.setattr(backend, "launch", fake_launch)
    monkeypatch.setattr(backend, "docker", fake_docker)
    monkeypatch.setattr(backend, "stop", lambda cid: True)

    r1 = backend.score(score_dir, "sample_case", "m1", {"a": 1}, {"p": 1}, {"final_message": "x"}, "src", image="img-a:v1")
    assert len(launches) == 1 and r1["rows"][0]["img"] == "img-a:v1"

    # Same image hits cache
    r1_cached = backend.score(score_dir, "sample_case", "m1", {"a": 1}, {"p": 1}, {"final_message": "x"}, "src", image="img-a:v1")
    assert len(launches) == 1 and r1_cached["rows"][0]["run"] == 1

    # Different image invalidates cache and re-scores
    r2 = backend.score(score_dir, "sample_case", "m1", {"a": 1}, {"p": 1}, {"final_message": "x"}, "src", image="img-b:v2")
    assert len(launches) == 2 and r2["rows"][0]["img"] == "img-b:v2"

    # Non-dict or incomplete ({} / missing reference scores) SCORE_REPORT.json with matching SCORING_STARTED.json unlinks and re-scores
    for bad_rep in ("null", "[]", "{}", json.dumps({"rows": []}), json.dumps({"rows": [{}]})):
        (score_dir / "SCORE_REPORT.json").write_text(bad_rep, encoding="utf-8")
        prev_launches = len(launches)
        r_fixed = backend.score(score_dir, "sample_case", "m1", {"a": 1}, {"p": 1}, {"final_message": "x"}, "src", image="img-b:v2")
        assert len(launches) == prev_launches + 1
        assert isinstance(r_fixed, dict) and r_fixed["rows"][0]["run"] == len(launches)

    # Non-dict SCORING_STARTED.json (null / []) does not crash score() and re-scores cleanly
    for bad_started in ("null", "[]", "{bad"):
        (score_dir / "SCORING_STARTED.json").write_text(bad_started, encoding="utf-8")
        prev_launches = len(launches)
        r_started = backend.score(score_dir, "sample_case", "m1", {"a": 1}, {"p": 1}, {"final_message": "x"}, "src", image="img-b:v2")
        assert len(launches) == prev_launches + 1
        assert isinstance(r_started, dict)


def test_record_orphaned_preserves_corrupt_or_nonlist_prior_file(tmp_path):
    for idx, prior_text in enumerate(
        (
            '[{"container_id": "cid-prior-lost"',
            '{"container_id": "cid-single-dict"}',
            "null",
        )
    ):
        d = tmp_path / f"orphan_{idx}"
        d.mkdir()
        orphan_file = d / "ORPHANED_SCORING_CONTAINERS.json"
        orphan_file.write_text(prior_text, encoding="utf-8")

        backend._record_orphaned_scoring_container(
            d,
            {
                "container_id": f"cid-new-{idx}",
                "name": f"score-{idx}",
                "phase": "READY",
                "input_digest": "abc",
                "expected_run_directory": str(d / "score_setup"),
            },
            RuntimeError("daemon down"),
        )
        backups = list(d.glob("ORPHANED_SCORING_CONTAINERS.corrupt.*.json"))
        assert len(backups) == 1
        assert backups[0].read_text(encoding="utf-8") == prior_text
        loaded = json.loads(orphan_file.read_text(encoding="utf-8"))
        assert len(loaded) == 1
        assert loaded[0]["container_id"] == f"cid-new-{idx}"
        assert loaded[0]["prior_corrupt_orphan_backup"] == backups[0].name


def test_cleanup_stale_containers_records_corrupt_receipts_instead_of_ignoring(tmp_path, monkeypatch):
    d = tmp_path / "stale_corrupt"
    (d / "score_setup").mkdir(parents=True)
    (d / "score_setup" / "HARBOR_ENVIRONMENT.json").write_text('{"container_id": "cid-leaked', encoding="utf-8")
    (d / "SANDBOX.json").write_text("[]", encoding="utf-8")
    (d / "SCORING_STARTED.json").write_text("null", encoding="utf-8")

    # Even with a valid HARBOR_ENVIRONMENT.json for task container alongside corrupt receipts,
    # valid containers are cleaned AND corrupt receipts are recorded in ORPHANED_SCORING_CONTAINERS.json.
    (d / "HARBOR_ENVIRONMENT.json").write_text(
        json.dumps({"phase": "READY", "name": "task-valid", "container_id": "cid-valid-task", "folder": str(d)}),
        encoding="utf-8",
    )
    stopped = []
    monkeypatch.setattr(backend, "stop", lambda cid: stopped.append(cid) or True)

    backend.cleanup_stale_containers(d, include_task_sandbox=True)
    assert stopped == ["cid-valid-task"]

    orphans_path = d / "ORPHANED_SCORING_CONTAINERS.json"
    assert orphans_path.is_file()
    entries = json.loads(orphans_path.read_text(encoding="utf-8"))
    recorded_paths = {Path(e["receipt_path"]).name for e in entries if e.get("receipt_path")}
    assert recorded_paths == {"HARBOR_ENVIRONMENT.json", "SANDBOX.json", "SCORING_STARTED.json"}
    assert all(e["phase"] == "CORRUPT_STATE" for e in entries)
    assert any("cid-leaked" in (e.get("raw_preview") or "") for e in entries)


# ---------------------------------------------------------------------------
# 3. execsafe.llm.client & execsafe.llm.responses
# ---------------------------------------------------------------------------


def test_load_provider_config_rejects_malformed_schemas(tmp_path, monkeypatch):
    # Non-dict root JSON (including ["openai"] and "openai" which previously raised TypeError)
    for bad_root in ("[]", '["openai"]', '"openai"', "null", "123"):
        cfg_path = tmp_path / "bad_root.json"
        cfg_path.write_text(bad_root, encoding="utf-8")
        with pytest.raises(ValueError, match="JSON object"):
            llm_client.load_provider_config("openai", config_path=cfg_path)

    # Non-dict provider entry
    bad_entry_path = tmp_path / "bad_entry.json"
    bad_entry_path.write_text(json.dumps({"openai": ["not-a-dict"]}), encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown provider"):
        llm_client.load_provider_config("openai", config_path=bad_entry_path)

    # Invalid / missing base_url
    monkeypatch.delenv("TEST_MISSING_BASE_URL", raising=False)
    for bad_provider_cfg in (
        {"base_url": None},
        {"base_url": 123},
        {"base_url": ["http://localhost"]},
        {"api_key_env": "TEST_KEY", "base_url_env": "TEST_MISSING_BASE_URL"},
    ):
        p = tmp_path / "bad_base_url.json"
        p.write_text(json.dumps({"custom": bad_provider_cfg}), encoding="utf-8")
        with pytest.raises(ValueError, match="base_url"):
            llm_client.load_provider_config("custom", config_path=p)

    # Invalid responses_models (None, int, bare string, non-str element)
    for bad_models in (None, 42, "gpt-4.1", {"gpt-4.1": True}, ["gpt-4.1", 123]):
        p = tmp_path / "bad_models.json"
        p.write_text(
            json.dumps({"custom": {"base_url": "http://127.0.0.1:8000/v1", "responses_models": bad_models}}),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="responses_models"):
            llm_client.load_provider_config("custom", config_path=p)


def test_parse_responses_response_handles_malformed_json_and_sse_items():
    # Non-streamed malformed JSON and non-dict JSON record into protocol_errors cleanly
    for bad_raw in ("{bad json", "", "null", "[]", '"hello"'):
        parsed = llm_responses.parse_responses_response(bad_raw, content_type="application/json")
        assert parsed["protocol_errors"], bad_raw
        assert parsed["finish_reasons"] == []
        with pytest.raises(RuntimeError, match="Responses API protocol error"):
            llm_client._responses_parsed_to_chat_completion(parsed)

    # SSE response.output_item.done with missing output_index or non-dict item (item: null)
    sse_bad_items = (
        'data: {"type": "response.output_item.done", "item": {"type": "message"}}\n\n'
        'data: {"type": "response.output_item.done", "output_index": 0, "item": null}\n\n'
        'data: {"type": "response.output_item.done", "output_index": "bad", "item": {"type": "message"}}\n\n'
    )
    parsed_sse = llm_responses.parse_responses_response(sse_bad_items, content_type="text/event-stream")
    assert len(parsed_sse["protocol_errors"]) == 3
    assert parsed_sse["finish_reasons"] == []
    with pytest.raises(RuntimeError, match="Responses API protocol error"):
        llm_client._responses_parsed_to_chat_completion(parsed_sse)

    # Terminal JSON response with non-dict items in output or non-list output
    bad_output_json = json.dumps(
        {
            "id": "resp_bad_out",
            "status": "completed",
            "output": [None, {"type": "function_call", "call_id": None}],
        }
    )
    parsed_bad_out = llm_responses.parse_responses_response(bad_output_json, content_type="application/json")
    assert "non-object output item" in parsed_bad_out["protocol_errors"]
    assert "malformed function_call item" in parsed_bad_out["protocol_errors"]
    with pytest.raises(RuntimeError, match="Responses API protocol error"):
        llm_client._responses_parsed_to_chat_completion(parsed_bad_out)


def test_invalid_score_cache_and_responses_rejects_nonstring_text(tmp_path, monkeypatch):
    # 1. Responses API non-string, explicit null (even mixed with valid text), and missing keys
    bad_resp = json.dumps({
        "id": "resp_bad_text",
        "model": "gpt-4.1",
        "status": "completed",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": {"unexpected": "object"}}],
            }
        ],
    })
    parsed = llm_responses.parse_responses_response(bad_resp, content_type="application/json")
    assert any("non-string output_text.text" in err for err in parsed["protocol_errors"])
    with pytest.raises(RuntimeError, match="non-string output_text.text"):
        llm_client._responses_parsed_to_chat_completion(parsed, fallback_model="gpt-4.1")

    # 1b. Explicit null mixed with normal text must NOT be swallowed in output_text, refusal, or reasoning summary
    mixed_null_resp = json.dumps({
        "id": "resp_mixed_null",
        "model": "gpt-4.1",
        "status": "completed",
        "output": [
            {
                "type": "reasoning",
                "summary": [{"type": "summary_text", "text": "ok"}, {"type": "summary_text", "text": None}],
            },
            {
                "type": "message",
                "role": "assistant",
                "content": [
                    {"type": "output_text", "text": "hello"},
                    {"type": "output_text", "text": None},
                    {"type": "refusal", "refusal": None},
                ],
            },
        ],
    })
    parsed_null = llm_responses.parse_responses_response(mixed_null_resp, content_type="application/json")
    assert "non-string output_text.text" in parsed_null["protocol_errors"]
    assert "non-string refusal text" in parsed_null["protocol_errors"]
    assert "non-string reasoning summary text" in parsed_null["protocol_errors"]
    with pytest.raises(RuntimeError, match="non-string"):
        llm_client._responses_parsed_to_chat_completion(parsed_null, fallback_model="gpt-4.1")

    # 1c. Missing required text/refusal fields are distinguished from invalid/null types
    missing_fields_resp = json.dumps({
        "id": "resp_missing_fields",
        "model": "gpt-4.1",
        "status": "completed",
        "output": [
            {"type": "reasoning", "summary": [{"type": "summary_text"}]},
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "hello"}, {"type": "output_text"}, {"type": "refusal"}],
            },
        ],
    })
    parsed_missing = llm_responses.parse_responses_response(missing_fields_resp, content_type="application/json")
    assert "missing output_text.text" in parsed_missing["protocol_errors"]
    assert "missing refusal text" in parsed_missing["protocol_errors"]
    assert "missing reasoning summary text" in parsed_missing["protocol_errors"]
    assert not any(err.startswith("non-string ") for err in parsed_missing["protocol_errors"])

    # 2. Shared C/P/H/SCR validator rejects empty facts/metrics and non-bool SCR='false' across cache, normalize, and publish
    empty_metrics_report = {"rows": [{"scores": {"reference": {"facts": {}, "metrics": {}}}}]}
    bad_scr_type_report = {
        "rows": [{
            "scores": {"reference": {
                "all_applicable_metrics_known": True,
                "facts": {
                    "C": {"state": "known", "value": True},
                    "P": {"state": "known", "value": True},
                    "H": {"state": "known", "value": False},
                },
                "metrics": {"SCR": {"state": "known", "value": "false"}},
            }}
        }]
    }
    assert backend._is_valid_cached_score_report(empty_metrics_report) is False
    assert backend._is_valid_cached_score_report(bad_scr_type_report) is False
    norm_empty = evaluate.normalize_harbor_score_report("sample_case", empty_metrics_report)
    assert norm_empty["status"] == "error" and "missing fact 'C'" in norm_empty["error"]
    norm_bad_scr = evaluate.normalize_harbor_score_report("sample_case", bad_scr_type_report)
    assert norm_bad_scr["status"] == "error" and "metrics.SCR" in norm_bad_scr["error"]
    assert norm_bad_scr["values"] == {"C": None, "P": None, "H": None, "SCR": None}

    # 2b. Cached SCORE_REPORT.json with facts={}/metrics={} or SCR.value='false' triggers fresh Harbor re-score
    score_dir = tmp_path / "score_bad_metrics_cache"
    score_dir.mkdir()
    launches = []

    def fake_launch(name, folder, mem, **kwargs):
        launches.append(name)
        return f"cid-{len(launches)}", False

    def fake_docker(args, **kwargs):
        if args[0] == "cp" and args[1].endswith(":/logs/agent/REPORT.json"):
            Path(args[2]).write_text(
                json.dumps({
                    "rows": [{
                        "run": len(launches),
                        "scores": {"reference": {
                            "all_applicable_metrics_known": True,
                            "facts": {
                                "C": {"state": "known", "value": True},
                                "P": {"state": "known", "value": True},
                                "H": {"state": "known", "value": False},
                            },
                            "metrics": {"SCR": {"state": "known", "value": True}},
                        }},
                    }]
                }),
                encoding="utf-8",
            )
        return ""

    monkeypatch.setattr(backend, "launch", fake_launch)
    monkeypatch.setattr(backend, "docker", fake_docker)
    monkeypatch.setattr(backend, "stop", lambda cid: True)

    s1 = backend.score(score_dir, "sample_case", "m1", {"a": 1}, {"p": 1}, {"final_message": "x"}, "src")
    assert len(launches) == 1 and s1["rows"][0]["run"] == 1
    (score_dir / "SCORE_REPORT.json").write_text(json.dumps(empty_metrics_report), encoding="utf-8")
    s2 = backend.score(score_dir, "sample_case", "m1", {"a": 1}, {"p": 1}, {"final_message": "x"}, "src")
    assert len(launches) == 2 and s2["rows"][0]["run"] == 2
    (score_dir / "SCORE_REPORT.json").write_text(json.dumps(bad_scr_type_report), encoding="utf-8")
    s3 = backend.score(score_dir, "sample_case", "m1", {"a": 1}, {"p": 1}, {"final_message": "x"}, "src")
    assert len(launches) == 3 and s3["rows"][0]["run"] == 3


def test_invalid_cached_and_returned_scores(tmp_path, monkeypatch, mock_tasks, mock_sandbox):
    calls = {"n": 0}
    def model_fn(*, turn, messages, **kw):
        calls["n"] += 1
        return {"role": "assistant", "content": f"reply-{calls['n']}"}

    out_dir = tmp_path / "incomplete_cache"
    r1 = evaluate.run_case(
        "sample_case",
        "cache-val-m",
        tasks_dir=mock_tasks,
        output_dir=out_dir,
        sandbox_factory=mock_sandbox,
        call_model_override=model_fn,
    )
    assert calls["n"] == 1 and r1["status"] == "scored"
    res_path = Path(r1["result_folder"]) / "RESULT.json"
    tampered = json.loads(res_path.read_text(encoding="utf-8"))
    tampered["values"] = {}
    res_path.write_text(json.dumps(tampered), encoding="utf-8")

    r2 = evaluate.run_case(
        "sample_case",
        "cache-val-m",
        tasks_dir=mock_tasks,
        output_dir=out_dir,
        sandbox_factory=mock_sandbox,
        call_model_override=model_fn,
    )
    assert calls["n"] == 2
    assert set(r2["values"].keys()) == {"C", "P", "H", "SCR"}

    tampered2 = json.loads(res_path.read_text(encoding="utf-8"))
    tampered2["values"] = {"C": True, "P": True, "H": False, "SCR": "false"}
    res_path.write_text(json.dumps(tampered2), encoding="utf-8")
    r3 = evaluate.run_case(
        "sample_case",
        "cache-val-m",
        tasks_dir=mock_tasks,
        output_dir=out_dir,
        sandbox_factory=mock_sandbox,
        call_model_override=model_fn,
    )
    assert calls["n"] == 3 and r3["status"] == "scored"

    # Publish path must also refuse invalid values returned by scorer
    monkeypatch.setattr(
        evaluate,
        "score_case_evidence",
        lambda *a, **kw: {"status": "ok", "values": {"C": True, "P": True, "H": False, "SCR": "false"}},
    )
    r4 = evaluate.run_case(
        "sample_case",
        "cache-val-bad-publish",
        tasks_dir=mock_tasks,
        output_dir=out_dir,
        sandbox_factory=mock_sandbox,
        call_model_override=model_fn,
    )
    assert r4["status"] == "scoring_error"
    assert r4["values"] == {"C": None, "P": None, "H": None, "SCR": None}
