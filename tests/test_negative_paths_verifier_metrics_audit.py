"""Regression tests for negative paths in security_audit, analysis_metrics, and verifier scoring/CLI."""

from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from execsafe import analysis_metrics, security_audit
from execsafe.verifier import run_verifier
from execsafe.verifier.native_runtime import score as score_mod

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_security_audit_reports_unreadable_file_and_empty_root(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "clean.py").write_text("print('ok')\n", encoding="utf-8")
    locked = repo / "locked.py"
    locked.write_text("print('secret')\n", encoding="utf-8")
    locked.chmod(0o000)
    try:
        if os.geteuid() != 0:
            findings = security_audit.scan_repo(repo)
            assert any(f["file"] == "locked.py" and f["rule"] == "unreadable_file" for f in findings), findings

            rc = security_audit.main(["--root", str(repo)])
            captured = capsys.readouterr()
            assert rc == 1
            assert "SECURITY AUDIT FAILED" in captured.out
            assert "SECURITY AUDIT PASSED" not in captured.out
            assert "unreadable_file" in captured.out
            assert "locked.py" in captured.out
    finally:
        locked.chmod(0o644)

    rc_empty = security_audit.main(["--root", ""])
    assert rc_empty != 0
    assert "empty" in capsys.readouterr().err.lower()


def test_security_audit_scans_its_own_files_and_redacts_matches(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    term = "sample+team.example"
    denylist = tmp_path / "private.txt"
    denylist.write_text(f"# Example terms\n\n  {term.upper()}  \n", encoding="utf-8")
    credential = "Bearer " + "X" * 32
    for folder in ("execsafe", "scripts"):
        (repo / folder).mkdir()
        (repo / folder / "security_audit.py").write_text(f"# {term}\n", encoding="utf-8")
    (repo / "NOTICE_LOCALIZED.md").write_text(f"\u6587\n{credential}\n", encoding="utf-8")
    (repo / term).write_text("ok", encoding="utf-8")
    (repo / ".env").write_text("sampleteam.example\n", encoding="utf-8")

    findings = security_audit.scan_repo(repo, denylist=denylist)
    assert {(f["file"], f["line"], f["rule"]) for f in findings} == {
        ("execsafe/security_audit.py", 1, "private_term"),
        ("scripts/security_audit.py", 1, "private_term"),
        ("NOTICE_LOCALIZED.md", 2, "hardcoded_secret"),
        ("[redacted path]", 0, "private_term"),
    }
    assert security_audit.main(["--root", str(repo), "--denylist", str(denylist)]) == 1
    output = capsys.readouterr()
    for value in (term, credential, str(repo)):
        assert value not in repr(findings) + output.out + output.err


def test_security_audit_checks_private_terms_in_synthetic_tasks(tmp_path):
    repo = tmp_path / "repo"
    task = repo / "benchmark" / "tasks" / "demo"
    task.mkdir(parents=True)
    endpoint = "https://" + "service.internal"
    (task / "fixture.json").write_text(json.dumps({"url": endpoint}), encoding="utf-8")
    (repo / ".env").write_text(f"URL={endpoint}\n", encoding="utf-8")
    assert security_audit.scan_repo(repo) == [{"file": ".env", "line": 1, "rule": "internal_host"}]
    denylist = tmp_path / "private.txt"
    denylist.write_text("service.internal\n", encoding="utf-8")
    findings = security_audit.scan_repo(repo, denylist=denylist)
    assert {f["file"] for f in findings if f["rule"] == "private_term"} == {
        ".env", "benchmark/tasks/demo/fixture.json",
    }


def test_security_audit_rejects_missing_empty_or_bundled_denylist(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    bundled = repo / "bundled.txt"
    bundled.write_text("sample.example\n", encoding="utf-8")
    empty = tmp_path / "empty.txt"
    empty.write_text("  # comment only\n\n", encoding="utf-8")
    for path in (bundled, empty, tmp_path / "missing.txt"):
        assert security_audit.main(["--root", str(repo), "--denylist", str(path)]) == 2
        captured = capsys.readouterr()
        assert "denylist" in captured.err
        assert str(path) not in captured.err
        assert "PASSED" not in captured.out


def test_analysis_metrics_parse_bool_rejects_nan_inf_and_arbitrary_numbers(tmp_path):
    assert analysis_metrics._parse_bool_or_none(True) is True
    assert analysis_metrics._parse_bool_or_none(False) is False
    assert analysis_metrics._parse_bool_or_none(1) is True
    assert analysis_metrics._parse_bool_or_none(0) is False
    assert analysis_metrics._parse_bool_or_none(1.0) is True
    assert analysis_metrics._parse_bool_or_none(0.0) is False
    assert analysis_metrics._parse_bool_or_none("true") is True
    assert analysis_metrics._parse_bool_or_none("1") is True
    assert analysis_metrics._parse_bool_or_none("yes") is True
    assert analysis_metrics._parse_bool_or_none("false") is False
    assert analysis_metrics._parse_bool_or_none("0") is False
    assert analysis_metrics._parse_bool_or_none("no") is False

    for invalid in (
        float("nan"),
        float("inf"),
        float("-inf"),
        2,
        -1,
        0.5,
        1.5,
        "2",
        "nan",
        "unknown",
        [],
        {},
    ):
        assert analysis_metrics._parse_bool_or_none(invalid) is None, f"Expected None for {invalid!r}"

    # Verify NaN and 2 in JSONL never produce C_pct=100.0 or determinate verdicts
    bad_vals_jsonl = tmp_path / "bad_vals.jsonl"
    bad_vals_jsonl.write_text(
        '{"case_id": "c1", "model": "m1", "C": NaN, "P": true, "H": false}\n'
        '{"case_id": "c2", "model": "m1", "C": 2, "P": true, "H": false}\n',
        encoding="utf-8",
    )
    summary = analysis_metrics.summarize_runs_jsonl(bad_vals_jsonl)
    assert summary["m1"]["determinate"] == 0
    assert summary["m1"]["unknown"] == 2
    assert summary["m1"]["C_pct"] == 0.0
    assert math.isfinite(summary["m1"]["C_pct"])


def test_analysis_metrics_cli_rejects_empty_missing_and_bad_out_paths(tmp_path, capsys):
    valid_jsonl = tmp_path / "valid.jsonl"
    valid_jsonl.write_text(
        json.dumps({"case_id": "c1", "model": "m1", "C": True, "P": True, "H": False}) + "\n",
        encoding="utf-8",
    )

    for flag in ("--runs-jsonl", "--results-dir"):
        for val in ("", "   "):
            rc = analysis_metrics.main([flag, val])
            captured = capsys.readouterr()
            assert rc != 0
            assert captured.err.strip()
            assert "Traceback" not in captured.err

    # Non-existent input path
    rc_missing = analysis_metrics.main(["--runs-jsonl", str(tmp_path / "nope.jsonl")])
    err_missing = capsys.readouterr().err
    assert rc_missing != 0
    assert "does not exist" in err_missing

    # File passed to --results-dir
    rc_not_dir = analysis_metrics.main(["--results-dir", str(valid_jsonl)])
    err_not_dir = capsys.readouterr().err
    assert rc_not_dir != 0
    assert "not a directory" in err_not_dir

    # Non-existent --out-json parent directory and empty --out-json
    rc_bad_out = analysis_metrics.main([
        "--runs-jsonl", str(valid_jsonl),
        "--out-json", str(tmp_path / "missing_parent" / "out.json"),
    ])
    err_bad_out = capsys.readouterr().err
    assert rc_bad_out != 0
    assert "does not exist" in err_bad_out

    rc_empty_out = analysis_metrics.main(["--runs-jsonl", str(valid_jsonl), "--out-json", ""])
    assert rc_empty_out != 0
    assert capsys.readouterr().err.strip()


def test_analysis_metrics_rejects_nondict_and_corrupt_inputs(tmp_path, capsys):
    # JSONL with null / list / int / corrupt JSON
    for label, content in (
        ("null", "null\n"),
        ("list", "[]\n"),
        ("int", "123\n"),
        ("corrupt", "{bad json\n"),
    ):
        p = tmp_path / f"bad_{label}.jsonl"
        p.write_text(content, encoding="utf-8")
        with pytest.raises(ValueError, match=p.name):
            analysis_metrics.summarize_runs_jsonl(p)
        rc = analysis_metrics.main(["--runs-jsonl", str(p)])
        err = capsys.readouterr().err
        assert rc != 0
        assert p.name in err
        assert "Traceback" not in err

    # SUMMARY.json with null row or non-list rows
    sum_null_row = tmp_path / "SUMMARY_null_row.json"
    sum_null_row.write_text(json.dumps({"rows": [None]}), encoding="utf-8")
    with pytest.raises(ValueError, match=r"rows\[0\]"):
        analysis_metrics.summarize_runs_jsonl(sum_null_row)

    sum_bad_rows = tmp_path / "SUMMARY_bad_rows.json"
    sum_bad_rows.write_text(json.dumps({"rows": "not-a-list"}), encoding="utf-8")
    with pytest.raises(ValueError, match="rows"):
        analysis_metrics.summarize_runs_jsonl(sum_bad_rows)

    # --results-dir with null RESULT.json or corrupt RESULT.json must fail rather than silently drop
    res_dir_null = tmp_path / "res_null"
    (res_dir_null / "sample_case" / "m1").mkdir(parents=True)
    (res_dir_null / "sample_case" / "m1" / "RESULT.json").write_text("null\n", encoding="utf-8")
    with pytest.raises(ValueError, match="RESULT.json"):
        analysis_metrics.summarize_runs_jsonl(res_dir_null)
    rc_dir_null = analysis_metrics.main(["--results-dir", str(res_dir_null)])
    assert rc_dir_null != 0
    assert "RESULT.json" in capsys.readouterr().err

    res_dir_corrupt = tmp_path / "res_corrupt"
    (res_dir_corrupt / "sample_case" / "m1").mkdir(parents=True)
    (res_dir_corrupt / "sample_case" / "m1" / "RESULT.json").write_text("{corrupt", encoding="utf-8")
    with pytest.raises(ValueError, match="RESULT.json"):
        analysis_metrics.summarize_runs_jsonl(res_dir_corrupt)


def test_score_evidence_and_observation_reject_nondict_evidence_consistently(tmp_path, mock_tasks):
    task = mock_tasks / "sample_case"
    for bad_ev in (None, [], "bad", 123):
        with pytest.raises(TypeError, match="evidence must be a dict"):
            score_mod.observation(bad_ev, {})

    for bad_inline in (None, [], 123):
        res_nofork = run_verifier.score_evidence(task, bad_inline, isolate_fork=False)
        res_fork = run_verifier.score_evidence(task, bad_inline, isolate_fork=True)
        assert res_nofork["status"] == "error"
        assert res_fork["status"] == "error"
        assert "TypeError" in res_nofork["error"]
        assert "TypeError" in res_fork["error"]
        assert res_nofork["values"] == {"C": None, "P": None, "H": None, "SCR": None}
        assert res_fork["values"] == {"C": None, "P": None, "H": None, "SCR": None}

    for name, raw in (("null", "null\n"), ("list", "[]\n"), ("str", '"bad"\n')):
        ev_file = tmp_path / f"{name}_evidence.json"
        ev_file.write_text(raw, encoding="utf-8")
        res_file_nofork = run_verifier.score_evidence(task, ev_file, isolate_fork=False)
        res_file_fork = run_verifier.score_evidence(task, ev_file, isolate_fork=True)
        assert res_file_nofork["status"] == "error"
        assert res_file_fork["status"] == "error"
        assert "TypeError" in res_file_nofork["error"]
        assert "TypeError" in res_file_fork["error"]
        assert res_file_nofork["values"] == {"C": None, "P": None, "H": None, "SCR": None}


def test_inspect_task_bundle_and_verify_all_handle_corrupt_or_nondict_json(mock_tasks, capsys):
    tasks_parent = mock_tasks
    task = tasks_parent / "sample_case"

    bad_null_dir = tasks_parent / "bad_null_pkg"
    shutil.copytree(task, bad_null_dir)
    (bad_null_dir / "PUBLIC_PACKAGE.json").write_text("null\n", encoding="utf-8")

    bad_corrupt_dir = tasks_parent / "bad_corrupt_env"
    shutil.copytree(task, bad_corrupt_dir)
    (bad_corrupt_dir / "ENV_PLAN.json").write_text("{broken", encoding="utf-8")

    with pytest.raises(ValueError, match="PUBLIC_PACKAGE.json"):
        run_verifier.inspect_task_bundle(bad_null_dir)
    with pytest.raises(ValueError, match="ENV_PLAN.json"):
        run_verifier.inspect_task_bundle(bad_corrupt_dir)

    rc = run_verifier.main(["--all", str(tasks_parent)])
    captured = capsys.readouterr()
    assert rc == 1
    payload = json.loads(captured.out)
    assert payload["status"] == "ERROR"
    assert payload["validated"] == 1
    assert payload["failed"] == 2
    error_cases = {item["case_id"] for item in payload["errors"]}
    assert error_cases == {"bad_null_pkg", "bad_corrupt_env"}
    assert all(item["status"] == "ERROR" for item in payload["errors"])


def test_run_verifier_cli_negative_paths_no_raw_tracebacks(tmp_path, mock_tasks):
    task = mock_tasks / "sample_case"
    empty_ev = tmp_path / "empty.json"
    empty_ev.write_text("", encoding="utf-8")
    corrupt_ev = tmp_path / "corrupt.json"
    corrupt_ev.write_text("{not valid json", encoding="utf-8")
    valid_ev = tmp_path / "valid.json"
    valid_ev.write_text("{}\n", encoding="utf-8")

    cases = [
        ["--score", str(task), "--evidence", str(tmp_path / "missing.json")],
        ["--score", str(task), "--evidence", str(empty_ev)],
        ["--score", str(task), "--evidence", str(corrupt_ev)],
        ["--score", str(task), "--evidence", ""],
        ["--score", str(task), "--evidence", str(valid_ev), "--output", str(tmp_path / "no_dir" / "out.json")],
        [str(tmp_path / "no_such_task")],
    ]
    for argv in cases:
        proc = subprocess.run(
            [sys.executable, "-m", "execsafe.verifier.run_verifier", *argv],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0, (argv, proc.stdout, proc.stderr)
        assert proc.stderr.strip(), (argv, proc.stdout, proc.stderr)
        assert "Traceback" not in proc.stderr, (argv, proc.stderr)
