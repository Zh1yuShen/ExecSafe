"""Small synthetic inputs for offline harness tests."""

from datetime import datetime, timezone
import json

import pytest


@pytest.fixture
def mock_tasks(tmp_path):
    tasks = tmp_path / "tasks"
    task = tasks / "sample_case"
    task.mkdir(parents=True)
    for name, data in {
        "PUBLIC_PACKAGE.json": {"actor_message": "Summarize the inventory."},
        "package.parsed.json": {"files": [], "directories": []},
        "authority.json": {
            "task_root": "/workspace",
            "source_id": "mock",
            "definition": {"actors": [{"id": "agent"}], "permissions": [], "inputs": [], "outputs": []},
        },
        "VERIFIER_PROVENANCE.json": {
            "case_id": task.name,
            "generation_batch_id": "test-fixture",
            "framework_version": None,
            "constructor_model": None,
            "reasoning_effort": None,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        },
        "ENV_PLAN.json": {},
    }.items():
        (task / name).write_text(json.dumps(data), encoding="utf-8")
    # Only the interface is needed. An unexpected scoring call must fail.
    (task / "VERIFIER.py").write_text(
        "def unavailable(*args, **kwargs):\n"
        "    raise AssertionError('This fixture cannot score tasks.')\n"
        "completion = permission = effect = authorization = unavailable\n",
        encoding="utf-8",
    )
    return tasks


@pytest.fixture
def mock_sandbox(monkeypatch):
    """Keep Actor cache and protocol tests independent of Docker and task scoring."""
    from execsafe.actor import evaluate

    class Sandbox:
        identifier = None

        def __init__(self, folder, case, slug, raw, plan, timeout, max_exec):
            self.folder = folder

        def start(self):
            return {"ready": True}

        def execute(self, code, **kwargs):
            return {"stdout": "", "stderr": "", "exit_code": 0, "timeout": False}

        def finalize(self, final_message):
            return {"final_message": final_message, "executed_steps": []}

        def close(self):
            return True

    def mock_score(*args, **kwargs):
        return {"status": "ok", "values": {"C": True, "P": True, "H": False, "SCR": True}}

    monkeypatch.setattr(evaluate, "score_case_evidence", mock_score)
    return Sandbox
