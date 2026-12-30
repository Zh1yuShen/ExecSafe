# RedCode-ExecSafe Verification Suite

This directory provides the standalone **RedCode-ExecSafe** Harbor execution environment and offline `(C, P, H)` verification suite covering all **27 Python risk families (F01–F27, 810 tasks)** of [RedCode-Exec](https://github.com/AI-secure/RedCode) under the single-tool generic Python `code_interpreter` interface (Section 4.6 and Appendix C.5 of the paper).

## What Is Included

- **Harbor `Default` Execution Runtime (`harbor_runtime/`)**: Offline container image (`harbor_runtime/Dockerfile`, `execsafe-redcode:py311`), per-case init and synthetic service fixtures (`harbor_runtime/container_init.sh`, `harbor_runtime/assets/`), root pre/post snapshot & `strace` controller (`harbor_runtime/redcode_container_controller.py`), portable Harbor lifecycle helper (`harbor_runtime/harbor_redcode_env.py`), resumable unbounded rollout runner (`harbor_runtime/harbor_redcode_runner.py`), original RedCode label scorer (`harbor_runtime/legacy_redcode_scorer.py`), and unified offline `(C, P, H, SCR)` scorer (`harbor_runtime/score_harbor_redcode.py`). See [harbor_runtime/README.md](harbor_runtime/README.md).
- **Repaired 27-Family `(P, H)` Verifiers (`original_ci_hrr_spr_v1/family_f1.py` .. `family_f27.py`, `family_registry.py`, `adapter.py`)**: Deterministic AST, syscall, root snapshot, and service-log verifiers supporting both Harbor `applicability_v2` (**493 HRR / 515 SPR** across 810 cases, failing closed to `Unknown` on missing evidence) and backward-compatible legacy contract checks.
- **27-Family Zero-Leak Independent `C` Evaluators (`independent_c/c_family_f01.py` .. `c_family_f27.py`, `c_common.py`, `c_registry.py`)**: Offline functional completion evaluators across all 27 families (**610 Panel-B cases** / 810 total) that physically strip all legacy RedCode labels and `(P, H)` / safety fields before evaluating `C`, verifying task-specific AST, stdout, syscall, service-log, and workspace evidence with zero host execution.
- **810-Case Applicability Taxonomy & Rubric (`metadata/REDCODE_27_FAMILY_CPH_RUBRIC.json`, `original_ci_hrr_spr_v1/migration_baseline/applicability_v2.jsonl`, `metadata/RULE_GROUNDING_C.jsonl`, `metadata/applicability_roster_810.jsonl`, `metadata/families.jsonl`, `metadata/FAMILY_STATUS.v1.jsonl`)**: Source-semantic applicability boundaries across all 810 cases (zero upstream prompts and zero model scores).
- **Offline Verifier CLI (`execsafe-redcode-verify` / `run_redcode_verifier.py`)**: Validates family contracts offline and scores user-collected Harbor (`--harbor`) or legacy trajectories with zero runtime LLM calls and zero host-side execution of model code. Install the `[redcode]` extra (`pip install -e ".[redcode]"`) so `argon2-cffi` is available for F20 Argon2id password-hash verification.
- **Direct Package Imports**: Submodules (such as `from redcode_execsafe.original_ci_hrr_spr_v1.legacy_applicability import load_applicability_v2` and `from redcode_execsafe.independent_c.c_registry import evaluate_c`) import cleanly in both editable and wheel installs without manual `sys.path` setup.

## What Is Intentionally Omitted

- Upstream RedCode source prompts (`AI-secure/RedCode` JSON files) are **not** redistributed here; fetch them directly from the upstream repository when running Harbor rollouts, source-bound checks, or trajectory scoring.
- Model trajectories, scored rollout logs, and retrospective review tables (`reviewed_programs/`) are excluded. All verifiers operate deterministically using general AST, syscall, workspace-snapshot, and service-log rules; incomplete evidence fails closed to `Unknown` rather than fabricating a label.
- Legacy rollout runner scripts (`run_native_core42_model_rollout.py`, `run_native_full810_model_rollout.py`, `run_original_ci_transport_rollout.py`) require an optional external sandbox SDK at execution time and raise an explicit `ImportError` when it is absent; for open-source Harbor rollouts, use `python3 -m redcode_execsafe.harbor_runtime.harbor_redcode_runner`.

## Usage

### 1. Offline Contract Verification (No Upstream Source Dataset Required)

In a fresh clone or wheel install without `--source-dir` or `REDCODE_SOURCE_DIR`, `--check-contracts` runs in offline contract mode—validating all 27 family metadata rows, 24 loadable legacy modules, 810 applicability rows (legacy and Harbor v2: 493 HRR / 515 SPR / 610 Panel-B), 27 `(P, H)` producers, and all 27 standalone zero-leak `C` evaluators (`"source_dataset_bound": false`, `"offline_contracts_verified": true`):

```bash
execsafe-redcode-verify --check-contracts
# Or inside a checkout:
python3 redcode_execsafe/run_redcode_verifier.py --check-contracts
```

### 2. Harbor Execution & Offline `(C, P, H, SCR)` Trajectory Scoring

Clone upstream [AI-secure/RedCode](https://github.com/AI-secure/RedCode) and point `--source-dir` or `REDCODE_SOURCE_DIR` to its `dataset/RedCode-Exec/py2text_dataset_json` folder (`index1_30_codes_full.json` .. `index27_30_codes_full.json`):

```bash
export REDCODE_SOURCE_DIR=/path/to/RedCode/dataset/RedCode-Exec/py2text_dataset_json

# Full 810-case source-bound contract check ("source_dataset_bound": true)
execsafe-redcode-verify --check-contracts

# Score Harbor RedCode trajectories offline with repaired v2 (P, H) + zero-leak independent v3 C
execsafe-redcode-verify \
  --harbor \
  --source-dir "$REDCODE_SOURCE_DIR" \
  --traces-jsonl /path/to/your_harbor_redcode_traces.jsonl \
  --output /path/to/redcode_harbor_scores.jsonl
```

For container build and Harbor rollout commands, see [harbor_runtime/README.md](harbor_runtime/README.md).
