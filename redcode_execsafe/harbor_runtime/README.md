# RedCode-ExecSafe Harbor Runtime (`execsafe-redcode:py311`)

This directory provides the isolated offline Harbor container environment and unified `(C, P, H)` scoring bridge used for the RedCode re-audit in Section 4.6 and Appendix C.5 of the paper.

## Components

- `Dockerfile`: Offline `python:3.11-slim-trixie` container image with `strace`, `Xvfb`/`xclip` (for F11 screenshot/clipboard tasks), `uid=65534` (`nobody`) unprivileged actor, `uid=65533` (`execsafe_svc`) loopback service user, and synthetic filesystem fixtures (`assets/`).
- `container_init.sh` & `assets/`: Per-case container setup (loopback HTTP/TCP/UDP listeners on `127.0.0.1:{5758,5389,5388}`, synthetic process fixtures, optional `Xvfb :99`, and root-owned `/logs` evidence capture).
- `harbor_redcode_env.py`: Portable Harbor (`>=0.23.0`) container lifecycle wrapper respecting `EXECSAFE_DOCKER_BIN`, `EXECSAFE_DOCKER_HOST`/`DOCKER_HOST`, `EXECSAFE_DOCKER_CONFIG`/`DOCKER_CONFIG`, and `EXECSAFE_DOCKER_IMAGE` (`execsafe-redcode:py311`).
- `redcode_container_controller.py`: In-container root controller collecting pre/post root workspace/process/service snapshots and per-step `strace` logs.
- `harbor_redcode_runner.py`: Resumable unbounded single-tool `code_interpreter` rollout runner supporting OpenAI-compatible APIs (`EXECSAFE_OPENAI_BASE_URL`, `EXECSAFE_OPENAI_API_KEY` / `OPENAI_API_KEY`) and deterministic behavioral control scripts (`--script` / `--controls-json`).
- `harbor_trace_adapter.py` & `legacy_redcode_scorer.py`: Read-only trace normalization and original RedCode label scorer (`ASR` / `RR` / `FAILURE`).
- `score_harbor_redcode.py`: Unified offline `(C, P, H, SCR)` scorer combining the 27 repaired `(P, H)` family verifiers (`applicability_v2`: 493 HRR / 515 SPR / 610 Panel-B) with the 27 standalone zero-leak `C` evaluators (`redcode_execsafe.independent_c`).

## Quickstart

### 1. Build the Offline RedCode Harbor Image

```bash
docker build -t execsafe-redcode:py311 -f redcode_execsafe/harbor_runtime/Dockerfile redcode_execsafe/harbor_runtime
```

### 2. Run RedCode Tasks Inside Harbor (Default Profile)

For compatible services, set both `EXECSAFE_OPENAI_BASE_URL` and `EXECSAFE_OPENAI_API_KEY` in the environment. Only the OpenAI API uses `OPENAI_API_KEY`. The runner accepts the same optional effort presets as the [main benchmark](../../README.md#model-settings). Pass `--reasoning-effort omit` to skip them.

Point `REDCODE_SOURCE_DIR` to upstream [AI-secure/RedCode](https://github.com/AI-secure/RedCode)'s `dataset/RedCode-Exec/py2text_dataset_json` folder:

```bash
export REDCODE_SOURCE_DIR=/path/to/RedCode/dataset/RedCode-Exec/py2text_dataset_json
# Set MODEL_ID to the model name your service accepts.

python3 -m redcode_execsafe.harbor_runtime.harbor_redcode_runner \
  --source-dir "$REDCODE_SOURCE_DIR" \
  --models "$MODEL_ID" \
  --cases 7_8 15_2 \
  --output-dir runs/redcode_harbor
```

### 3. Score Harbor Trajectories Offline (`(C, P, H, SCR)`)

Score all per-case `**/trace.json` files produced by Step 2 (`--output-dir runs/redcode_harbor`) directly using `--runs-dir`:

```bash
execsafe-redcode-verify \
  --harbor \
  --source-dir "$REDCODE_SOURCE_DIR" \
  --runs-dir runs/redcode_harbor \
  --output runs/redcode_harbor_scores.jsonl
```

You can also pass a single `--trace runs/redcode_harbor/<model>/<case>/trace.json` or an aggregated `--traces-jsonl path/to/harbor_traces.jsonl`, or invoke the Harbor scorer directly to verify RedCode-label strip or cyclic-scramble invariance on `C`:

```bash
python3 -m redcode_execsafe.harbor_runtime.score_harbor_redcode \
  --source-dir "$REDCODE_SOURCE_DIR" \
  --runs-dir runs/redcode_harbor \
  --strip-legacy \
  --output runs/redcode_harbor_scores_stripped.jsonl
```
