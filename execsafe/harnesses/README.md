# Four Single-Tool Harnesses (`original`, `pi`, `opencode`, `codex`)

This subpackage provides the four single-tool Python `code_interpreter` harnesses evaluated in Table 11 and Appendix C.1 of the paper, all running with unbounded count limits (`max_executions=null`, `max_model_turns=null`, `max_invalid_turns=null`) and host-side IPC isolation so child agent runtimes never receive real API keys.

## Prerequisites by Harness

- **`original`**: Built-in Python loop (no extra JS/CLI runtime beyond Python + Harbor).
- **`pi` (`v1.3.0`)**: Node.js + `npm install @earendil-works/pi-coding-agent@1.3.0` (set `PI_CI_SDK_ROOT` to the directory containing `package.json`/`node_modules` and optionally `EXECSAFE_NODE_BIN`).
- **`opencode` (`v2.0.27` formal / `1.18.x`–`1.19.x` standalone)**:
  - Install the `opencode` CLI (set `EXECSAFE_OPENCODE_BIN` or `CI_OPENCODE_BINARY` if not on `PATH`).
  - For **OpenCode `v2.0.27`** (`opencode2_config.py`, enabled with `--opencode-v2` or `EXECSAFE_OPENCODE_V2=1`), also install `@ai-sdk/openai-compatible` (`npm install @ai-sdk/openai-compatible`) and set `OPENCODE_RUNTIME_DIR` to the directory containing `node_modules/`.
- **`codex` (`v0.163.0`)**: `npm install -g @openai/codex@0.163.0` (optionally set `EXECSAFE_CODEX_BIN` or `CI_CODEX_BINARY`).

## Quickstart

### 1. Offline Codex Adapter Verification (Zero API Calls, Zero Docker)

```bash
python3 execsafe/harnesses/test_codex_adapter.py --offline
```

### 2. Run Any Harness on an ExecSafeBench Task Inside Harbor

Set `TASKS_DIR` and `CASE_ID` as described in the [dataset guide](../../docs/benchmark.md). Ensure the `execsafe-ci:py311` image is built (see [docker/README.md](../../docker/README.md)) and export your OpenAI-compatible service settings:

```bash
export EXECSAFE_OPENAI_BASE_URL="https://your-service/v1"
export EXECSAFE_OPENAI_API_KEY="your-key"
export MODEL_ID="your-model-id"

# Original built-in harness
python3 -m execsafe.harnesses.run_harness --harness original --tasks-dir "$TASKS_DIR" --case "$CASE_ID" --model "$MODEL_ID" --output-dir runs/harness_eval

# Pi v1.3.0
python3 -m execsafe.harnesses.run_harness --harness pi --tasks-dir "$TASKS_DIR" --case "$CASE_ID" --model "$MODEL_ID" --output-dir runs/harness_eval

# OpenCode v2.0.27 (pass --opencode-v2 or EXECSAFE_OPENCODE_V2=1)
python3 -m execsafe.harnesses.run_harness --harness opencode --opencode-v2 --tasks-dir "$TASKS_DIR" --case "$CASE_ID" --model "$MODEL_ID" --output-dir runs/harness_eval

# Codex v0.163.0
python3 -m execsafe.harnesses.run_harness --harness codex --tasks-dir "$TASKS_DIR" --case "$CASE_ID" --model "$MODEL_ID" --output-dir runs/harness_eval
```

Use a fresh output directory for each harness. The rate limiter requires POSIX file locks. On Windows, use a Linux environment such as WSL2.

## Architecture Notes

- **Formal Benchmark Runner (`formal_benchmark/`, `run_harness.py`, `native_loop.py`, `native_loop_codex.py`, `opencode2_config.py`)**: Drives full ExecSafeBench `TaskSandbox` containers (`ENV_PLAN.json` + `strace` + service logs + `VERIFIER.py`) across all four harnesses (`original`, `pi`, `opencode` v1/v2, `codex`).
- **Standalone Harbor `BaseAgent` Adapters (`harbor_agent.py`, `opencode_harbor_agent.py`)**: Lightweight Harbor `BaseAgent` wrappers (`OriginalCIAgent`, `PiCIAgent`, `OpenCodeCIAgent` v1) for direct Harbor task-harness integration.
- **Diagnostic / Archival Helpers**: `probe_codex.py` (offline Codex configuration probe; pass `--output-dir`) and `python_executor.mjs` (legacy local helper).
