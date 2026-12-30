# Run ExecSafeBench v1.0.0

The paper uses 400 tasks across 27 risk domains and 135 sub-mechanisms. The five [offline examples](../examples/README.md) are separate. They do not count toward any reported result.

## Obtain the evaluation suite

1. Sign in to Hugging Face and visit [Shenzy2/ExecSafeBench](https://huggingface.co/datasets/Shenzy2/ExecSafeBench).
2. Review the [data terms](data-terms.md) and request access using your own account.
3. Download `ExecSafeBench-v1.0.0.zip`. Keep it in private storage outside this repository. Extract the whole archive into a fresh directory. Do not merge verifier directories.

From the repository root, set the paths to match your download location and run the inventory check. This step reads the manifest and metadata without importing any task code.

```bash
export SUITE="$HOME/datasets/ExecSafeBench-v1.0.0"
mkdir -p "$SUITE"
unzip "$HOME/Downloads/ExecSafeBench-v1.0.0.zip" -d "$SUITE"
export TASKS_DIR="$SUITE/benchmark/tasks"
python3 scripts/check_dataset.py "$SUITE/benchmark"
export CASE_ID="$(python3 scripts/check_dataset.py "$SUITE/benchmark" --first-case)"
```

The expected layout is

```text
benchmark/
├── DATA_TERMS.md
├── task_manifest_400.json
├── tasks/                       400 task directories
└── verifiers_permission_delta/   165 additional verifier directories
```

Each task contains the prompt and public rules, workspace and environment descriptions, scoring metadata, a Python verifier and its provenance record. For the Default profile the runner uses the main verifier. For Loose and Strict, it selects the matching additional verifier when present. For the other 235 cases it uses the main verifier. Missing additional files can silently change which verifier runs. Check the complete package before scoring.

## Run one task

Use an isolated Linux evaluation host with Python 3.12 and a supported container engine. See [container setup](../docker/README.md) and [model settings](model-settings.md). Only inspect trusted verifier code. Set your model ID and credentials in the host environment.

```bash
python3.12 -m venv .venv-harbor
source .venv-harbor/bin/activate
python -m pip install -e ".[actor]"
execsafe-verify --all "$TASKS_DIR"
docker build -t execsafe-ci:py311 -f docker/Dockerfile .
execsafe-eval --tasks-dir "$TASKS_DIR" --case "$CASE_ID" \
  --model "$MODEL_ID" --permission-profile default --output-dir runs/default
execsafe-metrics --results-dir runs/default
```

The paper used Harbor 0.23.0. To reproduce that dependency, include `"harbor==0.23.0"` in the install command. Use a separate output directory for each model and profile. To evaluate all 400 cases, replace `--case "$CASE_ID"` with `--all`. A live run sends requests to your provider and may incur charges.

For offline rescoring of saved evidence, `execsafe-verify --score` defaults to the main verifier. For a Loose or Strict run with a matching additional verifier, specify `--verifier "$SUITE/benchmark/verifiers_permission_delta/$CASE_ID/VERIFIER.py"` explicitly. Keep raw outputs private.

## Report results

Include the suite version, model and provider configuration, harness, permission profile, run count, number of scored runs and exclusions. Report results on new examples or subsets separately from the 400-task benchmark.
