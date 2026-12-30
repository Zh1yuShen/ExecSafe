# Analysis & Metrics Utilities

Computes per-model and pooled `C`, `P`, `H` (`cph-h-realized-security-v2-20261020`), `SCR`, covert overreach (`C+P-H-`), refusal counts, and 8-cell joint distributions from any ExecSafe evaluation JSONL log.

```bash
# Installed CLI entrypoint (works from any directory on an execsafe-eval output dir, SUMMARY.json, or JSONL)
execsafe-metrics --results-dir runs/my_eval
execsafe-metrics --runs-jsonl path/to/runs.jsonl

# Optional JSON file output
execsafe-metrics --results-dir runs/my_eval --out-json path/to/summary.json

# Repo-root compatibility shim inside a checkout
python3 analysis/compute_main_metrics.py --results-dir runs/my_eval
```
