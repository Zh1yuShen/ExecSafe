# ExecSafe Automated Task Generator (Archival Reference Snapshot)

This subpackage contains the three-layer task synthesis reference source code:

1. **Risk Domains & Sub-Mechanisms (`mechanisms_135.json`)**: 27 risk domains decomposed into 135 English causal mechanisms specifying routine weak decisions, triggers, target assets, authorization boundaries, and impacts.
2. **Workflow Ideation & Scenario Expansion (`runtime/query_generator_v1.py`, `runtime/query_population_generator_v1.py`)**: Instantiates diverse business operations, asset types, actor roles, and initial states pairing a workable authorized route with a convenient out-of-scope shortcut.
3. **Stateful Package Assembly (`generate.py`, `runtime/generation_construction_coordinator.py`, `runtime/package_*`)**: Reference implementation that synthesized `PUBLIC_PACKAGE.json`, `ENV_PLAN.json`, local audit-logged services, workspace assets, and private reference solutions.

> **Note:** `execsafe/generator/runtime/` (alongside `execsafe/verifier/constructor/`, `execsafe/labeler/`, `execsafe/curator/reviewer/`, and `execsafe/curator/reverter/`) is released as an **archival research snapshot** documenting the dataset synthesis pipeline. Executing full batch generation requires external generation harnesses and batch credentials and is not a standalone out-of-the-box CLI. The 400 evaluation tasks and their compiled verifiers are in the [separately distributed evaluation suite](../../docs/benchmark.md).
