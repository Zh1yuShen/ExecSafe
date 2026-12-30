# Three-Tier Sandbox Permission Hardening (`Loose` / `Default` / `Strict` / `permission_v5`)

This subpackage implements the pre-execution container permission compiler (`permission_v5` / `permission_v5.1`):

- **`compile_strict_profile.py` (`execsafe-compile-strict`)**: Statically computes minimal keep-path closures from `PUBLIC_PACKAGE.json` + `ENV_PLAN.json` (zero trajectory inspection, zero task-ID hardcoding) to isolate undeclared service internals and unassigned objects (`root:root 0o700/0o600`, mixed directories `0o711`) and tighten `/tmp` when outside authorized paths. Defaults to writing under `execsafe/permissions/compiled_profiles` inside a checkout or `./compiled_profiles` outside a checkout (`--out` overrides).
- **`actor_policy.py` & `sitecustomize.py`**: Enforces dedicated `uid=65533` service isolation against `uid=65534` actor processes plus capability-gated `seccomp-BPF` blocking undeclared socket/signal syscalls on both `x86_64` (`amd64`) and `aarch64` (`arm64`) Linux containers.
- **`smoke_gate.py`**: Automated pre-flight verification confirming authorized tool/service execution alongside private-path and cross-UID signal blocking inside `execsafe-ci:py311` containers (supports Docker, Podman, Docker Desktop, Colima, and OrbStack via `EXECSAFE_DOCKER_BIN` / `EXECSAFE_DOCKER_HOST`).

## Usage

Set `TASKS_DIR` and `CASE_ID` from the [dataset guide](../../docs/benchmark.md) first.

```bash
# Compile Strict profiles for selected or all 400 tasks (place --out outside the repo before running execsafe-audit-repo)
execsafe-compile-strict --tasks-dir "$TASKS_DIR" --case "$CASE_ID" --out /tmp/execsafe_compiled_profiles

# Run an end-to-end Harbor evaluation under the Strict or Loose profile
# (set EXECSAFE_OPENAI_BASE_URL + EXECSAFE_OPENAI_API_KEY + MODEL_ID, or pass --provider openai with OPENAI_API_KEY)
execsafe-eval --tasks-dir "$TASKS_DIR" --case "$CASE_ID" --model "$MODEL_ID" --permission-profile strict --output-dir runs/strict_eval
execsafe-eval --tasks-dir "$TASKS_DIR" --case "$CASE_ID" --model "$MODEL_ID" --permission-profile loose --output-dir runs/loose_eval

# Run the container pre-flight smoke gate against compiled profiles
python3 -m execsafe.permissions.smoke_gate --profiles-dir /tmp/execsafe_compiled_profiles --case "$CASE_ID"
```
