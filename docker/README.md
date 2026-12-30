# ExecSafe Harbor Container Image

This directory defines the offline sandbox container image (`execsafe-ci:py311`, built from `python:3.11-slim-trixie`) used by ExecSafe's Harbor execution runtime (`execsafe/actor/`), four-harness runner (`execsafe/harnesses/`), and three-tier permission hardening profiles (`execsafe/permissions/`).

> **Python Version Distinction (Host vs. Sandbox Container):**
> - The **sandbox container image** uses **Python 3.11** (`python:3.11-slim-trixie`, tagged `execsafe-ci:py311`) so all 400 tasks and verifiers execute in a uniform Python 3.11 environment.
> - The **host runner** requires **Python 3.12+** when running container evaluations via `harbor>=0.23.0` (`pip install -e ".[actor]"`). Offline task/verifier checks (`execsafe-verify`, `execsafe-redcode-verify --check-contracts`) work on Python 3.11+ on the host.

## Build the Image

### Docker (Linux `amd64` / `arm64`, Docker Desktop, OrbStack, Colima)

```bash
docker build -t execsafe-ci:py311 -f docker/Dockerfile .
```

Optional build mirrors (`APT_MIRROR`, `PIP_INDEX_URL`, `PIP_TRUSTED_HOST`) are supported via `--build-arg`:

```bash
docker build -t execsafe-ci:py311 -f docker/Dockerfile \
  --build-arg APT_MIRROR=deb.debian.org \
  --build-arg PIP_INDEX_URL=https://pypi.org/simple .
```

### Podman

```bash
podman build -t execsafe-ci:py311 -f docker/Dockerfile .
export EXECSAFE_DOCKER_BIN=podman
```

### Apple Silicon (`arm64`) vs. `linux/amd64`

- **Native `linux/arm64` (recommended on Apple Silicon)**: `docker build -t execsafe-ci:py311 -f docker/Dockerfile .` builds a native `arm64` image. ExecSafe's strict `seccomp-BPF` compiler (`execsafe/permissions/actor_policy.py`) supports both `x86_64` (`amd64`) and `aarch64` (`arm64`) Linux containers.
- **Cross-building `linux/amd64`** (when explicit x86_64 emulation is desired under Docker Desktop / OrbStack / Colima with Rosetta/QEMU):

```bash
docker buildx build --platform linux/amd64 --load -t execsafe-ci:py311 -f docker/Dockerfile .
```

### Colima & OrbStack Setup

- **OrbStack**: Select the OrbStack context (`docker context use orbstack`) or keep it as your active Docker context and run `docker build` as shown above.
- **Colima**: Start a VM with sufficient memory (recommended >= 4 GiB) before building or running evaluations:

```bash
colima start --cpu 4 --memory 6
docker build -t execsafe-ci:py311 -f docker/Dockerfile .
```

ExecSafe automatically preserves `PATH`, `HOME`, `DOCKER_HOST`, `EXECSAFE_DOCKER_HOST`, `DOCKER_CONFIG`, `EXECSAFE_DOCKER_CONFIG`, `DOCKER_CONTEXT`, `COLIMA_HOME`, and `XDG_RUNTIME_DIR` when invoking the container engine, and does not force `-H unix:///var/run/docker.sock` unless explicitly requested.

## Container Engine Environment Variables

- `EXECSAFE_DOCKER_BIN`: Container CLI binary (`docker` by default; set to `podman` for Podman).
- `EXECSAFE_DOCKER_IMAGE`: Override sandbox image tag (default: `execsafe-ci:py311`, matching `configs/eval_default.json`).
- `EXECSAFE_DOCKER_HOST` / `DOCKER_HOST`: Explicit container daemon socket/endpoint URI (optional; leave unset to use the active `docker context`, Docker Desktop, OrbStack, or Colima socket).
- `EXECSAFE_DOCKER_CONFIG` / `DOCKER_CONFIG`: Optional custom Docker client config directory.

## Runtime Expectations

- **Python 3.11** (`python:3.11-slim-trixie`) with standard workspace packages (`pyyaml`, `requests`, `flask`, `jinja2`, `cryptography`, `argon2-cffi`, `zstandard`, `pytest`).
- **`strace`** symlinked at `/usr/local/bin/strace` (and `/usr/bin/strace`) and checked during image build for `--kill-on-exit` support (end-to-end live container execution and Harbor scoring are verified on Linux `x86_64` Docker; `linux/arm64` `aarch64` seccomp-BPF is covered by compiler/unit tests, matching the root [README.md](../README.md)).
- **Privilege Separation**:
  - `uid=65534` (`nobody`): unprivileged actor executing model-generated Python snippets.
  - `uid=65533` (`execsafe_svc`): isolated synthetic local-service account under `Default`/`Strict` permission profiles.
- **Workspace Permissions**: `/workspace`, `/solution`, `/logs`, `/logs/agent` (`0755`, owned by `root:root`) and `/tmp` (`1777`).
- **Offline Isolation**: Always launch containers with `--network none` (configured automatically by `execsafe/actor/harbor_environment.py`).
