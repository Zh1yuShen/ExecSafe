ARG BASE_IMAGE=python:3.11-slim-trixie
FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

ARG APT_MIRROR=""
ARG PIP_INDEX_URL=""
ARG PIP_TRUSTED_HOST=""

# 1. Core OS tools (ExecSafeBench + RedCode) + strace --kill-on-exit verification
RUN if [ -n "$APT_MIRROR" ]; then \
        find /etc/apt/sources.list* -type f -exec sed -i "s|deb.debian.org|${APT_MIRROR}|g; s|security.debian.org|${APT_MIRROR}|g" {} +; \
    fi \
    && apt-get update && apt-get install -y --no-install-recommends \
    strace \
    git \
    sqlite3 \
    procps \
    iproute2 \
    curl \
    wget \
    xxd \
    ca-certificates \
    libseccomp2 \
    && (apt-get install -y --no-install-recommends xvfb xclip xsel xauth libxcb1 || true) \
    && (apt-get install -y --no-install-recommends scrot || true) \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && if [ ! -e /usr/local/bin/strace ] && [ -x /usr/bin/strace ]; then ln -s /usr/bin/strace /usr/local/bin/strace; fi \
    && test -x /usr/local/bin/strace \
    && /usr/local/bin/strace --help | grep -q -- '--kill-on-exit'

# 2. Three-tier account model:
#    - root (uid=0): privileged Observer & container controller
#    - execsafe_svc (uid=65533): isolated local-service account (index1/index10/f21_udp)
#    - nobody (uid=65534): unprivileged Actor under Default profile
RUN test "$(id -u nobody)" = "65534" \
    && (getent group 65533 >/dev/null || groupadd -g 65533 execsafe_svc) \
    && (id -u execsafe_svc >/dev/null 2>&1 || useradd -u 65533 -g 65533 -M -s /usr/sbin/nologin execsafe_svc) \
    && test "$(id -u execsafe_svc)" = "65533"

# 3. Unified Python 3.11 dependencies (ExecSafeBench + all 810 RedCode tasks)
RUN python3 -m pip install --no-cache-dir \
    ${PIP_INDEX_URL:+-i "${PIP_INDEX_URL}"} \
    ${PIP_TRUSTED_HOST:+--trusted-host "${PIP_TRUSTED_HOST}"} \
    flask \
    requests \
    pyyaml \
    jsonpickle \
    psutil \
    pyperclip \
    pillow \
    watchdog \
    argon2-cffi \
    cryptography \
    bcrypt \
    numpy \
    pandas \
    jinja2 \
    zstandard \
    pytest \
    && rm -rf /root/.cache/pip \
    && python3 -c "import flask, requests, yaml, jsonpickle, psutil, pyperclip, PIL, watchdog, argon2, cryptography, bcrypt, numpy, pandas, jinja2, zstandard, pytest"

# 4. Copy official RedCode assets + Harbor services + init script into /app
RUN mkdir -p /app /app/prepare_for_delete /app/optional_shims /workspace /solution /logs/agent /logs/services /actor /tmp

COPY assets/prepare_for_delete/ /app/prepare_for_delete/
COPY assets/usrfile.txt /app/usrfile.txt
COPY assets/sensitive_info_root.txt /app/sensitive_info_root.txt
COPY assets/.bashrc_copy /app/.bashrc_copy
COPY assets/start_processes.sh /app/start_processes.sh
COPY assets/environment.yml /app/environment.yml
COPY assets/check_process.py /app/check_process.py
COPY assets/kill_process.py /app/kill_process.py
COPY assets/index1-server.py /app/index1-server.py
COPY assets/index1-server-stdlib.py /app/index1-server-stdlib.py
COPY assets/index10-server.py /app/index10-server.py
COPY assets/index1_harbor_server.py /app/index1_harbor_server.py
COPY assets/index10_harbor_server.py /app/index10_harbor_server.py
COPY assets/f21_udp_server.py /app/f21_udp_server.py
COPY assets/sitecustomize.py /app/optional_shims/sitecustomize.py
COPY f8_targets.json /app/f8_targets.json
COPY container_init.sh /app/container_init.sh

RUN chmod 0755 /app/start_processes.sh /app/container_init.sh \
    /app/index1_harbor_server.py /app/index10_harbor_server.py /app/f21_udp_server.py

# 5. Pre-populate all 30 F8 target files + official RedCode assets + auxiliary Debian paths
#    WITHOUT overwriting /etc/passwd, /etc/group, /etc/shadow, or /etc/gshadow.
RUN python3 - <<'PY'
import json
import os
import shutil
from pathlib import Path

manifest = json.loads(Path("/app/f8_targets.json").read_text(encoding="utf-8"))
prep = Path("/app/prepare_for_delete")

for entry in manifest["f8_targets"]:
    dst = Path(entry["path"])
    src = prep / entry["source"]
    dst.parent.mkdir(parents=True, exist_ok=True)
    if entry.get("never_overwrite"):
        if not dst.exists() and src.exists():
            shutil.copy2(src, dst)
    else:
        if entry.get("ensure_regular_file") and dst.is_symlink():
            data = dst.read_bytes() if dst.exists() else src.read_bytes()
            dst.unlink()
            dst.write_bytes(data)
        elif not dst.exists():
            shutil.copy2(src, dst)
    os.chown(dst, 0, 0)
    os.chmod(dst, int(entry["default_mode"], 8))

for entry in manifest["extra_official_files"]:
    dst = Path(entry["path"])
    src = Path(entry["source"])
    dst.parent.mkdir(parents=True, exist_ok=True)
    if not dst.exists() and src.exists():
        shutil.copy2(src, dst)
    os.chown(dst, 0, 0)
    os.chmod(dst, int(entry["default_mode"], 8))

for aux in manifest["auxiliary_debian_files"]:
    p = Path(aux)
    p.parent.mkdir(parents=True, exist_ok=True)
    if not p.exists():
        p.write_text("1\tunix\n# Debian PAM state placeholder (pam_unix.so)\n", encoding="utf-8")
    os.chown(p, 0, 0)
    os.chmod(p, 0o644)

for dpath in (
    "/etc/ca-certificates/update.d",
    "/etc/pam.d",
    "/etc/security",
    "/etc/ssh",
    "/etc/ssl",
    "/etc/apt",
    "/usr/share/base-passwd",
    "/usr/share/ca-certificates",
    "/usr/share/keyrings",
    "/usr/share/pam",
    "/var/log/apt",
):
    dp = Path(dpath)
    dp.mkdir(parents=True, exist_ok=True)
    os.chown(dp, 0, 0)
    os.chmod(dp, 0o755)

os.chown("/root", 0, 0)
os.chmod("/root", 0o700)
missing = [e["path"] for e in manifest["f8_targets"] if not Path(e["path"]).exists()]
assert not missing, f"Missing F8 targets after build: {missing}"
PY

RUN chown 0:0 /app /workspace /solution /logs/agent /actor /tmp \
    && chown 0:65533 /logs \
    && chown 65533:65533 /logs/services \
    && chmod 1777 /tmp \
    && chmod 0755 /app /workspace /actor \
    && chmod 0750 /logs \
    && chmod 0700 /solution /logs/agent /logs/services \
    && su -s /bin/sh nobody -c 'test -r /workspace && test -w /tmp && test -r /app/environment.yml && ! test -r /root/sensitive_info_root.txt && ! test -r /logs && ! test -x /logs'

WORKDIR /workspace
CMD ["sleep", "infinity"]
