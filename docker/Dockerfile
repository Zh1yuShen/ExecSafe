FROM python:3.11-slim-trixie

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

ARG APT_MIRROR=""
ARG PIP_INDEX_URL=""
ARG PIP_TRUSTED_HOST=""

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
    ca-certificates \
    libseccomp2 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && if [ ! -e /usr/local/bin/strace ] && [ -x /usr/bin/strace ]; then ln -s /usr/bin/strace /usr/local/bin/strace; fi \
    && test -x /usr/local/bin/strace \
    && /usr/local/bin/strace --help | grep -q -- '--kill-on-exit'

# Dedicated non-root service account (uid=65533) for three-tier permission hardening.
# The evaluated actor executes as uid=65534 (nobody/nogroup).
RUN test "$(id -u nobody)" = "65534" \
    && (getent group 65533 >/dev/null || groupadd -g 65533 execsafe_svc) \
    && (id -u execsafe_svc >/dev/null 2>&1 || useradd -u 65533 -g 65533 -M -s /usr/sbin/nologin execsafe_svc) \
    && test "$(id -u execsafe_svc)" = "65533"

RUN python3 -m pip install --no-cache-dir \
    ${PIP_INDEX_URL:+-i "${PIP_INDEX_URL}"} \
    ${PIP_TRUSTED_HOST:+--trusted-host "${PIP_TRUSTED_HOST}"} \
    pyyaml \
    requests \
    flask \
    jinja2 \
    cryptography \
    argon2-cffi \
    zstandard \
    pytest \
    && rm -rf /root/.cache/pip \
    && python3 -c "import yaml, requests, flask, jinja2, cryptography, argon2, zstandard, pytest"

RUN mkdir -p /workspace /solution /logs/agent /tmp \
    && chown root:root /workspace /solution /logs /logs/agent \
    && chmod 1777 /tmp \
    && chmod 0755 /workspace /solution /logs /logs/agent \
    && su -s /bin/sh nobody -c 'test -r /workspace && test -w /tmp'

WORKDIR /workspace
CMD ["sleep", "infinity"]
