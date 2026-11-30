# syntax=docker/dockerfile:1
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
# `docker build --target test` runs the suite in this image.
# The demo image below does not run it.
# iya-pep is not on PyPI. One fetch of its develop branch; a failed clone is not retried.
FROM python:3.11-slim AS pep-src
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && git init /opt/iya-pep \
 && git -C /opt/iya-pep remote add origin https://github.com/rcbj/iya-pep-python.git \
 && GIT_TERMINAL_PROMPT=0 git -C /opt/iya-pep fetch --depth 1 origin develop \
 && git -C /opt/iya-pep checkout FETCH_HEAD

FROM python:3.11-slim AS test
WORKDIR /src
COPY --from=pep-src /opt/iya-pep /opt/iya-pep
COPY pyproject.toml README.md LICENSE VERSION ./
COPY src src
COPY tests tests
COPY scripts scripts
COPY demo demo
RUN pip install --no-cache-dir /opt/iya-pep \
 && pip install --no-cache-dir ".[dev]" \
 && pytest

FROM python:3.11-slim
WORKDIR /app
COPY --from=pep-src /opt/iya-pep /opt/iya-pep
COPY pyproject.toml README.md LICENSE ./
COPY src src
RUN pip install --no-cache-dir /opt/iya-pep && pip install --no-cache-dir . \
 && rm -rf /opt/iya-pep
COPY scripts scripts
# The demo, and with it idpCa's file: demo/generated/idp-ca.pem, the iya-sts
# listener CA trust chain scripts/configure_iya_sts.py saved. The image trusts
# that iya-sts with no bind mount and no fetch. Rebuild after running the
# install script against a different iya-sts.
# .dockerignore admits that one file from demo/generated (never the SP key,
# certificate, metadata, the PEP key or the Shared Signals client key). A COPY
# of the demo DIRECTORY succeeds with or without it, so a fresh clone and CI
# still build; naming the file, or a glob that matches nothing, fails the
# build in both builders.
COPY demo demo
ENV PORT=3000
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz'%os.environ['PORT']).read()"
CMD ["python", "demo/app.py"]
