# syntax=docker/dockerfile:1
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
# `docker build --target test` runs the suite in this image.
# The demo image below does not run it.
# iya-pep is the optional pep extra, installed in both images from the one
# commit requirements-pep.txt pins (never a branch). git is how pip fetches
# it; a failed fetch is not retried and fails the build, because the PEP
# tests need the package and a suite that skips them is not a pass.
FROM python:3.11-slim AS test
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY pyproject.toml README.md LICENSE VERSION requirements-pep.txt ./
COPY src src
COPY tests tests
COPY scripts scripts
COPY demo demo
RUN pip install --no-cache-dir -r requirements-pep.txt ".[dev,pep]" \
 && pytest

FROM python:3.11-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY pyproject.toml README.md LICENSE requirements-pep.txt ./
COPY src src
RUN pip install --no-cache-dir -r requirements-pep.txt ".[pep]"

FROM python:3.11-slim
WORKDIR /app
COPY --from=build /usr/local /usr/local
COPY pyproject.toml README.md LICENSE requirements-pep.txt ./
COPY src src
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
