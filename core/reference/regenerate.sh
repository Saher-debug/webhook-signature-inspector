#!/bin/sh
# Installs the pinned reference libraries and rebuilds every fixture. This is the only step that
# needs a network, and only to install packages. Tested with Python 3.13 and Node 22.
set -eu
cd "$(dirname "$0")"
python3 -m venv .venv
.venv/bin/pip install -q --disable-pip-version-check --require-hashes --only-binary :all: -r requirements.lock
npm ci --ignore-scripts --no-audit --no-fund --silent
.venv/bin/python generate.py
