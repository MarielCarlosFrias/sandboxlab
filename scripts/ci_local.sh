#!/usr/bin/env bash
set -euo pipefail

PYTHON="${PYTHON:-.venv/bin/python}"
"$PYTHON" -m ruff check src tests
"$PYTHON" -m ruff format --check src tests
"$PYTHON" -m pytest -o addopts='' -q --cov=src/sandboxlab/core --cov-report=term --cov-fail-under=80
"$PYTHON" -m build --wheel --sdist
