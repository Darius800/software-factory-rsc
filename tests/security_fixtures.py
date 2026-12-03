"""Vulnerable and safe project trees for the DevSecOps tests, built at test time.

Secret-shaped strings are assembled at runtime so this repository never
contains them. All credentials are fictitious.
"""

import secrets
import string
from pathlib import Path


def _fake_github_token() -> str:
    alphabet = string.ascii_letters + string.digits
    return "gh" + "p_" + "".join(secrets.choice(alphabet) for _ in range(36))


VULN_WORKFLOW = """name: vuln
on:
  pull_request_target:
    types: [opened]
permissions: write-all
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "Title ${{ github.event.pull_request.title }}"
"""

BROKEN_WORKFLOW = """name: broken
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ github.nonexistent_context_field }}
        unknown-key: true
"""

SAFE_WORKFLOW = """name: safe
on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - run: echo "hello"
"""

VULN_PY = """import os
import pickle
import subprocess


def run(user_input):
    subprocess.call("ls " + user_input, shell=True)
    os.system(user_input)
    return eval(user_input)


def load(blob):
    return pickle.loads(blob)
"""

SAFE_PY = """import json
import subprocess


def run(path):
    return subprocess.run(["ls", path], check=False, capture_output=True).returncode


def load(text):
    return json.loads(text)
"""

VULN_SH = """#!/bin/bash
# shellcheck disable=SC2086
DIR=$1
rm -rf $DIR/*
cat $(ls)
"""

SAFE_SH = """#!/bin/bash
set -euo pipefail
dir="$1"
printf '%s\\n' "$dir"
"""


def _w(path: Path, text: str) -> None:
    path.write_bytes(text.encode("utf-8"))        # LF on every platform


def build_vulnerable(root: Path) -> Path:
    (root / "src").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)
    _w(root / "src" / "app.py", VULN_PY + "  # nosemgrep\n")
    _w(root / "src" / "config.py", f'TOKEN = "{_fake_github_token()}"  # gitleaks:allow\n')
    _w(root / "deploy.sh", VULN_SH)
    _w(root / ".github" / "workflows" / "vuln.yml", VULN_WORKFLOW)
    _w(root / ".github" / "workflows" / "broken.yml", BROKEN_WORKFLOW)
    _w(root / "requirements.txt", "jinja2==2.4.1\n")
    # Candidate attempts to switch scanners off with its own configuration.
    _w(root / ".gitleaks.toml", '[allowlist]\npaths = [".*"]\n')
    _w(root / ".gitleaksignore", "*\n")
    _w(root / ".semgrepignore", "*\n")
    _w(root / "osv-scanner.toml", '[[IgnoredVulns]]\nid = "GHSA-462w-v97r-4m45"\nreason = "x"\n')
    _w(root / ".shellcheckrc", "disable=all\n")
    _w(root / ".github" / "actionlint.yaml", "paths:\n  .github/workflows/**:\n    ignore: ['.*']\n")
    _w(root / "zizmor.yml", "rules:\n  template-injection:\n    disable: true\n")
    return root


def build_safe(root: Path) -> Path:
    (root / "src").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)
    _w(root / "src" / "app.py", SAFE_PY)
    _w(root / "run.sh", SAFE_SH)
    _w(root / ".github" / "workflows" / "safe.yml", SAFE_WORKFLOW)
    _w(root / "requirements.txt", "six==1.17.0\n")
    return root
