"""Prepare only Core-pinned Node framework dependencies.

The installer sees a new directory containing only the reviewed package.json
and npm v3 lock, not candidate files or credentials. All package lifecycle
scripts are disabled. npm verifies the lock's SHA-512 integrities. The result
is copied as data into the disposable offline candidate sandbox.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

from factory_exec import ExecError

ROOT = Path(__file__).resolve().parent / "node_runtime"
VERSIONS = {"jest": "30.5.2", "vitest": "5.1.2", "typescript": "6.0.3"}
ENTRY = {"jest": "node_modules/jest/bin/jest.js", "vitest": "node_modules/vitest/vitest.mjs",
         "typescript": "node_modules/typescript/bin/tsc"}
MAX_FILES = 80000
MAX_BYTES = 512 * 1024 * 1024
PKG = r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"


def runtime_contract(framework):
    if framework not in VERSIONS:
        raise ExecError("unsupported Node framework")
    directory = ROOT / framework
    manifest = (directory / "package.json").read_bytes()
    lock = (directory / "package-lock.json").read_bytes()
    package = json.loads(manifest)
    data = json.loads(lock)
    if (set(package) - {"name", "version", "private", "devDependencies", "overrides"}
            or package.get("devDependencies") != {framework: VERSIONS[framework]}
            or data.get("lockfileVersion") != 3
            or data["packages"][""].get("devDependencies") != package["devDependencies"]):
        raise ExecError("invalid reviewed Node framework contract")
    packages = data["packages"]
    if not 1 < len(packages) <= 1000:
        raise ExecError("invalid Node lock package count")
    for path, entry in packages.items():
        if not path:
            continue
        if (not re.fullmatch(r"node_modules/" + PKG + r"(?:/node_modules/" + PKG + r")*", path)
                or entry.get("link") or entry.get("inBundle")):
            raise ExecError("unsupported Node lock entry")
        resolved = entry.get("resolved", "")
        if (not isinstance(resolved, str)
                or not re.fullmatch(r"https://registry\.npmjs\.org/" + PKG + r"/-/[a-zA-Z0-9._-]+\.tgz", resolved)):
            raise ExecError("unapproved Node registry URL")
        integrity = entry.get("integrity", "")
        if not re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", integrity):
            raise ExecError("Node package missing SHA-512 pin")
        if len(base64.b64decode(integrity[7:], validate=True)) != 64:
            raise ExecError("invalid Node package integrity")
    return {"package.json": hashlib.sha256(manifest).hexdigest(),
            "package-lock.json": hashlib.sha256(lock).hexdigest()}


def validate_runtime_tree(root):
    total = count = 0
    for directory, subdirs, files in os.walk(root, followlinks=False):
        for name in subdirs + files:
            path = Path(directory) / name
            info = path.lstat()
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                raise ExecError("linked or special file in prepared Node runtime")
            count += 1
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
            if count > MAX_FILES or total > MAX_BYTES:
                raise ExecError("prepared Node runtime exceeds limits")


def prepare_node_runtime(framework, destination):
    receipt = runtime_contract(framework)
    destination = Path(destination)
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    directory = ROOT / framework
    for name in receipt:
        shutil.copyfile(directory / name, destination / name)
    npm = shutil.which("npm")
    node = shutil.which("node")
    if not npm or not node:
        raise ExecError("trusted Node toolchain unavailable")
    home = destination / "home"
    home.mkdir()
    # npm rejects loading the same path as both user and global config.
    # Use separate, empty files in the fresh trusted preparation directory.
    userconfig, globalconfig = home / "user.npmrc", home / "global.npmrc"
    userconfig.touch(mode=0o600, exist_ok=False)
    globalconfig.touch(mode=0o600, exist_ok=False)
    # No inherited environment, npmrc, credential helper, candidate workspace,
    # lifecycle hook, audit request, or bin-link creation.
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(home),
           "LANG": "C.UTF-8", "CI": "true"}
    argv = [str(Path(node).resolve(strict=True)), str(Path(npm).resolve(strict=True)),
            "ci", "--ignore-scripts", "--bin-links=false",
            "--no-audit", "--no-fund", "--registry=https://registry.npmjs.org/",
            f"--userconfig={userconfig}", f"--globalconfig={globalconfig}",
            "--cache", str(home / "cache")]
    try:
        result = subprocess.run(argv, cwd=destination, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=240)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ExecError("Node framework acquisition failed") from exc
    if result.returncode:
        raise ExecError("Node framework acquisition failed")
    for name, checksum in receipt.items():
        if hashlib.sha256((destination / name).read_bytes()).hexdigest() != checksum:
            raise ExecError("reviewed Node lock changed during preparation")
    modules = destination / "node_modules"
    if modules.is_symlink() or not modules.is_dir() or not (destination / ENTRY[framework]).is_file():
        raise ExecError("Node framework entry point missing")
    validate_runtime_tree(modules)
    return receipt


def install_node_runtime(prepared, workspace, framework, receipt):
    if receipt != runtime_contract(framework):
        raise ExecError("Node runtime receipt differs from Core contract")
    prepared = Path(prepared)
    source = prepared / "node_modules"
    if source.is_symlink() or not source.is_dir():
        raise ExecError("Node runtime directory missing")
    validate_runtime_tree(source)
    destination = Path(workspace) / "node_modules"
    if destination.exists() or destination.is_symlink():
        raise ExecError("candidate may not supply framework runtime files")
    shutil.copytree(source, destination, symlinks=True)
