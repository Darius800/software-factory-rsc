"""Core-pinned Node.js runtime for the TypeScript executor.

The TypeScript oracle, the isolated Vitest regression, the type check and the
conventional (FAST/STANDARD) Node commands run only on this exact Node release
and its bundled npm, never on whatever ``node`` the host provides. The
supervisor downloads the official archive, verifies its SHA-256 (the value
published in the release's SHASUMS256.txt), extracts it as data, verifies the
SHA-256 of the binary, and installs the distribution root-owned under /opt,
outside every path the sandbox hides. Each use re-verifies the binary and its
reported version.
"""

import hashlib
import lzma
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

from factory_exec import ExecError

VERSION = "v24.23.0"
ARCHIVE = f"node-{VERSION}-linux-x64.tar.xz"
URL = f"https://nodejs.org/dist/{VERSION}/{ARCHIVE}"
ARCHIVE_SHA256 = "2fc22187ff0f84142061112bb34fa8e1f5161172f0735b8aa98ba45917fa2369"
BINARY_SHA256 = "20cde0b1c49e2e26eb1807a4db216f18b015dd4c94e7a04fcab6b1bbaed35ec7"
PREFIX = f"node-{VERSION}-linux-x64"
INSTALL_ROOT = Path("/opt/factory-node")
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_BINARY = 256 * 1024 * 1024


def bin_dir() -> Path:
    return INSTALL_ROOT / VERSION / "bin"


def node_path() -> Path:
    return bin_dir() / "node"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify(path: Path) -> str:
    """The installed binary is the pinned one, root-owned, not writable by others."""
    try:
        info = path.lstat()
    except OSError as exc:
        raise ExecError("pinned Node runtime missing") from exc
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
            or _sha256(path) != BINARY_SHA256):
        raise ExecError("pinned Node runtime differs from the reviewed binary")
    try:
        version = subprocess.run([str(path), "--version"], capture_output=True, timeout=30,
                                 env={"PATH": "/usr/bin:/bin"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ExecError("pinned Node runtime does not start") from exc
    if version.returncode or version.stdout.strip() != VERSION.encode():
        raise ExecError("pinned Node runtime reports another version")
    return str(path)


def _extract(archive: Path, target: Path) -> Path:
    """Extract the verified archive as plain data (no absolute paths, devices or escapes)."""
    with tarfile.open(archive, "r:xz") as bundle:
        members = bundle.getmembers()
        if any(not (m.name == PREFIX or m.name.startswith(PREFIX + "/")) for m in members):
            raise ExecError("unexpected Node archive layout")
        node = bundle.getmember(f"{PREFIX}/bin/node")
        if not node.isreg() or node.size > MAX_BINARY:
            raise ExecError("unexpected Node archive member")
        bundle.extractall(target, filter="data")
    return target / PREFIX


def ensure() -> str:
    """Return the verified pinned Node path, installing it once if absent."""
    path = node_path()
    if path.exists():
        return verify(path)
    if not sys.platform.startswith("linux"):
        raise ExecError("pinned Node runtime is available on Linux runners only")
    with tempfile.TemporaryDirectory() as directory:
        archive = Path(directory) / ARCHIVE
        try:
            with urllib.request.urlopen(URL, timeout=120) as response:  # noqa: S310 (fixed https URL)
                data = response.read(MAX_ARCHIVE + 1)
        except OSError as exc:
            raise ExecError("pinned Node runtime download failed") from exc
        if len(data) > MAX_ARCHIVE or hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
            raise ExecError("Node archive differs from the reviewed checksum")
        archive.write_bytes(data)
        try:
            distribution = _extract(archive, Path(directory) / "dist")
        except (tarfile.TarError, KeyError, lzma.LZMAError, OSError) as exc:
            raise ExecError("Node archive cannot be extracted") from exc
        if _sha256(distribution / "bin" / "node") != BINARY_SHA256:
            raise ExecError("Node binary differs from the reviewed checksum")
        target = INSTALL_ROOT / VERSION
        for args in (("install", "-d", "-m", "0755", "-o", "root", "-g", "root", "--", str(INSTALL_ROOT)),
                     ("cp", "-a", "--no-dereference", str(distribution), str(target)),
                     ("chown", "-R", "-h", "root:root", str(target)),
                     ("chmod", "-R", "go-w", str(target))):
            result = subprocess.run(["sudo", "-n", *args], capture_output=True, timeout=300)
            if result.returncode:
                raise ExecError("pinned Node runtime installation failed")
    return verify(path)


def receipt() -> dict:
    return {"node": f"{VERSION}:{BINARY_SHA256}"}


if __name__ == "__main__":  # pragma: no cover - operator helper
    print(ensure() if sys.argv[1:] == ["install"] else os.fspath(node_path()))
