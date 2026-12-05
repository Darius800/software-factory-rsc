"""Core-pinned Node.js runtime for the TypeScript executor.

The TypeScript oracle, the isolated Vitest regression and the type check run
only on this exact Node release, never on whatever ``node`` the host provides.
The supervisor downloads the official archive, verifies its SHA-256 (the value
published in the release's SHASUMS256.txt) and the SHA-256 of the extracted
binary, and installs the binary root-owned under /opt, outside every path the
sandbox hides. Each use re-verifies the binary and its reported version.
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
MEMBER = f"node-{VERSION}-linux-x64/bin/node"
INSTALL_ROOT = Path("/opt/factory-node")
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_BINARY = 256 * 1024 * 1024


def node_path() -> Path:
    return INSTALL_ROOT / VERSION / "node"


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


def _extract_binary(archive: Path, target: Path) -> None:
    with tarfile.open(archive, "r:xz") as bundle:
        member = bundle.getmember(MEMBER)
        if not member.isreg() or member.size > MAX_BINARY:
            raise ExecError("unexpected Node archive member")
        source = bundle.extractfile(member)
        if source is None:
            raise ExecError("unexpected Node archive member")
        with open(target, "wb") as output:
            while chunk := source.read(1 << 20):
                output.write(chunk)


def ensure() -> str:
    """Return the verified pinned Node path, installing it once if absent."""
    path = node_path()
    if path.exists():
        return verify(path)
    if not sys.platform.startswith("linux"):
        raise ExecError("pinned Node runtime is available on Linux runners only")
    with tempfile.TemporaryDirectory() as directory:
        archive, binary = Path(directory) / ARCHIVE, Path(directory) / "node"
        try:
            with urllib.request.urlopen(URL, timeout=120) as response:  # noqa: S310 (fixed https URL)
                data = response.read(MAX_ARCHIVE + 1)
        except OSError as exc:
            raise ExecError("pinned Node runtime download failed") from exc
        if len(data) > MAX_ARCHIVE or hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
            raise ExecError("Node archive differs from the reviewed checksum")
        archive.write_bytes(data)
        try:
            _extract_binary(archive, binary)
        except (tarfile.TarError, KeyError, lzma.LZMAError, OSError) as exc:
            raise ExecError("Node archive cannot be extracted") from exc
        if _sha256(binary) != BINARY_SHA256:
            raise ExecError("Node binary differs from the reviewed checksum")
        result = subprocess.run(["sudo", "-n", "install", "-D", "-m", "0755", "-o", "root", "-g", "root",
                                 "--", str(binary), str(path)], capture_output=True, timeout=120)
        if result.returncode:
            raise ExecError("pinned Node runtime installation failed")
    return verify(path)


def receipt() -> dict:
    return {"node": f"{VERSION}:{BINARY_SHA256}"}


if __name__ == "__main__":  # pragma: no cover - operator helper
    print(ensure() if sys.argv[1:] == ["install"] else os.fspath(node_path()))
