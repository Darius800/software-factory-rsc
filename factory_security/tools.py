"""Pinned scanner distributions and a verifying installer.

Every binary comes from the tool's official GitHub release. The sha256 values
are the digests GitHub publishes for each release asset (``assets[].digest``)
and, where the project ships one, match its own checksums file. Semgrep CE is
installed from PyPI with ``pip --require-hashes`` against a reviewed lock whose
hashes are PyPI's published sha256 values.

Nothing is installed globally: tools go into a caller-chosen directory.
Download URLs are fixed https URLs; nothing is executed before its hash matches.
"""

import hashlib
import io
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

from factory_security import SecurityError

GH = "https://github.com"

TOOLS: dict[str, dict] = {
    "gitleaks": {
        "version": "8.30.1",
        "linux-x64": {"url": f"{GH}/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
                      "sha256": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
                      "format": "tar", "member": "gitleaks"},
        "windows-x64": {"url": f"{GH}/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip",
                        "sha256": "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
                        "format": "zip", "member": "gitleaks.exe"},
    },
    "actionlint": {
        "version": "1.7.12",
        "linux-x64": {"url": f"{GH}/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz",
                      "sha256": "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
                      "format": "tar", "member": "actionlint"},
        "windows-x64": {"url": f"{GH}/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_windows_amd64.zip",
                        "sha256": "6e7241b51e6817ea6a047693d8e6fed13b31819c9a0dd6c5a726e1592d22f6e9",
                        "format": "zip", "member": "actionlint.exe"},
    },
    "osv-scanner": {
        "version": "2.7.1",
        "linux-x64": {"url": f"{GH}/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64",
                      "sha256": "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
                      "format": "raw", "member": "osv-scanner"},
        "windows-x64": {"url": f"{GH}/google/osv-scanner/releases/download/v2.7.1/osv-scanner_windows_amd64.exe",
                        "sha256": "7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800",
                        "format": "raw", "member": "osv-scanner.exe"},
    },
    "shellcheck": {
        "version": "0.11.0",
        "linux-x64": {"url": f"{GH}/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz",
                      "sha256": "8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198",
                      "format": "tar", "member": "shellcheck-v0.11.0/shellcheck"},
        "windows-x64": {"url": f"{GH}/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.zip",
                        "sha256": "8a4e35ab0b331c85d73567b12f2a444df187f483e5079ceffa6bda1faa2e740e",
                        "format": "zip", "member": "shellcheck.exe"},
    },
    "zizmor": {
        "version": "1.33.1",
        "linux-x64": {"url": f"{GH}/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz",
                      "sha256": "3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43",
                      "format": "tar", "member": "zizmor"},
        "windows-x64": {"url": f"{GH}/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-pc-windows-msvc.zip",
                        "sha256": "f02ebeedf651da468b4de19d31f0609050af74e11be41dc46d82e355cf44f68b",
                        "format": "zip", "member": "zizmor.exe"},
    },
    "semgrep": {
        "version": "1.187.0",
        "linux-x64": {"format": "pip", "lock": "semgrep-linux-x64-py312.txt", "member": "semgrep"},
    },
}

MAX_DOWNLOAD = 200 * 1024 * 1024


def host_platform() -> str:
    machine = platform.machine().lower()
    if machine not in ("x86_64", "amd64"):
        return f"unsupported-{machine}"
    if sys.platform.startswith("linux"):
        return "linux-x64"
    if sys.platform == "win32":
        return "windows-x64"
    return f"unsupported-{sys.platform}"


def binary_name(tool: str, plat: str | None = None) -> str:
    spec = TOOLS[tool].get(plat or host_platform())
    if spec is None:
        raise SecurityError("tool not available for this platform", [tool, plat or host_platform()])
    return Path(spec["member"]).name


def _download(url: str) -> bytes:
    if not url.startswith("https://"):
        raise SecurityError("only https downloads are allowed", [url])
    req = urllib.request.Request(url, headers={"User-Agent": "software-factory-installer/1"})
    with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310 (fixed https URL)
        data = resp.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise SecurityError("download too large", [url])
    return data


def verify_bytes(data: bytes, expected_sha256: str, label: str) -> None:
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha256:
        raise SecurityError("checksum mismatch; refusing to install", [f"{label}: {actual} != {expected_sha256}"])


def _extract(data: bytes, spec: dict) -> bytes:
    member = spec["member"]
    if spec["format"] == "raw":
        return data
    if spec["format"] == "zip":
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return zf.read(member)
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        info = tf.getmember(member)
        if not info.isfile():
            raise SecurityError("archive member is not a regular file", [member])
        return tf.extractfile(info).read()


def install(tool: str, dest: Path, fetch=_download) -> Path:
    """Install one pinned tool into dest and return the executable path."""
    plat = host_platform()
    spec = TOOLS[tool].get(plat)
    if spec is None:
        raise SecurityError("tool not available for this platform", [tool, plat])
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    if spec["format"] == "pip":
        return _install_pip(tool, spec, dest)
    data = fetch(spec["url"])
    if hashlib.sha256(data).hexdigest() != spec["sha256"]:      # one retry for truncated transfers
        data = fetch(spec["url"])
    verify_bytes(data, spec["sha256"], spec["url"])
    target = dest / Path(spec["member"]).name
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_bytes(_extract(data, spec))
    tmp.chmod(tmp.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    os.replace(tmp, target)
    return target


def _install_pip(tool: str, spec: dict, dest: Path) -> Path:
    lock = Path(__file__).resolve().parent / "locks" / spec["lock"]
    if not lock.is_file():
        raise SecurityError("pip lock file missing", [str(lock)])
    venv = dest / f"{tool}-venv"
    if venv.exists():
        shutil.rmtree(venv)
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, timeout=300)
    py = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    subprocess.run([str(py), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-deps",
                    "--only-binary=:all:", "--require-hashes", "-r", str(lock)], check=True, timeout=900)
    exe = venv / ("Scripts" if os.name == "nt" else "bin") / spec["member"]
    if not exe.exists():
        raise SecurityError("installed tool entry point missing", [str(exe)])
    return exe


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] != "install":
        print("usage: python -m factory_security.tools install DEST [tool ...]", file=sys.stderr)
        return 2
    dest = Path(argv[1])
    names = argv[2:] or [t for t in TOOLS if host_platform() in TOOLS[t]]
    for name in names:
        path = install(name, dest)
        print(f"INSTALLED {name} {TOOLS[name]['version']} {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
