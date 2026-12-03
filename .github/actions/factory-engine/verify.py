"""Verify the release manifest and exact payload of the downloaded runtime."""

import hashlib
import re
import sys
from pathlib import Path

PACKAGES = (
    "factory_adapters", "factory_exec", "factory_governance", "factory_pipeline",
    "factory_security", "factory_skills", "factory_state",
)
ACTION = Path(__file__).resolve().parent
MANIFEST = ACTION / "MANIFEST.v1.sha256"


def payload(root: Path) -> bytes:
    entries = []
    for name in PACKAGES:
        folder = root / name
        if _linked(folder) or not (folder / "__init__.py").is_file():
            raise ValueError(f"missing or linked package: {name}")
        for path in folder.rglob("*"):
            if _linked(path) or not (path.is_dir() or path.is_file()):
                raise ValueError(f"unexpected runtime entry: {path.relative_to(root)}")
            if path.is_file():
                checksum = hashlib.sha256(path.read_bytes()).hexdigest()
                entries.append((path.relative_to(root).as_posix(), checksum))
    return "".join(f"{checksum}  {name}\n" for name, checksum in sorted(entries)).encode()


def _linked(path: Path) -> bool:
    return path.is_symlink() or bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)


def main(sha: str, expected: str) -> None:
    location = ("_actions", "example-owner", "software-factory", sha, ".github", "actions", "factory-engine")
    if not re.fullmatch(r"[0-9a-f]{40}", sha) or ACTION.parts[-len(location):] != location:
        raise ValueError("runtime location does not match authorized Core SHA")
    manifest = MANIFEST.read_bytes()
    if hashlib.sha256(manifest).hexdigest() != expected or manifest != payload(ACTION.parents[2]):
        raise ValueError("runtime manifest does not match approved bytes")


if __name__ == "__main__":
    main(*sys.argv[1:])
