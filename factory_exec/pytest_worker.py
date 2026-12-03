"""Offline pytest launcher for hash-verified universal wheels.

The caller runs this worker with -I -S in a network-disabled sandbox. Nothing
is imported from the candidate until the approved framework is loaded.
Framework results are diagnostic and cannot substitute for the external oracle.
"""
import os
import re
import stat
import sys
import tempfile
import zipfile
from pathlib import Path

MAX_FILES = 10000
MAX_BYTES = 128 * 1024 * 1024


def unpack(wheels, destination):
    paths, total = set(), 0
    for wheel in wheels:
        with zipfile.ZipFile(wheel) as archive:
            for item in archive.infolist():
                name = item.filename.rstrip("/")
                parts = name.split("/")
                mode = item.external_attr >> 16
                if (not name or any(part in ("", ".", "..") for part in parts)
                        or "\\" in name or ":" in name or item.orig_filename != item.filename
                        or name.startswith("/") or name.casefold() in paths
                        or any(part.endswith(".pth") for part in parts)
                        or stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR)
                        or item.flag_bits & 1):
                    raise ValueError("unsafe wheel entry")
                paths.add(name.casefold())
                total += item.file_size
                if len(paths) > MAX_FILES or total > MAX_BYTES:
                    raise ValueError("expanded framework exceeds limits")
                target = destination.joinpath(*parts)
                if item.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("xb") as stream, archive.open(item) as source:
                        remaining = item.file_size
                        while remaining:
                            block = source.read(min(65536, remaining))
                            if not block:
                                raise ValueError("truncated wheel entry")
                            stream.write(block)
                            remaining -= len(block)
                        if source.read(1):
                            raise ValueError("oversized wheel entry")


def main():
    args = sys.argv[1:]
    separator = args.index("--")
    wheels, pytest_args = args[:separator], args[separator + 1:]
    if len(wheels) != 5 or not all(re.fullmatch(r"[a-z][a-z0-9_]*-[0-9.]+-py3-none-any\.whl",
                                              Path(path).name) for path in wheels):
        raise ValueError("invalid framework wheel list")
    with tempfile.TemporaryDirectory() as directory:
        unpack(wheels, Path(directory))
        sys.path.insert(0, directory)
        os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
        import pytest
        if pytest.__version__ != "9.0.3":
            raise ValueError("unexpected pytest version")
        sys.path.insert(1, os.getcwd())
        return pytest.main(pytest_args)


if __name__ == "__main__":
    sys.exit(main())
