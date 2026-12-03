"""File manifest build/verify for the distributed component.

Manifest format (sha256sum compatible): "<sha256>  <relative/posix/path>" per line,
sorted by path. The manifest covers every regular file under the component root
except the manifest itself. Verification fails on hash mismatch, missing files,
unlisted files (including stray __pycache__ bytecode), symlinks, or
unsafe paths.

A manifest only proves the files match a reference. Its trust comes from the
caller pinning the manifest's own sha256 (and the action's full commit SHA).
It says nothing about the authenticity of any test result.
"""

import hashlib
import re
import sys
from pathlib import Path, PurePosixPath

MANIFEST_NAME = "MANIFEST.sha256"
_LINE = re.compile(r"^([0-9a-f]{64})  (\S+)$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
COMPONENT_SUBPATH = (".github", "actions", "factory-core")


class IntegrityError(Exception):
    pass


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _component_files(root: Path) -> list[str]:
    files = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if p.is_symlink():
            raise IntegrityError(f"symlink not allowed: {rel.as_posix()}")
        if p.is_file() and rel.as_posix() != MANIFEST_NAME:
            files.append(rel.as_posix())
    return files


def build_manifest(root: Path) -> str:
    return "".join(f"{sha256_file(root / f)}  {f}\n" for f in _component_files(root))


def _parse(text: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for n, line in enumerate(text.splitlines(), 1):
        m = _LINE.match(line)
        if not m:
            raise IntegrityError(f"malformed manifest line {n}")
        digest, rel = m.groups()
        pp = PurePosixPath(rel)
        if pp.is_absolute() or ".." in pp.parts or rel in entries:
            raise IntegrityError(f"unsafe or duplicate path at line {n}")
        entries[rel] = digest
    if not entries:
        raise IntegrityError("empty manifest")
    return entries


def verify(root: Path, expected_manifest_sha256: str) -> int:
    """Verify root against its manifest, anchored to a caller-supplied digest."""
    if not _SHA256.match(expected_manifest_sha256 or ""):
        raise IntegrityError("expected manifest sha256 must be 64 lowercase hex chars")
    manifest = root / MANIFEST_NAME
    if manifest.is_symlink() or not manifest.is_file():
        raise IntegrityError("manifest missing")
    if sha256_file(manifest) != expected_manifest_sha256:
        raise IntegrityError("manifest digest does not match trusted reference")
    entries = _parse(manifest.read_text(encoding="utf-8"))
    actual = _component_files(root)
    unlisted = sorted(set(actual) - set(entries))
    missing = sorted(set(entries) - set(actual))
    if unlisted:
        raise IntegrityError(f"unlisted files: {unlisted}")
    if missing:
        raise IntegrityError(f"missing files: {missing}")
    for rel, digest in entries.items():
        if sha256_file(root / rel) != digest:
            raise IntegrityError(f"hash mismatch: {rel}")
    return len(entries)


def verify_location(action_path: str, repository: str, sha: str) -> None:
    """Check the runner checked out this action as <repository>@<full sha>.

    The runner stores actions at .../_actions/<owner>/<repo>/<ref>/<subpath>.
    """
    if not _COMMIT_SHA.match(sha or ""):
        raise IntegrityError("authorized sha must be 40 lowercase hex chars")
    if not _REPO.match(repository or ""):
        raise IntegrityError("repository must be owner/repo")
    owner, repo = repository.split("/")
    parts = PurePosixPath((action_path or "").replace("\\", "/")).parts
    expected = ("_actions", owner, repo, sha) + COMPONENT_SUBPATH
    if tuple(parts[-len(expected):]) != expected:
        raise IntegrityError("action location does not match authorized repository@sha")


def main(argv: list[str]) -> int:
    usage = (
        "usage: integrity.py build <root> | verify <root> <manifest_sha256>"
        " | location <action_path> <owner/repo> <sha>"
    )
    try:
        if len(argv) == 2 and argv[0] == "build":
            sys.stdout.buffer.write(build_manifest(Path(argv[1])).encode("utf-8"))
            return 0
        if len(argv) == 3 and argv[0] == "verify":
            count = verify(Path(argv[1]), argv[2])
            print(f"INTEGRITY_OK files={count}")
            return 0
        if len(argv) == 4 and argv[0] == "location":
            verify_location(argv[1], argv[2], argv[3])
            print("LOCATION_OK")
            return 0
    except IntegrityError as exc:
        print(f"INTEGRITY_FAIL {exc}", file=sys.stderr)
        return 1
    print(usage, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
