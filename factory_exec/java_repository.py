"""Exact Maven-layout repository acquisition and restoration.

Core-reviewed bytes only. No dependency resolution, POM parsing, execution,
arbitrary URLs, mutable metadata or candidate-controlled cache paths.
The caller supplies a fresh private supervisor directory; the resulting tree
is data for a subsequent offline build sandbox, never a host-side build.
"""
import hashlib
import stat
from dataclasses import dataclass
from pathlib import Path

from factory_exec import ExecError
from factory_exec.dependencies import _fetch
from factory_exec.java_dependencies import JarPin, validate_pins

MAX_ENTRIES = 512
MAX_TOTAL = 256 * 1024 * 1024
METADATA_LIMIT = 2 * 1024 * 1024
ORIGIN = "https://repo.maven.apache.org/maven2/"


@dataclass(frozen=True)
class RepositoryPin:
    group: str
    artifact: str
    version: str
    kind: str
    sha256: str
    size: int

    @property
    def path(self):
        return (f"{self.group.replace('.', '/')}/{self.artifact}/{self.version}/"
                f"{self.artifact}-{self.version}.{self.kind}")


def validate_repository_pins(pins):
    if not isinstance(pins, tuple) or not 0 < len(pins) <= MAX_ENTRIES:
        raise ExecError("invalid reviewed Java repository inventory")
    paths, components, total = set(), {}, 0
    for pin in pins:
        if not isinstance(pin, RepositoryPin) or pin.kind not in ("jar", "pom", "module"):
            raise ExecError("invalid reviewed repository artifact type")
        validate_pins((JarPin(pin.group, pin.artifact, pin.version, pin.sha256, pin.size),))
        if pin.kind != "jar" and pin.size > METADATA_LIMIT:
            raise ExecError("reviewed repository metadata too large")
        path = pin.path.casefold()
        if path in paths:
            raise ExecError("duplicate or case-colliding repository artifact")
        paths.add(path)
        identity = (pin.group.casefold(), pin.artifact.casefold(), pin.version.casefold())
        component = (pin.group, pin.artifact, pin.version)
        previous = components.setdefault(identity, component)
        if previous != component:
            raise ExecError("case-colliding repository coordinates")
        total += pin.size
    if total > MAX_TOTAL:
        raise ExecError("reviewed Java repository exceeds size limit")
    # Every binary or Gradle module descriptor must have its reviewed POM.
    # Parent/BOM POM-only coordinates are allowed; completeness of a build
    # dependency graph is checked by the subsequent offline native runner.
    for pin in pins:
        if pin.kind != "pom":
            pom = RepositoryPin(pin.group, pin.artifact, pin.version, "pom", pin.sha256, pin.size)
            if pom.path.casefold() not in paths:
                raise ExecError("reviewed repository binary lacks its POM")


def verify_repository(pins, artifacts):
    validate_repository_pins(pins)
    if not isinstance(artifacts, dict) or set(artifacts) != {pin.path for pin in pins}:
        raise ExecError("reviewed Java repository inventory mismatch")
    for pin in pins:
        data = artifacts[pin.path]
        if (not isinstance(data, bytes) or len(data) != pin.size
                or hashlib.sha256(data).hexdigest() != pin.sha256):
            raise ExecError("reviewed repository byte identity mismatch")
    return {pin.path: pin.sha256 for pin in pins}


def prepare_repository(pins, fetch=_fetch):
    validate_repository_pins(pins)
    artifacts = {}
    for pin in pins:
        data = fetch(ORIGIN + pin.path, pin.size)
        if (not isinstance(data, bytes) or len(data) != pin.size
                or hashlib.sha256(data).hexdigest() != pin.sha256):
            raise ExecError("reviewed repository acquisition mismatch")
        artifacts[pin.path] = data
    verify_repository(pins, artifacts)
    return artifacts


def restore_repository(destination, pins, artifacts):
    """Materialize exact reviewed bytes in a fresh trusted temporary directory."""
    receipt = verify_repository(pins, artifacts)
    root = Path(destination)
    # A pre-existing directory (including a symlink) is never reused.
    root.mkdir(mode=0o700, exist_ok=False)
    for pin in pins:
        path = root / pin.path
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(artifacts[pin.path])
    if verify_restored_repository(root, pins) != receipt:
        raise ExecError("restored repository receipt mismatch")
    return receipt


def verify_restored_repository(destination, pins):
    """Reject unexpected entries, links, hard links, or changed artifact bytes."""
    validate_repository_pins(pins)
    root = Path(destination)
    if root.is_symlink() or not root.is_dir():
        raise ExecError("reviewed repository root unavailable")
    expected = {pin.path: pin for pin in pins}
    directories = {parent.as_posix() for name in expected for parent in Path(name).parents
                   if parent != Path(".")}
    seen = set()
    receipt = {}
    for path in root.rglob("*"):
        name = path.relative_to(root).as_posix()
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode) and name in directories:
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or name not in expected
                or info.st_size != expected[name].size):
            raise ExecError("unexpected repository entry")
        with path.open("rb") as stream:
            data = stream.read(expected[name].size + 1)
        if len(data) != expected[name].size or hashlib.sha256(data).hexdigest() != expected[name].sha256:
            raise ExecError("restored repository byte identity mismatch")
        seen.add(name)
        receipt[name] = expected[name].sha256
    if seen != set(expected):
        raise ExecError("restored repository incomplete")
    return receipt
