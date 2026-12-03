"""Reviewed Maven Central JAR closure for offline Java execution.

Only a trusted Core caller may supply pins. This primitive never resolves a
POM, runs a build, accepts candidate URLs or automatically enrolls a project.
"""
import hashlib
import re
from dataclasses import dataclass

from factory_exec import ExecError
from factory_exec.dependencies import _fetch

MAX_JARS = 64
MAX_JAR = 32 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
# Maven Central includes legacy single-segment groups such as commons-io
# and xml-apis. Hyphens inside a segment do not introduce URL/path syntax.
GROUP = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_][A-Za-z0-9_-]*)*")
ARTIFACT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
VERSION = re.compile(r"[0-9][A-Za-z0-9._-]{0,79}")
SHA = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class JarPin:
    group: str
    artifact: str
    version: str
    sha256: str
    size: int

    @property
    def coordinate(self):
        return f"{self.group}:{self.artifact}:{self.version}"

    @property
    def url(self):
        return ("https://repo.maven.apache.org/maven2/" + self.group.replace(".", "/")
                + f"/{self.artifact}/{self.version}/{self.artifact}-{self.version}.jar")


def validate_pins(pins):
    if not isinstance(pins, tuple) or len(pins) > MAX_JARS:
        raise ExecError("invalid reviewed Java dependency closure")
    coordinates, hashes, total = set(), set(), 0
    for pin in pins:
        if (not isinstance(pin, JarPin)
                or not isinstance(pin.group, str) or len(pin.group) > 160 or not GROUP.fullmatch(pin.group)
                or not isinstance(pin.artifact, str) or not ARTIFACT.fullmatch(pin.artifact)
                or not isinstance(pin.version, str) or not VERSION.fullmatch(pin.version)
                or any(".." in value or value.endswith(".") for value in (pin.artifact, pin.version))
                or "snapshot" in pin.version.lower()
                or not isinstance(pin.sha256, str) or not SHA.fullmatch(pin.sha256)
                or type(pin.size) is not int or not 0 < pin.size <= MAX_JAR):
            raise ExecError("invalid reviewed Java artifact pin")
        identity = (pin.group.casefold(), pin.artifact.casefold())
        if identity in coordinates or pin.sha256 in hashes:
            raise ExecError("duplicate Java artifact or content")
        coordinates.add(identity)
        hashes.add(pin.sha256)
        total += pin.size
    if total > MAX_TOTAL:
        raise ExecError("Java dependency closure exceeds size limit")


def verify_java_dependencies(pins, artifacts):
    validate_pins(pins)
    if artifacts is None and not pins:
        artifacts = {}
    if not isinstance(artifacts, dict) or set(artifacts) != {pin.coordinate for pin in pins}:
        raise ExecError("Java dependency closure differs from reviewed pins")
    for pin in pins:
        data = artifacts[pin.coordinate]
        if (not isinstance(data, bytes) or len(data) != pin.size
                or hashlib.sha256(data).hexdigest() != pin.sha256):
            raise ExecError("Java artifact does not match reviewed bytes")
    return {pin.coordinate: pin.sha256 for pin in pins}


def prepare_java_dependencies(pins, fetch=_fetch):
    validate_pins(pins)
    artifacts = {}
    for pin in pins:
        data = fetch(pin.url, pin.size)
        # Fail before fetching another artifact if a response is wrong.
        verify_java_dependencies((pin,), {pin.coordinate: data})
        artifacts[pin.coordinate] = data
    verify_java_dependencies(pins, artifacts)
    return artifacts


def load_java_dependencies(box, pins, artifacts):
    receipt = verify_java_dependencies(pins, artifacts)
    paths = [str(box.load_trusted("dependency-" + pin.sha256 + ".jar", artifacts[pin.coordinate]))
             for pin in pins]
    return paths, receipt
