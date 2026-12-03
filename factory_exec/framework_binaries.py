"""Fixed public framework binary acquisition.

No candidate-controlled URL, environment, package script or executable is
used in acquisition. Only exact Core-reviewed version, length and SHA-256
are accepted. Artifact bytes are not executed on the supervisor.
"""
import hashlib
import re

from factory_exec import ExecError
from factory_exec.dependencies import _fetch

PHPUNIT_NAME = "phpunit-11.5.57.phar"
PHPUNIT_URL = "https://phar.phpunit.de/" + PHPUNIT_NAME
# Independent distribution checksum: freebsd/freebsd-ports,
# devel/phpunit11/distinfo blob e00d72cde26575f24275215f772df21415ab1f05.
PHPUNIT_SHA256 = "c704fdd37c6c6ab7adb386f31b4e186cd51156801fa9028b5ea8099a2cd7f106"
PHPUNIT_SIZE = 5779999

JUNIT_NAME = "junit-platform-console-standalone-1.13.4.jar"
JUNIT_URL = ("https://repo.maven.apache.org/maven2/org/junit/platform/"
             "junit-platform-console-standalone/1.13.4/" + JUNIT_NAME)
# Publisher SHA-256 and an actual download matched in Core CI before pinning.
JUNIT_SHA256 = "3fdfc37e29744a9a67dd5365e81467e26fbde0b7aa204e6f8bbe79eeaa7ae892"
JUNIT_SIZE = 3159930


def verify_junit(data):
    if (not isinstance(data, bytes) or len(data) != JUNIT_SIZE
            or hashlib.sha256(data).hexdigest() != JUNIT_SHA256):
        raise ExecError("JUnit runtime does not match reviewed bytes")
    return {JUNIT_NAME: JUNIT_SHA256}


def prepare_junit(fetch=_fetch):
    data = fetch(JUNIT_URL, JUNIT_SIZE)
    verify_junit(data)
    return data


def verify_phpunit(data):
    if (not isinstance(data, bytes) or len(data) != PHPUNIT_SIZE
            or hashlib.sha256(data).hexdigest() != PHPUNIT_SHA256):
        raise ExecError("PHPUnit runtime does not match reviewed bytes")
    return {PHPUNIT_NAME: PHPUNIT_SHA256}


def prepare_phpunit(fetch=_fetch):
    data = fetch(PHPUNIT_URL, PHPUNIT_SIZE)
    verify_phpunit(data)
    return data


def discover_junit_pin(fetch=_fetch):
    """Discovery only: compare fixed publisher's checksum and actual bytes.

    Never executes or enrolls a JAR. The resulting record is evidence for a
    separately reviewed immutable Core pin, not execution authorization.
    """
    sidecar = fetch(JUNIT_URL + ".sha256", 1024)
    if not isinstance(sidecar, bytes):
        raise ExecError("invalid JUnit checksum response")
    match = re.fullmatch(rb"([0-9a-fA-F]{64})(?:[ \t]+\*?[A-Za-z0-9._-]+)?[ \t\r\n]*", sidecar)
    if not match:
        raise ExecError("invalid JUnit checksum sidecar")
    expected = match.group(1).decode().lower()
    artifact = fetch(JUNIT_URL, 16 * 1024 * 1024)
    if not isinstance(artifact, bytes) or not 0 < len(artifact) <= 16 * 1024 * 1024:
        raise ExecError("invalid JUnit artifact size")
    if hashlib.sha256(artifact).hexdigest() != expected:
        raise ExecError("JUnit publisher checksum mismatch")
    return {"filename": JUNIT_NAME, "url": JUNIT_URL,
            "sha256": expected, "size": len(artifact), "executed": False}
