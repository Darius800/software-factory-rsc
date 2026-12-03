"""Acquire only reviewed pure-Python framework wheels, not project dependencies.

No subprocess, package manager, candidate file, credential, build hook, or
dynamic URL origin participates in acquisition. PyPI metadata is untrusted:
both the filename and digest must match the immutable Core runtime lock.
"""
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from factory_exec import ExecError

LOCK = Path(__file__).resolve().parent / "pytest_runtime" / "requirements.txt"
PIN = re.compile(r"([a-z][a-z0-9_]*)==([0-9]+(?:\.[0-9]+){1,3}) --hash=sha256:([0-9a-f]{64})")
MAX_METADATA = 2 * 1024 * 1024
MAX_WHEEL = 16 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
NAMES = frozenset(("iniconfig", "packaging", "pluggy", "pygments", "pytest"))


def wheel_pins():
    pins = {}
    for line in LOCK.read_text(encoding="ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        match = PIN.fullmatch(line)
        if not match or match[1] in pins:
            raise ExecError("invalid framework dependency lock")
        name, version, checksum = match.groups()
        pins[name] = (version, checksum)
    if set(pins) != NAMES:
        raise ExecError("incomplete framework dependency lock")
    return pins


def _name(package, version):
    return f"{package}-{version}-py3-none-any.whl"


def _wheel_url(url, filename):
    if not isinstance(url, str):
        raise ExecError("invalid wheel download location")
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or parsed.netloc != "files.pythonhosted.org"
            or parsed.query or parsed.fragment
            or not re.fullmatch(r"/packages/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{60}/" + re.escape(filename),
                                parsed.path)):
        raise ExecError("unapproved wheel download location")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ExecError("dependency redirects are refused")


def _fetch(url, limit):
    # Fixed public endpoints only. Do not inherit proxy settings or credentials.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    request = urllib.request.Request(url, headers={"User-Agent": "software-factory-dependencies/1"})
    with opener.open(request, timeout=30) as response:
        data = response.read(limit + 1)
    if not data or len(data) > limit:
        raise ExecError("empty or oversized dependency response")
    return data


def verify_wheels(wheels):
    expected = {_name(name, version): checksum for name, (version, checksum) in wheel_pins().items()}
    if not isinstance(wheels, dict) or set(wheels) != set(expected):
        raise ExecError("framework wheel set does not match the Core lock")
    if any(not isinstance(data, bytes) or not 0 < len(data) <= MAX_WHEEL
           or hashlib.sha256(data).hexdigest() != expected[name] for name, data in wheels.items()):
        raise ExecError("framework wheel checksum or size mismatch")
    if sum(map(len, wheels.values())) > MAX_TOTAL:
        raise ExecError("framework dependency size limit")
    return expected


def prepare_pytest_wheels(fetch=_fetch):
    """Trusted acquisition; never called by candidate code or from the sandbox."""
    result = {}
    try:
        for name, (version, checksum) in wheel_pins().items():
            filename = _name(name, version)
            data = fetch(f"https://pypi.org/pypi/{name}/{version}/json", MAX_METADATA)
            if not isinstance(data, bytes) or not 0 < len(data) <= MAX_METADATA:
                raise ExecError("invalid dependency metadata size")
            metadata = json.loads(data)
            matches = [row for row in metadata["urls"] if row.get("filename") == filename]
            if len(matches) != 1:
                raise ExecError("approved framework wheel unavailable")
            row = matches[0]
            if row.get("digests", {}).get("sha256") != checksum or row.get("yanked") is not False:
                raise ExecError("framework wheel metadata differs from lock")
            result[filename] = fetch(_wheel_url(row["url"], filename), MAX_WHEEL)
        verify_wheels(result)
        return result
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, urllib.error.URLError) as exc:
        raise ExecError("framework dependency acquisition failed") from exc
