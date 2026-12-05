"""Offline native package installation from Core-reviewed archives.

The Core constructs the installation workspace; no candidate manifest,
lockfile, plugin configuration or source participates in acquisition.
This is a package installation primitive, not a production registry binding.
"""
import base64
import hashlib
import io
import json
import zipfile
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

from factory_exec import ExecError
from factory_exec.dependencies import _fetch

MAX_ARCHIVE = 32 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
MAX_PACKAGES = 128
PKG = r"[a-z0-9][a-z0-9_-]*(?:[.][a-z0-9][a-z0-9_-]*)*"
NPM = re.compile(r"(?:@" + PKG + r"/)?" + PKG)
PHP = re.compile(PKG + "/" + PKG)
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
SHA512 = re.compile(r"[0-9a-f]{128}")
PNPM_VERSION = "10.23.0"
PNPM_SHA512 = base64.b64decode(
    "IcTlaYACrel+Tv6Li0qJqN48haN5GflX56DzDzj7xbvdBZgP/ikXmy+25uaRJC4JjZRdFgF3LK0P71+2QR4qSw==").hex()
ARCHIVES = ".factory-archives"
NODE_FRAMEWORK = ".factory-framework"


@dataclass(frozen=True)
class ArchivePin:
    name: str
    version: str
    sha512: str

    def npm_url(self):
        return f"https://registry.npmjs.org/{self.name}/-/{self.name.split('/')[-1]}-{self.version}.tgz"


def coordinate(pin):
    return pin.name + "@" + pin.version


def validate_pins(pins, ecosystem, *, multiple=False):
    if ecosystem not in ("pnpm", "composer") or not isinstance(pins, tuple) or not 0 < len(pins) <= MAX_PACKAGES:
        raise ExecError("invalid reviewed package archive closure")
    pattern = NPM if ecosystem == "pnpm" else PHP
    names = set()
    for pin in pins:
        if (not isinstance(pin, ArchivePin) or not isinstance(pin.name, str)
                or len(pin.name) > 160 or not pattern.fullmatch(pin.name)
                or not isinstance(pin.version, str) or len(pin.version) > 60 or not VERSION.fullmatch(pin.version)
                or not isinstance(pin.sha512, str) or not SHA512.fullmatch(pin.sha512)
                or (coordinate(pin) if multiple and ecosystem == "pnpm" else pin.name) in names):
            raise ExecError("invalid reviewed package archive pin")
        names.add(coordinate(pin) if multiple and ecosystem == "pnpm" else pin.name)


def verify_archives(pins, artifacts, ecosystem, *, multiple=False):
    validate_pins(pins, ecosystem, multiple=multiple)
    key = coordinate if multiple and ecosystem == "pnpm" else lambda pin: pin.name
    if not isinstance(artifacts, dict) or set(artifacts) != {key(pin) for pin in pins}:
        raise ExecError("reviewed package archive closure mismatch")
    total = 0
    for pin in pins:
        data = artifacts[key(pin)]
        if (not isinstance(data, bytes) or not 0 < len(data) <= MAX_ARCHIVE
                or hashlib.sha512(data).hexdigest() != pin.sha512):
            raise ExecError("reviewed package archive byte mismatch")
        total += len(data)
    if total > MAX_TOTAL:
        raise ExecError("reviewed package archive closure exceeds size limit")
    return {key(pin): pin.sha512 for pin in pins}


def prepare_npm_archives(pins, fetch=_fetch, *, multiple=False):
    """No npm execution or candidate metadata participates in acquisition."""
    validate_pins(pins, "pnpm", multiple=multiple)
    key = coordinate if multiple else lambda pin: pin.name
    result = {}
    total = 0
    for pin in pins:
        data = fetch(pin.npm_url(), MAX_ARCHIVE)
        verify_archives((pin,), {pin.name: data}, "pnpm")
        total += len(data)
        if total > MAX_TOTAL:
            raise ExecError("reviewed package archive closure exceeds size limit")
        result[key(pin)] = data
    verify_archives(pins, result, "pnpm", multiple=multiple)
    return result


@dataclass(frozen=True)
class ComposerSource:
    name: str
    repository: str
    commit: str


def validate_composer_sources(pins, sources):
    """Allow only a reviewed mapping to immutable public GitHub ZIP archives."""
    validate_pins(pins, "composer")
    if not isinstance(sources, tuple) or len(sources) != len(pins):
        raise ExecError("invalid Composer archive sources")
    names = set()
    for source in sources:
        if (not isinstance(source, ComposerSource)
                or not isinstance(source.name, str) or source.name in names
                or not isinstance(source.repository, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}",
                                    source.repository)
                or ".." in source.repository or source.repository.endswith(".")
                or not isinstance(source.commit, str)
                or not re.fullmatch(r"[0-9a-f]{40}", source.commit)):
            raise ExecError("invalid immutable Composer archive source")
        names.add(source.name)
    if names != {pin.name for pin in pins}:
        raise ExecError("Composer source inventory differs from reviewed pins")


def prepare_composer_archives(pins, sources, fetch=_fetch):
    """Acquire ZIP bytes only; the reviewed SHA-512 is mandatory.

    Do not follow redirects, resolve tags, query candidate metadata, execute
    Composer, or extract these archives on the host. The source mapping and
    package identity are reviewed inputs, not inferred from a repository name.
    """
    validate_composer_sources(pins, sources)
    by_name = {source.name: source for source in sources}
    result = {}
    total = 0
    for pin in pins:
        source = by_name[pin.name]
        url = f"https://codeload.github.com/{source.repository}/zip/{source.commit}"
        data = fetch(url, MAX_ARCHIVE)
        verify_archives((pin,), {pin.name: data}, "composer")
        total += len(data)
        if total > MAX_TOTAL:
            raise ExecError("reviewed package archive closure exceeds size limit")
        result[pin.name] = data
    verify_archives(pins, result, "composer")
    return result


def prepare_pnpm(fetch=_fetch):
    data = fetch(f"https://registry.npmjs.org/pnpm/-/pnpm-{PNPM_VERSION}.tgz", MAX_ARCHIVE)
    verify_pnpm(data)
    return data


def verify_pnpm(data):
    if (not isinstance(data, bytes) or not 0 < len(data) <= MAX_ARCHIVE
            or hashlib.sha512(data).hexdigest() != PNPM_SHA512):
        raise ExecError("pnpm launcher archive differs from reviewed bytes")


def composer_package_metadata(pin, data, archive_url):
    """Read bounded metadata only from already verified ZIP bytes.

    A GitHub tag archive often has no version in composer.json. The reviewed
    pin supplies that version. Only ordinary PSR-4 library metadata is
    supported here; never copy repository definitions, scripts or plugins.
    """
    verify_archives((pin,), {pin.name: data}, "composer")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            matches = [entry for entry in archive.infolist()
                       if entry.filename == "composer.json" or
                       (entry.filename.count("/") == 1 and entry.filename.endswith("/composer.json"))]
            if len(matches) != 1 or not 0 < matches[0].file_size <= 65536:
                raise ExecError("ambiguous Composer package metadata")
            metadata = json.loads(archive.read(matches[0]))
        if (not isinstance(metadata, dict) or metadata.get("name") != pin.name
                or metadata.get("version", pin.version) != pin.version
                or metadata.get("type", "library") != "library"
                or any(key in metadata for key in ("replace", "provide", "conflict", "target-dir"))):
            raise ExecError("unsupported Composer package identity or type")
        require = metadata.get("require", {})
        autoload = metadata.get("autoload", {})
        if (not isinstance(require, dict) or any(not isinstance(k, str) or not isinstance(value, str)
                or not (k == "php" or PHP.fullmatch(k) or re.fullmatch(r"ext-[a-z0-9_-]+", k))
                for k, value in require.items())
                or not isinstance(autoload, dict) or set(autoload) - {"psr-4"}
                or not isinstance(autoload.get("psr-4", {}), dict)):
            raise ExecError("unsupported Composer requirements or autoload")
        for namespace, path in autoload.get("psr-4", {}).items():
            if (not isinstance(namespace, str) or not re.fullmatch(r"(?:[A-Za-z_][A-Za-z0-9_]*\\)+", namespace)
                    or not isinstance(path, str) or not re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*/?", path)):
                raise ExecError("unsupported Composer autoload path")
        return {"name": pin.name, "version": pin.version, "type": "library",
                "require": require, "autoload": autoload, "dist": {"type": "zip", "url": archive_url}}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, zipfile.BadZipFile) as exc:
        raise ExecError("invalid Composer package metadata") from exc


def source_path_allowed(name, ecosystem):
    extensions = (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts") if ecosystem == "pnpm" else (".php",)
    return (ecosystem in ("pnpm", "composer") and isinstance(name, str) and len(name) <= 240
            and re.fullmatch(r"(?:src|tests)/[A-Za-z0-9_-]+(?:[./][A-Za-z0-9_-]+)*", name) is not None
            and name.endswith(extensions)
            and not any(part.casefold() in ("vendor", "node_modules", "__pycache__") for part in name.split("/")))


def attach_source_tree(root, tree, ecosystem):
    """Attach only explicit source/test files to the generated package workspace."""
    if not isinstance(tree, dict) or len(tree) > 2000:
        raise ExecError("invalid source tree")
    seen = set()
    total = 0
    for name, data in tree.items():
        if (not source_path_allowed(name, ecosystem)
                or name.casefold() in seen or not isinstance(data, bytes) or len(data) > 2 * 1024 * 1024):
            raise ExecError("unsupported source tree entry")
        seen.add(name.casefold())
        total += len(data)
        if total > 32 * 1024 * 1024:
            raise ExecError("source tree size limit")
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(data)


def validate_pnpm_graph(pins, graph):
    """Explicit rooted graph; no implicit dependency resolution authority."""
    validate_pins(pins, "pnpm", multiple=True)
    by_id = {coordinate(pin): pin for pin in pins}
    if (not isinstance(graph, dict) or set(graph) != {"roots", "edges"}
            or not isinstance(graph["roots"], dict) or not graph["roots"]
            or not isinstance(graph["edges"], dict) or set(graph["edges"]) != set(by_id)):
        raise ExecError("invalid reviewed pnpm graph")
    for mapping in [graph["roots"], *graph["edges"].values()]:
        if (not isinstance(mapping, dict) or any(not isinstance(target, str)
                or target not in by_id or by_id[target].name != name
                for name, target in mapping.items())):
            raise ExecError("invalid reviewed pnpm graph edge")
    reached = set()
    pending = list(graph["roots"].values())
    while pending:
        current = pending.pop()
        if current not in reached:
            reached.add(current)
            pending.extend(graph["edges"][current].values())
    if reached != set(by_id):
        raise ExecError("unreachable reviewed pnpm package")
    return by_id


def pnpm_graph_manifest(pins, graph):
    by_id = validate_pnpm_graph(pins, graph)
    local = {coordinate(pin): "file:" + ARCHIVES + "/" + str(index) + ".tgz"
             for index, pin in enumerate(pins)}
    counts = {pin.name: sum(other.name == pin.name for other in pins) for pin in pins}
    overrides = {}
    for parent, edges in graph["edges"].items():
        selector = by_id[parent].name if counts[by_id[parent].name] == 1 else parent
        for name, target in edges.items():
            overrides[selector + ">" + name] = local[target]
    return {"name": "factory-reviewed-fixture", "version": "1.0.0", "private": True,
            "dependencies": {name: local[target] for name, target in graph["roots"].items()},
            "pnpm": {"overrides": overrides}}


def prepare_workspace(root, pins, artifacts, ecosystem, *, source_tree=None, composer_install_root=None,
                      pnpm_graph=None):
    """Only verified local archives and Core-generated manifest are written."""
    if pnpm_graph is not None:
        if ecosystem != "pnpm":
            raise ExecError("pnpm graph supplied to another ecosystem")
        validate_pnpm_graph(pins, pnpm_graph)
    receipt = verify_archives(pins, artifacts, ecosystem, multiple=pnpm_graph is not None)
    root = Path(root)
    root.mkdir(mode=0o700, exist_ok=False)
    directory = root / ARCHIVES
    directory.mkdir()
    requires = {}
    for index, pin in enumerate(pins):
        name = str(index) + (".tgz" if ecosystem == "pnpm" else ".zip")
        (directory / name).write_bytes(artifacts[coordinate(pin) if pnpm_graph is not None else pin.name])
        requires[pin.name] = ("file:" + ARCHIVES + "/" + name) if ecosystem == "pnpm" else pin.version
    if ecosystem == "pnpm":
        manifest = {"name": "factory-reviewed-fixture", "version": "1.0.0",
                    "private": True, "dependencies": requires,
                    "pnpm": {"overrides": {name: "$" + name for name in requires}}}
        if pnpm_graph is not None:
            manifest = pnpm_graph_manifest(pins, pnpm_graph)
        filename = "package.json"
    else:
        manifest = {"name": "factory/reviewed-fixture", "require": requires,
                    "repositories": [{"type": "artifact", "url": ARCHIVES}, {"packagist.org": False}],
                    "config": {"allow-plugins": False, "secure-http": True}}
        if composer_install_root is not None:
            # Composer receives explicit package records so tag ZIPs lacking
            # a version can be installed without altering the reviewed bytes.
            packages = [composer_package_metadata(pin, artifacts[pin.name],
                         (Path(composer_install_root) / ARCHIVES / (str(index) + ".zip")).as_uri())
                        for index, pin in enumerate(pins)]
            manifest["repositories"] = [{"type": "package", "package": packages}, {"packagist.org": False}]
        filename = "composer.json"
    if source_tree is not None:
        attach_source_tree(root, source_tree, ecosystem)
    (root / filename).write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")
    return receipt


def _executable(box, value):
    path = Path(value)
    if not path.is_absolute():
        raise ExecError("package tool must be absolute")
    path = path.resolve(strict=True)
    if not path.is_file() or path.is_relative_to(box.root):
        raise ExecError("untrusted package tool")
    return str(path)


# Run identity verification inside the sandbox. Do not import package code.
# The reviewed closure must match the manager's installed manifest inventory.
VERIFY = r"""
import json, os, sys
from pathlib import Path
ecosystem, expected_path = sys.argv[1:]
expected = json.loads(Path(expected_path).read_text())
if ecosystem == 'pnpm':
    root = Path('node_modules').resolve(strict=True)
    installed = {}
    for name in expected:
        path = (root / name).resolve(strict=True)
        if not path.is_relative_to(root):
            sys.exit(1)
        data = json.loads((path / 'package.json').read_text())
        if data.get('name') != name:
            sys.exit(1)
        installed[name] = data.get('version')
    # Inspect all physical package roots, including nested/bundled modules
    # and the pnpm virtual store. Never follow linked directories.
    physical = set()
    entries = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        entries += len(dirs) + len(files)
        if entries > 100000:
            sys.exit(1)
        parent = Path(directory)
        for child in dirs + files:
            entry = parent / child
            if entry.is_symlink() and not entry.resolve(strict=True).is_relative_to(root):
                sys.exit(1)
        if (parent.parent.name == 'node_modules'
                or (parent.parent.name.startswith('@') and parent.parent.parent.name == 'node_modules')):
            if parent.name.startswith('.') or parent.name.startswith('@'):
                continue
            if 'package.json' not in files:
                sys.exit(1)
            data = json.loads((parent / 'package.json').read_text())
            name = (parent.parent.name + '/' if parent.parent.name.startswith('@') else '') + parent.name
            if data.get('name') != name or expected.get(name) != data.get('version'):
                sys.exit(1)
            physical.add(name)
    if physical != set(expected):
        sys.exit(1)
else:
    data = json.loads(Path('vendor/composer/installed.json').read_text())
    packages = data['packages']
    installed = {row['name']: row['version'].removeprefix('v') for row in packages}
    if len(installed) != len(packages):
        sys.exit(1)
sys.exit(0 if installed == expected else 1)
"""


# A separate graph verifier preserves the single-version worker contract.
VERIFY_GRAPH = r"""
import json, os, sys
from pathlib import Path
graph = json.loads(Path(sys.argv[1]).read_text())
root = Path('node_modules').resolve(strict=True)
expected = set(graph['edges'])
def identity(path):
    path = path.resolve(strict=True)
    if not path.is_relative_to(root):
        raise ValueError('outside package tree')
    data = json.loads((path / 'package.json').read_text())
    return data['name'] + '@' + data['version']
def resolve(parent, name):
    for folder in (parent, *parent.parents):
        if not folder.is_relative_to(root.parent):
            break
        if folder.name == 'node_modules':
            target = folder / name
        else:
            target = folder / 'node_modules' / name
        if target.exists() or target.is_symlink():
            return identity(target)
    raise ValueError('missing dependency')
for name, target in graph['roots'].items():
    if identity(root / name) != target:
        sys.exit(1)
physical = set()
entries = 0
for directory, dirs, files in os.walk(root, followlinks=False):
    entries += len(dirs) + len(files)
    if entries > 100000:
        sys.exit(1)
    parent = Path(directory)
    for child in dirs + files:
        entry = parent / child
        if entry.is_symlink() and not entry.resolve(strict=True).is_relative_to(root):
            sys.exit(1)
    if (parent.parent.name == 'node_modules'
            or (parent.parent.name.startswith('@') and parent.parent.parent.name == 'node_modules')):
        if parent.name.startswith(('.', '@')):
            continue
        if 'package.json' not in files:
            sys.exit(1)
        package = json.loads((parent / 'package.json').read_text())
        name = (parent.parent.name + '/' if parent.parent.name.startswith('@') else '') + parent.name
        coord = identity(parent)
        if package.get('name') != name or coord not in expected:
            sys.exit(1)
        edges = graph['edges'][coord]
        # Optional dependencies, peers, and bundled modules need a richer
        # platform-specific contract. Refuse rather than silently omit them.
        if any(package.get(key) for key in ('optionalDependencies', 'peerDependencies', 'bundledDependencies', 'bundleDependencies')):
            sys.exit(1)
        if set(package.get('dependencies', {})) != set(edges):
            sys.exit(1)
        for dep, target in edges.items():
            if resolve(parent, dep) != target:
                sys.exit(1)
        physical.add(coord)
sys.exit(0 if physical == expected else 1)
"""


def validate_node_framework(pins, node_framework):
    """Keep the Core framework and project package identities separate."""
    from factory_exec.node_runtime import runtime_contract
    # Test frameworks only; the Core type checker is not a regression framework.
    if (not isinstance(node_framework, tuple) or len(node_framework) != 3
            or not isinstance(node_framework[0], str) or node_framework[0] not in ("jest", "vitest")):
        raise ExecError("invalid separate Node framework binding")
    framework, prepared, receipt = node_framework
    if receipt != runtime_contract(framework):
        raise ExecError("invalid separate Node framework receipt")
    if any(pin.name in {"jest", "vitest", "@jest/globals"} for pin in pins):
        raise ExecError("project package collides with Core framework entry point")
    return framework, prepared, receipt


def install_native_packages(box, ecosystem, pins, artifacts, executable, *, pnpm_archive=None,
                            source_tree=None, composer_public=False, node_framework=None, pnpm_graph=None):
    """Install from the reviewed archives in a fresh network-denied workspace.

    The generated lock is local test/installation evidence, not approval of a
    candidate lockfile. A production integration must bind the complete graph,
    including transitive packages, to human authorization and OSV scanning.
    """
    stage = "workspace"
    try:
        exe = _executable(box, executable)
        if ecosystem == "pnpm":
            verify_pnpm(pnpm_archive)
        elif pnpm_archive is not None:
            raise ExecError("unexpected pnpm launcher archive")
        if node_framework is not None:
            if ecosystem != "pnpm":
                raise ExecError("Node framework supplied to another ecosystem")
            validate_pins(pins, ecosystem, multiple=pnpm_graph is not None)
            framework, prepared, framework_receipt = validate_node_framework(pins, node_framework)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "candidate"
            receipt = prepare_workspace(root, pins, artifacts, ecosystem, source_tree=source_tree,
                                        composer_install_root=box.work if composer_public and ecosystem == "composer" else None,
                                        pnpm_graph=pnpm_graph)
            if node_framework is not None:
                from factory_exec.node_runtime import install_node_runtime
                framework_root = root / NODE_FRAMEWORK
                framework_root.mkdir()
                install_node_runtime(prepared, framework_root, framework, framework_receipt)
            box.load_workspace(root)
        expected = box.load_trusted("package-identities.json", json.dumps(
            pnpm_graph if pnpm_graph is not None else {pin.name: pin.version for pin in pins}).encode())
        worker = box.load_trusted("verify-package-identities.py",
                                  (VERIFY_GRAPH if pnpm_graph is not None else VERIFY).encode())
        stage = "launcher"
        if ecosystem == "pnpm":
            archive = box.load_trusted("pnpm-runtime.tgz", pnpm_archive)
            runtime = box.home / "pnpm-runtime"
            if box.run_quiet(["/usr/bin/mkdir", "-p", str(runtime)], timeout=30):
                raise ExecError("cannot prepare pnpm runtime")
            if box.run_quiet(["/usr/bin/tar", "--no-same-owner", "--no-same-permissions",
                              "-xzf", str(archive), "-C", str(runtime)], timeout=60):
                raise ExecError("cannot extract pnpm runtime")
            argv = ["/usr/bin/env", "CI=true", "npm_config_registry=https://registry.npmjs.org/",
                    exe, str(runtime / "package/bin/pnpm.cjs"), "install",
                    "--offline", "--ignore-scripts", "--no-frozen-lockfile",
                    "--store-dir", str(box.home / "pnpm-store")]
            # Resolve only the provided local archives, then require the exact
            # resulting local lock on the actual installation.
            stage = "lock"
            if box.run_quiet([*argv, "--lockfile-only"], timeout=240):
                raise ExecError("offline pnpm lock generation failed")
            stage = "install"
            argv.remove("--no-frozen-lockfile")
            if box.run_quiet([*argv, "--frozen-lockfile"], timeout=240):
                raise ExecError("offline pnpm install failed")
        else:
            argv = ["/usr/bin/env", "COMPOSER_DISABLE_NETWORK=1",
                    "COMPOSER_HOME=" + str(box.home / "composer"),
                    "COMPOSER_CACHE_DIR=" + str(box.home / "composer-cache"),
                    exe]
            flags = ["--no-interaction", "--no-scripts", "--no-plugins", "--no-progress", "--prefer-dist"]
            stage = "lock"
            if box.run_quiet([*argv, "update", *flags, "--no-install", "--no-audit"], timeout=240):
                raise ExecError("offline Composer lock generation failed")
            stage = "install"
            if box.run_quiet([*argv, "install", *flags], timeout=240):
                raise ExecError("offline Composer install failed")
        stage = "identity"
        args = [str(expected)] if pnpm_graph is not None else [ecosystem, str(expected)]
        if box.run_quiet(["/usr/bin/python3", "-I", "-S", str(worker), *args], timeout=30):
            raise ExecError("installed package identity mismatch")
        if node_framework is not None:
            stage = "framework_link"
            # A single public test-framework link is created only after the
            # project package inventory passes. No project package may shadow
            # this name. Internal framework imports resolve in its own tree.
            if box.run_quiet(["/usr/bin/ln", "-sT", "--",
                              "../" + NODE_FRAMEWORK + "/node_modules/" + framework,
                              "node_modules/" + framework], timeout=30):
                raise ExecError("cannot attach separate Node framework")
        return {"status": "PASS", "dependency_hashes": receipt, "network": False,
                "independent_acceptance": False}
    except (ExecError, OSError, ValueError, TypeError, KeyError, AttributeError):
        return {"status": "ERROR", "failure_stage": stage, "network": False,
                "independent_acceptance": False}
