"""Native Maven diagnostic in a fresh network-denied sandbox.

Only a Core caller can supply the reviewed repository inventory. This is a
diagnostic runner, not a registry binding or independent acceptance oracle.
No candidate POM, extension, or build command is executed on the supervisor.
"""
import shutil
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from factory_adapters import AdapterError
from factory_adapters.base import Project
from factory_exec import ExecError
from factory_exec.java_repository import restore_repository
from factory_exec.regression import read_reports, summarize_reports, test_command

CACHE = ".factory-maven-repository"
SETTINGS = b'<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0"><offline>true</offline></settings>\n'
JVM = "-Xmx384m -XX:+UseSerialGC -XX:ReservedCodeCacheSize=96m -XX:CompressedClassSpaceSize=64m -XX:MaxMetaspaceSize=256m"


def validate_workspace(workspace):
    root = Path(workspace)
    if root.is_symlink() or not root.is_dir() or not (root / "pom.xml").is_file():
        raise ExecError("native Maven requires a root POM")
    for path in root.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ExecError("linked or special Maven workspace entry")
        if any(part.casefold() in (CACHE, ".mvn", "target", ".factory-reports")
               for part in path.relative_to(root).parts):
            raise ExecError("reserved Maven workspace entry")


def native_argv(box, executable, settings, *, build=False):
    return ["/usr/bin/env", "MAVEN_SKIP_RC=true",
            "MAVEN_OPTS=" + JVM + " -Duser.home=" + str(box.home),
            str(executable), "-B", "-o", "-s", str(settings), "-gs", str(settings),
            "-Dmaven.repo.local=" + str(box.work / CACHE),
            "-DforkCount=0", "-DskipTests" if build else "-DfailIfNoTests=true",
            "package" if build else "test"]


def run_native_maven(box, workspace, executable, pins, artifacts):
    """Restore reviewed bytes, run test and package offline, return bounded diagnostics."""
    stage = "workspace"
    try:
        validate_workspace(workspace)
        exe = Path(executable)
        if not exe.is_absolute():
            raise ExecError("trusted Maven executable must be absolute")
        exe = exe.resolve(strict=True)
        if not exe.is_file() or exe.is_relative_to(box.root):
            raise ExecError("invalid trusted Maven executable")
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "candidate"
            shutil.copytree(workspace, source, symlinks=True)
            validate_workspace(source)
            stage = "repository"
            receipt = restore_repository(source / CACHE, pins, artifacts)
            box.load_workspace(source)
        stage = "settings"
        settings = box.load_trusted("maven-offline-settings.xml", SETTINGS)
        command = test_command(Project("java", ".", "maven", "junit", "pom.xml"))
        stage = "test"
        code = box.run_quiet(native_argv(box, exe, settings), timeout=600)
        stage = "report"
        result = summarize_reports(code, command.report_format, read_reports(box.work, command))
        result.update(framework="junit", build_tool="maven", dependency_hashes=receipt)
        if result["status"] != "PASS":
            return {**result, "build": "NOT_RUN"}
        stage = "package"
        if box.run_quiet(native_argv(box, exe, settings, build=True), timeout=600):
            return {**result, "status": "ERROR", "build": "ERROR",
                    "reason": "native Maven packaging inconclusive"}
        return {**result, "build": "PASS"}
    except (AdapterError, ExecError, OSError, ValueError, TypeError, KeyError,
            AttributeError, RecursionError, ET.ParseError):
        return {"status": "ERROR", "reason": "native Maven diagnostic inconclusive",
                "failure_stage": stage, "independent_acceptance": False, "network": False}
