"""Native Gradle diagnostic with a reviewed Maven-layout repository.

The Core supplies the inventory and the system launcher. Candidate build
logic executes only inside the existing network-denied sandbox. Results
are diagnostics, never independent acceptance or execution authorization.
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

CACHE = ".factory-gradle-repository"
JVM = "-Xmx384m -XX:+UseSerialGC -XX:ReservedCodeCacheSize=96m -XX:CompressedClassSpaceSize=64m -XX:MaxMetaspaceSize=256m"
# This is a convenience for ordinary project repositories, not a security
# boundary against arbitrary build logic. The OS denies external network.
INIT = b"""
allprojects { p ->
    p.repositories {
        maven {
            name = 'factoryReviewed'
            url = p.rootProject.file('.factory-gradle-repository').toURI()
        }
    }
}
"""


def validate_workspace(workspace):
    root = Path(workspace)
    if (root.is_symlink() or not root.is_dir()
            or sum((root / name).is_file() for name in ("build.gradle", "build.gradle.kts")) != 1):
        raise ExecError("native Gradle requires exactly one root build file")
    reserved = {CACHE, ".gradle", "build", ".factory-reports", "gradle.properties", "init.gradle", "init.gradle.kts"}
    for path in root.rglob("*"):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ExecError("linked or special Gradle workspace entry")
        if any(part.casefold() in reserved for part in path.relative_to(root).parts):
            raise ExecError("reserved Gradle workspace entry")


def native_argv(box, executable, init, *, build=False):
    return ["/usr/bin/env", "GRADLE_USER_HOME=" + str(box.home / "gradle"),
            "JAVA_TOOL_OPTIONS=" + JVM + " -Duser.home=" + str(box.home),
            str(executable), "--no-daemon", "--offline", "--max-workers=1",
            "--no-build-cache", "--no-configuration-cache", "--no-watch-fs", "--console=plain",
            "-Dorg.gradle.jvmargs=" + JVM + " -Duser.home=" + str(box.home),
            "-Porg.gradle.java.installations.auto-download=false",
            "--init-script", str(init), "assemble" if build else "test"]


def run_native_gradle(box, workspace, executable, pins, artifacts):
    """Restore reviewed repository bytes and run fixed test/assemble offline."""
    stage = "workspace"
    code = None
    try:
        validate_workspace(workspace)
        exe = Path(executable)
        if not exe.is_absolute():
            raise ExecError("trusted Gradle executable must be absolute")
        exe = exe.resolve(strict=True)
        if not exe.is_file() or exe.is_relative_to(box.root):
            raise ExecError("invalid trusted Gradle executable")
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "candidate"
            shutil.copytree(workspace, source, symlinks=True)
            validate_workspace(source)
            stage = "repository"
            receipt = restore_repository(source / CACHE, pins, artifacts)
            box.load_workspace(source)
        stage = "init"
        init = box.load_trusted("factory-reviewed.init.gradle", INIT)
        command = test_command(Project("java", ".", "gradle", "junit", None))
        stage = "test"
        code = box.run_quiet(native_argv(box, exe, init), timeout=600, local_ipc=True)
        stage = "report"
        result = summarize_reports(code, command.report_format, read_reports(box.work, command))
        result.update(framework="junit", build_tool="gradle", dependency_hashes=receipt)
        if result["status"] != "PASS":
            return {**result, "build": "NOT_RUN"}
        stage = "assemble"
        if box.run_quiet(native_argv(box, exe, init, build=True), timeout=600, local_ipc=True):
            return {**result, "status": "ERROR", "build": "ERROR",
                    "reason": "native Gradle assembly inconclusive"}
        return {**result, "build": "PASS"}
    except (AdapterError, ExecError, OSError, ValueError, TypeError, KeyError,
            AttributeError, RecursionError, ET.ParseError):
        return {"status": "ERROR", "reason": "native Gradle diagnostic inconclusive",
                "failure_stage": stage, "exit_code": code,
                "independent_acceptance": False, "network": False}
