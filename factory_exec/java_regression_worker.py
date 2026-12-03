"""Run a standalone Java/JUnit regression inside the offline sandbox.

Compile explicit main/test trees, no build scripts, annotation processors,
candidate classpath. Optional reviewed application JARs are supplied by Core. Reports remain
diagnostic; the independent acceptance oracle has its own process.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

JVM = ("-Xmx128m", "-XX:+UseSerialGC", "-XX:ReservedCodeCacheSize=64m",
       "-XX:CompressedClassSpaceSize=64m", "-XX:MaxMetaspaceSize=256m")
SOURCE = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_]*/)*[A-Za-z_][A-Za-z0-9_]*\.java")
MAX_FILES = 2000
MAX_SOURCE = 32 * 1024 * 1024


def source_files(root):
    if not root.is_dir() or root.is_symlink():
        return []
    files, total = [], 0
    for path in sorted(root.rglob("*.java")):
        if (path.is_symlink() or not path.is_file()
                or path.resolve() != path or not SOURCE.fullmatch(path.relative_to(root).as_posix())):
            raise ValueError("invalid Java source path")
        total += path.stat().st_size
        files.append(str(path))
        if len(files) > MAX_FILES or total > MAX_SOURCE:
            raise ValueError("Java source limit")
    return files


def main():
    javac, java, junit, report, *dependencies = sys.argv[1:]
    root = Path.cwd()
    main_sources = source_files(root / "src/main/java")
    test_sources = source_files(root / "src/test/java")
    if not main_sources or not test_sources:
        return 2
    with tempfile.TemporaryDirectory() as directory:
        classes = Path(directory) / "classes"
        empty = Path(directory) / "empty"
        classes.mkdir()
        empty.mkdir()
        result = subprocess.run(
            [javac, *("-J" + flag for flag in JVM), "-encoding", "UTF-8",
             "-proc:none", "-classpath", os.pathsep.join([junit, *dependencies]), "-sourcepath", str(empty),
             "-d", str(classes), *main_sources, *test_sources],
            stdin=subprocess.DEVNULL, timeout=120, check=False)
        if result.returncode:
            return 2
        result = subprocess.run(
            [java, *JVM, "-jar", junit, "execute", "--class-path", os.pathsep.join([str(classes), *dependencies]),
             "--scan-class-path=" + str(classes), "--fail-if-no-tests", "--reports-dir", str(root / report),
             "--disable-banner", "--details=none"],
            stdin=subprocess.DEVNULL, timeout=180, check=False)
        return result.returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.TimeoutExpired):
        sys.exit(2)
