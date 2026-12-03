"""Compile explicit Java sources and the trusted driver inside the sandbox.

No Maven/Gradle build scripts, annotation processors or candidate classpath
configuration are executed. Optional JAR paths come only from the supervisor. All paths are passed as argv, never shell text.
The source tree contains no private expectations.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath


JVM = ("-Xmx128m", "-XX:+UseSerialGC", "-XX:ReservedCodeCacheSize=64m",
       "-XX:CompressedClassSpaceSize=64m", "-XX:MaxMetaspaceSize=256m")


# Protocol v2 (FIX-22): the launcher's own outcomes use the same result frame
# as the Java driver, which writes to the same stdout.
FRAME = "\n\x1eFACTORY-ORACLE/2 "


def emit(outcome, what):
    sys.stdout.write(FRAME + "result " + json.dumps({"outcome": outcome, "what": what}) + "\n")
    sys.stdout.flush()


def argument(value):
    if value is None:
        return "n:"
    if type(value) is bool:
        return "b:" + ("true" if value else "false")
    if type(value) is int:
        return ("i:" if -(2**31) <= value < 2**31 else "l:") + str(value)
    if isinstance(value, str):
        return "s:" + base64.b64encode(value.encode("utf-8")).decode("ascii")
    raise ValueError("unsupported scalar")


def source(root, name):
    relative = PurePosixPath(name)
    if (relative.as_posix() != name or not name.startswith("src/main/java/")
            or relative.suffix != ".java" or ".." in relative.parts or "\\" in name or ":" in name):
        raise ValueError("invalid Java source path")
    path = root.joinpath(*relative.parts)
    if path.resolve(strict=True) != path or not path.is_file():
        raise ValueError("invalid Java source file")
    return str(path)


def main():
    javac, java, driver, dependencies, manifest, workdir, module, raw = sys.argv[1:]
    root = Path(workdir).resolve(strict=True)
    try:
        target = source(root, module)
    except FileNotFoundError:
        return emit("missing", "module")
    except ValueError:
        return emit("error", "module path")
    names = json.loads(Path(manifest).read_text(encoding="utf-8"))
    sources = [target, *(source(root, name) for name in names if name != module)]
    class_name = ".".join(Path(module).relative_to("src/main/java").with_suffix("").parts)
    request = json.loads(raw)
    with tempfile.TemporaryDirectory() as directory:
        classes = Path(directory) / "classes"
        empty = Path(directory) / "empty"
        classes.mkdir()
        empty.mkdir()
        result = subprocess.run(
            [javac, *("-J" + flag for flag in JVM), "-encoding", "UTF-8",
             "-proc:none", "-classpath", dependencies or str(empty), "-sourcepath", str(empty),
             "-d", str(classes), driver, *sources],
            cwd=directory, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=30, check=False)
        if result.returncode:
            return emit("error", "compilation failed")
        if not (classes / Path(*class_name.split(".")).with_suffix(".class")).is_file():
            return emit("error", "compiled class does not match module")
        # Run candidate only after compilation. Stream its bounded protocol
        # directly to the outside supervisor; do not interpret it here.
        arguments = [argument(value) for value in request["args"]]
        try:
            # The supervisor's per-case deadline stops the target; this bound
            # only prevents an orphaned JVM. A timeout here emits nothing.
            subprocess.run(
                [java, *JVM, "-cp", os.pathsep.join([str(classes)] + ([dependencies] if dependencies else [])),
                 "FactoryOracleWorker", class_name, request["function"], *arguments],
                cwd=directory, stdin=subprocess.DEVNULL, timeout=600, check=False)
        except subprocess.TimeoutExpired:
            raise SystemExit(1)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, UnicodeError, subprocess.TimeoutExpired):
        emit("error", "Java launcher failed")
