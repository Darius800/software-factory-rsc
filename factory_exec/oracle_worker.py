"""Untrusted candidate entry point for one black-box input.

This process returns functional data. It has no expected values or verdict
logic, and the supervisor treats its entire output as candidate-controlled.
"""

import builtins
import importlib
import importlib.util
import json
import os
import sys
from pathlib import Path

# Protocol v2 (FIX-22): each frame is one line; the supervisor ignores others.
FRAME = "\n\x1eFACTORY-ORACLE/2 "
# Built-in exception classes, captured before any candidate code runs. A
# candidate class that reuses a built-in name is reported with a "~" prefix,
# which never matches an expected exception identifier.
TRUSTED = {name: value for name, value in vars(builtins).items()
           if isinstance(value, type) and issubclass(value, BaseException)}


def exception_names(kind: type) -> list:
    return [cls.__name__ if TRUSTED.get(cls.__name__, cls) is cls else "~" + cls.__name__
            for cls in kind.__mro__]


def returned(value) -> dict:
    """A value without an exact JSON form is a functional result, not an error."""
    try:
        json.dumps(value, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        return {"outcome": "nonportable", "kind": type(value).__name__[:64]}
    return {"outcome": "return", "value": value}


def invoke(workdir: str, module_name: str, request: dict, invoking=lambda: None) -> dict:
    parts = module_name.split(".")
    # Repeat the supervisor's reserved-name guard in the standalone worker.
    if parts[0] in (sys.stdlib_module_names | {"__main__"}) or parts[0] in sys.modules:
        return {"outcome": "error", "what": "reserved or cached module"}
    try:
        root = Path(workdir).resolve(strict=True)
        source = root.joinpath(*parts).with_suffix(".py")
        if not source.is_file():
            return {"outcome": "missing", "what": "module"}
        if source.resolve(strict=True) != source:
            return {"outcome": "error", "what": "module origin"}
        sys.path.insert(0, str(root))
        # Verify package paths before importing each parent. A namespace or
        # package outside the workspace must not satisfy the registered target.
        for depth in range(1, len(parts)):
            prefix = ".".join(parts[:depth])
            directory = root.joinpath(*parts[:depth])
            package_spec = importlib.util.find_spec(prefix)
            if (package_spec is None or package_spec.submodule_search_locations is None
                    or [Path(p).resolve() for p in package_spec.submodule_search_locations] != [directory]
                    or (package_spec.origin is not None
                        and Path(package_spec.origin).resolve() != directory / "__init__.py")):
                return {"outcome": "error", "what": "package origin"}
            parent = importlib.import_module(prefix)
            if [Path(p).resolve() for p in getattr(parent, "__path__", [])] != [directory]:
                return {"outcome": "error", "what": "package origin"}
        spec = importlib.util.find_spec(module_name)
        if spec is None or spec.origin is None or Path(spec.origin).resolve(strict=True) != source:
            return {"outcome": "error", "what": "module origin"}
        module = importlib.import_module(module_name)
        if Path(module.__file__).resolve(strict=True) != source:
            return {"outcome": "error", "what": "module origin"}
    except ModuleNotFoundError:
        # The exact source exists; an exception while importing it is never
        # evidence of a deliberately absent module.
        return {"outcome": "error", "what": "import failed"}
    except BaseException:
        # Includes SystemExit at import time: the target was never invoked.
        return {"outcome": "error", "what": "import failed"}
    sentinel = object()
    function = getattr(module, request["function"], sentinel)
    if function is sentinel:
        return {"outcome": "missing", "what": "function"}
    if not callable(function):
        return {"outcome": "error", "what": "target is not callable"}
    invoking()
    try:
        value = function(*request.get("args", []), **request.get("kwargs", {}))
    except BaseException as exc:
        # SystemExit and KeyboardInterrupt raised by the target are its behaviour.
        return {"outcome": "raises", "mro": exception_names(type(exc))}
    return returned(value)


def main() -> None:
    workdir, module_name, raw = sys.argv[1:]
    request = json.loads(raw)
    protocol = os.fdopen(os.dup(1), "w", encoding="utf-8", newline="\n")
    os.dup2(2, 1)
    sys.stdout = sys.stderr

    def frame(text: str) -> None:
        protocol.write(FRAME + text + "\n")
        protocol.flush()

    try:
        line = json.dumps(invoke(workdir, module_name, request, lambda: frame("invoking")), allow_nan=False)
    except BaseException:
        line = json.dumps({"outcome": "error", "what": "invalid response"})
    frame("result " + line)
    # Exit now: threads, atexit handlers or the exit status of candidate code
    # must not delay or change a completed response.
    os._exit(0)


if __name__ == "__main__":
    main()
