"""Core-owned isolated unittest regression harness (T1).

The harness process runs unittest, the base code and the Tester's tests, and
never executes candidate code. Isolation is decided by resolved source file,
not by module name: whatever name or search-path entry a test uses, a module
whose source file is one the Developer changed becomes a proxy. Calling a
proxied function runs the Core oracle worker in a separate child process for
that single call; only JSON data crosses back: a return value, or an
exception lineage that is checked against the real built-in classes.

- Import resolution. One finder replaces the standard PathFinder.
  - Search-path entries outside the work tree (the standard library) are
    delegated to PathFinder.
  - Entries inside the work tree are resolved only against a snapshot of the
    work tree taken before any child runs; the live disk is never consulted.
    A file a child creates or rewrites later therefore cannot be imported.
  - A resolved changed file is proxied, its parent packages load normally
    from the snapshot, and nothing else in the work tree (bytecode, extension
    modules, zip files) is importable.
- File reads. open, io.open and io.open_code serve work-tree files from the
  same snapshot and refuse to read a candidate source. This blocks
  spec_from_file_location, runpy.run_path and exec(open(...).read()) on
  candidate code inside the harness.
- Nonce. The supervisor passes a random nonce on stdin, never in argv or the
  environment. The result frame is valid only with that nonce. Children run
  as the same user, so on Linux the harness requires Yama ptrace_scope >= 1
  (--require-ptrace-scope), which also blocks reading the harness's memory.
- Using a proxied attribute as anything but a function call (truth value,
  class, constant) raises an isolation error. It never passes.

Supported interface: candidate functions called with JSON-portable arguments
and returning JSON-portable values; a tuple comes back as a list. Tests that
need candidate classes or objects are inconclusive (ERROR), not PASS. Raw
os-level reads of candidate sources by the trusted tests themselves are
outside this guarantee.
"""
import _io
import builtins
import io
import json
import os
import subprocess
import sys
import types
import unittest
import importlib.abc
import importlib.machinery
import importlib.util

FRAME = "\x1eFACTORY-ORACLE/2 "
MAX_OUTPUT = 4 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
CALL_TIMEOUT = 10.0
TRUSTED = {name: value for name, value in vars(builtins).items()
           if isinstance(value, type) and issubclass(value, BaseException)}


class IsolationError(Exception):
    """The isolated call could not be completed: the test is in error."""


class CandidateFailure(AssertionError):
    """The candidate behaved incorrectly for this call: the test fails."""


def lineage(mro):
    """Return (builtin class, None) for a real lineage, else (None, reason)."""
    if not isinstance(mro, list) or not 1 <= len(mro) <= 64 or not all(isinstance(n, str) for n in mro):
        return None, "impossible"
    named = [name for name in mro if name in TRUSTED or name == "object"]
    classes = [TRUSTED[name] for name in named if name != "object"]
    if not classes or len(set(classes)) != len(classes):
        return None, "impossible"
    maximal = [c for c in classes if not any(o is not c and issubclass(o, c) for o in classes)]
    if len(maximal) != 1:
        return None, "ambiguous"
    if named != [c.__name__ for c in maximal[0].__mro__]:
        return None, "impossible"
    return maximal[0], None


class RemoteFunction:
    def __init__(self, harness, root, module, name):
        self._harness, self._root, self._module, self._name = harness, root, module, name

    def __call__(self, *args, **kwargs):
        return self._harness.call(self._root, self._module, self._name, list(args), kwargs)

    def __bool__(self):
        raise IsolationError(f"{self._module}.{self._name} used as a value, not called")

    def __repr__(self):
        return f"<isolated {self._module}.{self._name}>"


class ProxyModule(types.ModuleType):
    def __init__(self, harness, name, root):
        super().__init__(name)
        self.__dict__["_factory_target"] = (harness, root)

    def __getattr__(self, name):
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        harness, root = self.__dict__["_factory_target"]
        return RemoteFunction(harness, root, self.__name__, name)


class IsolatingFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Resolve every import by source file; work-tree files come from the snapshot."""

    def __init__(self, harness):
        self.harness = harness

    def find_spec(self, fullname, path=None, target=None):
        harness = self.harness
        tail = fullname.rpartition(".")[2]
        entries = list(path) if path is not None else list(sys.path)
        for entry in entries:
            if not isinstance(entry, str):
                continue
            real = os.path.realpath(entry or os.getcwd())
            if real != harness.workdir and not real.startswith(harness.workdir + os.sep):
                spec = importlib.machinery.PathFinder.find_spec(fullname, [entry])
                if spec is not None:
                    return spec
                continue
            relative_dir = os.path.relpath(real, harness.workdir).replace(os.sep, "/")
            prefix = "" if relative_dir == "." else relative_dir + "/"
            for relative, package in ((prefix + tail + "/__init__.py", True), (prefix + tail + ".py", False)):
                if relative in harness.snapshot:
                    return self._spec(fullname, relative, package)
            if any(key.startswith(prefix + tail + "/") for key in harness.snapshot):
                spec = importlib.machinery.ModuleSpec(fullname, None, is_package=True)
                spec.submodule_search_locations = [os.path.join(real, tail)]
                return spec
        return None

    def _spec(self, fullname, relative, package):
        origin = os.path.join(self.harness.workdir, *relative.split("/"))
        spec = importlib.machinery.ModuleSpec(fullname, self, origin=origin, is_package=package)
        spec.has_location = True
        if package:
            spec.submodule_search_locations = [os.path.dirname(origin)]
        if relative in self.harness.candidates:
            module_path = fullname.replace(".", "/") + ("/__init__.py" if package else ".py")
            if not relative.endswith(module_path) or (len(relative) > len(module_path)
                                                      and relative[-len(module_path) - 1] != "/"):
                raise IsolationError(f"cannot bind candidate {relative} to module {fullname}")
            root_relative = relative[:-len(module_path)].rstrip("/")
            spec.loader_state = ("candidate", os.path.join(self.harness.workdir, *root_relative.split("/"))
                                 if root_relative else self.harness.workdir)
        else:
            spec.loader_state = ("snapshot", relative)
        return spec

    def create_module(self, spec):
        kind, value = spec.loader_state
        if kind == "candidate":
            self.harness.proxied.add(spec.name)
            return ProxyModule(self.harness, spec.name, value)
        return None

    def exec_module(self, module):
        kind, value = module.__spec__.loader_state
        if kind == "candidate":
            if module.__spec__.submodule_search_locations is not None:
                module.__dict__["__path__"] = list(module.__spec__.submodule_search_locations)
            return
        code = compile(self.harness.snapshot[value], module.__spec__.origin, "exec", dont_inherit=True)
        exec(code, module.__dict__)


class Harness:
    def __init__(self, workdir, worker, candidates, nonce):
        self.workdir, self.worker, self.nonce = os.path.realpath(workdir), worker, nonce
        self.calls = 0
        self.proxied = set()
        self.snapshot = self._snapshot()
        self.candidates = set()
        for relative in candidates:
            if (not isinstance(relative, str) or not relative.endswith(".py") or "\\" in relative
                    or any(part in ("", ".", "..") for part in relative.split("/"))):
                raise IsolationError("invalid candidate source path")
            self.candidates.add(relative)
        self.candidate_paths = {os.path.realpath(os.path.join(self.workdir, *relative.split("/")))
                                for relative in self.candidates}

    def _snapshot(self):
        files, total = {}, 0
        for root, directories, names in os.walk(self.workdir, followlinks=False):
            directories[:] = sorted(d for d in directories if not os.path.islink(os.path.join(root, d)))
            for name in sorted(names):
                path = os.path.join(root, name)
                if os.path.islink(path) or not os.path.isfile(path):
                    continue
                with io.open(path, "rb") as handle:
                    data = handle.read(MAX_SNAPSHOT_BYTES + 1)
                total += len(data)
                if total > MAX_SNAPSHOT_BYTES:
                    raise IsolationError("work tree exceeds the isolation snapshot limit")
                files[os.path.relpath(path, self.workdir).replace(os.sep, "/")] = data
        return files

    def _snapshot_bytes(self, file):
        """Snapshot bytes for a work-tree path; refuse candidate sources; None outside the tree."""
        if not isinstance(file, (str, bytes, os.PathLike)):
            return None
        path = os.path.realpath(os.fsdecode(file))
        if path in self.candidate_paths:
            raise IsolationError("candidate source read inside the verifier")
        if path.startswith(self.workdir + os.sep):
            relative = os.path.relpath(path, self.workdir).replace(os.sep, "/")
            if relative in self.snapshot:
                return self.snapshot[relative]
            if relative.endswith((".py", ".pyw", ".pyc")):
                # Python source that appeared after the snapshot: a child may have written it.
                raise IsolationError(f"source created during the run read inside the verifier: {relative}")
        return None

    def install(self):
        for index, finder in enumerate(sys.meta_path):
            if finder is importlib.machinery.PathFinder:
                sys.meta_path[index] = IsolatingFinder(self)
                break
        else:
            raise IsolationError("standard path finder not found")
        sys.path_importer_cache.clear()
        sys.path.append(self.workdir)
        real_open, real_open_code = io.open, _io.open_code

        def snapshot_open(file, mode="r", *args, **kwargs):
            if not any(flag in mode for flag in "wax+"):
                data = self._snapshot_bytes(file)
                if data is not None:
                    if "b" in mode:
                        return io.BytesIO(data)
                    encoding = kwargs.get("encoding") or (args[1] if len(args) > 1 else None) or "utf-8"
                    return io.StringIO(data.decode(encoding))
            elif isinstance(file, (str, bytes, os.PathLike)) \
                    and os.path.realpath(os.fsdecode(file)) in self.candidate_paths:
                raise IsolationError("candidate source opened inside the verifier")
            return real_open(file, mode, *args, **kwargs)

        def snapshot_open_code(path):
            data = self._snapshot_bytes(path)
            return io.BytesIO(data) if data is not None else real_open_code(path)

        builtins.open = io.open = snapshot_open
        io.open_code = _io.open_code = snapshot_open_code

    def call(self, root, module, name, args, kwargs):
        try:
            request = json.dumps({"function": name, "args": args, "kwargs": kwargs}, allow_nan=False)
        except (TypeError, ValueError, RecursionError) as exc:
            raise IsolationError("isolated call arguments are not JSON-portable") from exc
        self.calls += 1
        argv = [sys.executable, "-I", "-S", self.worker, root, module, request]
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, close_fds=True, cwd=self.workdir)
        try:
            output, _ = proc.communicate(timeout=CALL_TIMEOUT)
            timed_out = False
        except subprocess.TimeoutExpired:
            proc.kill()
            output, _ = proc.communicate()
            timed_out = True
        if len(output) > MAX_OUTPUT:
            raise IsolationError("isolated call produced excessive output")
        lines = [line.rstrip(b"\r") for line in output.split(b"\n")]
        frame = FRAME.encode()
        invoked = frame + b"invoking" in lines
        results = [line[len(frame) + len(b"result "):] for line in lines if line.startswith(frame + b"result ")]
        if len(results) != 1:
            if invoked and (timed_out or not results):
                raise CandidateFailure(f"{module}.{name} did not complete")
            raise IsolationError(f"{module}.{name}: no single isolated response")
        try:
            response = json.loads(results[0])
        except ValueError as exc:
            raise IsolationError("invalid isolated response") from exc
        outcome = response.get("outcome") if isinstance(response, dict) else None
        if outcome == "return" and set(response) == {"outcome", "value"}:
            return response["value"]
        if outcome == "raises":
            base, problem = lineage(response.get("mro"))
            if problem == "ambiguous":
                raise CandidateFailure(f"{module}.{name} raised an ambiguous exception lineage")
            if base is None:
                raise IsolationError("impossible exception lineage")
            first = response["mro"][0]
            if first == base.__name__:
                raise base(f"raised by isolated {module}.{name}")
            raise type(first.lstrip("~") or "CandidateError", (base,), {})(f"raised by isolated {module}.{name}")
        if outcome == "nonportable":
            raise CandidateFailure(f"{module}.{name} returned a non-portable value")
        if outcome == "missing":
            raise AttributeError(f"{module}.{name} not found")
        raise IsolationError(f"{module}.{name}: isolated call failed")


def ptrace_restricted():
    try:
        with io.open("/proc/sys/kernel/yama/ptrace_scope", "rb") as handle:
            return int(handle.read().strip() or b"0") >= 1
    except (OSError, ValueError):
        return False


def main():
    nonce = sys.stdin.buffer.read(65).strip().decode("ascii", "strict")
    sys.stdin.close()
    os.close(0)
    os.open(os.devnull, os.O_RDONLY)
    worker, candidates_json, *flags = sys.argv[1:]
    protocol = os.fdopen(os.dup(1), "w", encoding="utf-8", newline="\n")
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    result = {"nonce": nonce, "isolated": True}
    try:
        if len(nonce) != 64 or any(c not in "0123456789abcdef" for c in nonce):
            raise IsolationError("invalid nonce")
        if "--require-ptrace-scope" in flags and not ptrace_restricted():
            raise IsolationError("process isolation unavailable: ptrace_scope < 1")
        candidates = json.loads(candidates_json)
        if not isinstance(candidates, list):
            raise IsolationError("invalid candidate source list")
        harness = Harness(os.getcwd(), worker, candidates, nonce)
        harness.install()
        suite = unittest.defaultTestLoader.discover("tests")
        outcome = unittest.TextTestRunner(stream=sys.stderr, verbosity=0).run(suite)
        result["counts"] = {"tests": outcome.testsRun, "failures": len(outcome.failures),
                            "errors": len(outcome.errors), "skipped": len(outcome.skipped),
                            "expected_failures": len(outcome.expectedFailures),
                            "unexpected_successes": len(outcome.unexpectedSuccesses)}
        result["calls"] = harness.calls
    except BaseException as exc:  # noqa: BLE001 - every failure is an inconclusive result
        result["error"] = type(exc).__name__
    protocol.write("\n" + FRAME + "result " + json.dumps(result, sort_keys=True) + "\n")
    protocol.flush()
    os._exit(0)


if __name__ == "__main__":
    main()
