"""Core-owned isolated unittest regression harness (T1).

The harness process runs unittest, the base code and the Tester's tests, and
never imports candidate code. Every module the Developer changed is replaced
in sys.modules by a proxy. Calling a proxied function runs the Core oracle
worker in a separate child process for that single call; only JSON data
crosses back: a return value, or an exception lineage that is checked
against the real built-in classes. Candidate code therefore cannot reach the
harness's assertions, counters or result frame:

- The supervisor passes a random nonce on stdin, never in argv or the
  environment. The harness reads it first and closes stdin. The result frame
  is valid only with that nonce. Children run as the same user, so the
  harness refuses to start unless the kernel blocks ptrace attachment to
  non-descendants (Yama ptrace_scope >= 1), which also blocks reading the
  harness's memory. On Linux this check is mandatory (--require-ptrace-scope).
- The harness snapshots every file of the work tree before the first child
  runs. Imports and reads of files under the work tree are served from that
  snapshot, so a child cannot rewrite a test, helper or fixture afterwards.
- The work tree is appended to sys.path after the standard library.
  Candidate module names that are standard library or already-imported
  modules are refused.
- Using a proxied attribute as anything but a function call (truth value,
  class, constant) raises an isolation error. It never passes.

Supported interface: candidate functions called with JSON-portable arguments
and returning JSON-portable values; a tuple comes back as a list. Tests that
need candidate classes or objects are inconclusive (ERROR), not PASS.
"""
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
    def __init__(self, harness, module, name):
        self._harness, self._module, self._name = harness, module, name

    def __call__(self, *args, **kwargs):
        return self._harness.call(self._module, self._name, list(args), kwargs)

    def __bool__(self):
        raise IsolationError(f"{self._module}.{self._name} used as a value, not called")

    def __repr__(self):
        return f"<isolated {self._module}.{self._name}>"


class ProxyModule(types.ModuleType):
    def __init__(self, harness, name):
        super().__init__(name)
        self.__dict__["_factory_harness"] = harness

    def __getattr__(self, name):
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        return RemoteFunction(self.__dict__["_factory_harness"], self.__name__, name)


class SnapshotFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Serve work-tree modules from the snapshot taken before any child ran."""

    def __init__(self, harness):
        self.harness = harness

    def find_spec(self, fullname, path=None, target=None):
        relative = fullname.replace(".", "/")
        # Work-tree root and the tests directory (unittest discovery's top level).
        for candidate, package in ((relative + "/__init__.py", True), (relative + ".py", False),
                                   ("tests/" + relative + "/__init__.py", True), ("tests/" + relative + ".py", False)):
            if candidate in self.harness.snapshot:
                origin = os.path.join(self.harness.workdir, *candidate.split("/"))
                spec = importlib.machinery.ModuleSpec(fullname, self, origin=origin, is_package=package)
                if package:
                    spec.submodule_search_locations = [os.path.dirname(origin)]
                spec.has_location = True
                return spec
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        relative = os.path.relpath(module.__spec__.origin, self.harness.workdir).replace(os.sep, "/")
        code = compile(self.harness.snapshot[relative], module.__spec__.origin, "exec", dont_inherit=True)
        module.__file__ = module.__spec__.origin
        exec(code, module.__dict__)


class Harness:
    def __init__(self, workdir, worker, candidates, nonce):
        self.workdir, self.worker, self.nonce = os.path.realpath(workdir), worker, nonce
        self.calls = 0
        self.snapshot = self._snapshot()
        self.candidates = sorted(set(candidates), key=lambda name: (name.count("."), name))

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

    def install(self):
        for name in self.candidates:
            top = name.split(".")[0]
            if top in sys.stdlib_module_names or name in sys.modules or top in ("__main__", "builtins"):
                raise IsolationError(f"candidate module name is reserved: {name}")
        for name in self.candidates:
            proxy = ProxyModule(self, name)
            proxy.__path__ = []
            sys.modules[name] = proxy
            parent, _, child = name.rpartition(".")
            if parent:
                holder = sys.modules.get(parent)
                if holder is None:
                    holder = ProxyModule(self, parent)
                    holder.__path__ = []
                    sys.modules[parent] = holder
                holder.__dict__[child] = proxy
        sys.meta_path.insert(0, SnapshotFinder(self))
        sys.path.append(self.workdir)
        real_open = io.open

        def snapshot_open(file, mode="r", *args, **kwargs):
            if isinstance(file, (str, bytes, os.PathLike)) and not any(flag in mode for flag in "wax+"):
                path = os.path.realpath(os.fsdecode(file))
                if path.startswith(self.workdir + os.sep):
                    relative = os.path.relpath(path, self.workdir).replace(os.sep, "/")
                    if relative in self.snapshot:
                        data = self.snapshot[relative]
                        if "b" in mode:
                            return io.BytesIO(data)
                        encoding = kwargs.get("encoding") or (args[1] if len(args) > 1 else None) or "utf-8"
                        return io.StringIO(data.decode(encoding))
            return real_open(file, mode, *args, **kwargs)

        builtins.open = io.open = snapshot_open

    def call(self, module, name, args, kwargs):
        try:
            request = json.dumps({"function": name, "args": args, "kwargs": kwargs}, allow_nan=False)
        except (TypeError, ValueError, RecursionError) as exc:
            raise IsolationError("isolated call arguments are not JSON-portable") from exc
        self.calls += 1
        argv = [sys.executable, "-I", "-S", self.worker, self.workdir, module, request]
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
        if not isinstance(candidates, list) or not all(isinstance(n, str) for n in candidates):
            raise IsolationError("invalid candidate module list")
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
