"""Linux sandbox built from util-linux (unshare, setpriv, prlimit) and sudo on GitHub-hosted runners.

Only available on Linux with passwordless sudo (GitHub-hosted Ubuntu). Anywhere
else SandboxUnavailable is raised and nothing runs.
"""

import os
import re
import stat
import tempfile
import shlex
import shutil
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import replace
from pathlib import Path

from factory_adapters.base import Command
from factory_adapters.run import Outcome
from factory_exec import ExecError

USER = "factory-sbx"
BASE = Path("/srv/factory")
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
LIMITS = ("--nproc=512", "--nofile=1024", "--as=6442450944", "--fsize=1073741824", "--core=0")
MAX_CAPTURE_BYTES = 4 * 1024 * 1024


class SandboxUnavailable(ExecError):
    pass


def _sudo(*args: str, input: bytes | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["sudo", "-n", *args], input=input, capture_output=True, timeout=timeout)


def available() -> str | None:
    """None if the sandbox can run here; otherwise the reason."""
    if not sys.platform.startswith("linux"):
        return "sandbox requires Linux"
    for tool in ("sudo", "unshare", "setpriv", "prlimit", "useradd"):
        if shutil.which(tool) is None:
            return f"{tool} not available"
    if _sudo("true").returncode != 0:
        return "passwordless sudo not available"
    return None


class Sandbox:
    """One sandbox per task step. Layout under /srv/factory/<id>/: work (candidate, sbx-owned),
    trusted (root-owned, mounted read-only), home (sbx-owned)."""

    def __init__(self, runner_temp: str | None = None, path_prefix: str | None = None):
        reason = available()
        if reason:
            raise SandboxUnavailable(reason)
        # Optional trusted tool directory placed before SAFE_PATH (the pinned Node
        # distribution): absolute, root-owned and not writable by group or others.
        if path_prefix is not None:
            info = Path(path_prefix).lstat() if Path(path_prefix).is_absolute() else None
            if (info is None or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                    or not re.fullmatch(r"/[A-Za-z0-9_./-]+", path_prefix) or ":" in path_prefix):
                raise ExecError("invalid trusted tool path prefix")
        self.path_prefix = path_prefix
        self.id = uuid.uuid4().hex[:12]
        self.root = BASE / self.id
        self.work, self.trusted, self.home = self.root / "work", self.root / "trusted", self.root / "home"
        # Hidden (mode 000): the runner home (workspace, _temp with GITHUB_OUTPUT/GITHUB_ENV, caches),
        # /root and the runner temp directory. /tmp is replaced by an empty private tmpfs.
        self.hide = sorted({str(Path.home()), "/home/runner", "/root",
                            runner_temp or os.environ.get("RUNNER_TEMP", "/home/runner/work/_temp")})
        # A path under another hidden path disappears with it; mounting it again would fail.
        self.hide = [p for p in self.hide if not any(p != q and p.startswith(q.rstrip("/") + "/") for q in self.hide)]
        self._setup()

    def _setup(self) -> None:
        if _sudo("id", "-u", USER).returncode != 0:
            r = _sudo("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", USER)
            if r.returncode != 0:
                raise ExecError("cannot create sandbox user", [r.stderr.decode()[-200:]])
        groups = _sudo("id", "-nG", USER).stdout.decode().split()
        if any(g in ("sudo", "admin", "wheel", "docker", "adm") for g in groups):
            raise ExecError("sandbox user has privileged groups", groups)
        for d, owner, mode in ((self.root, "root", "0755"), (self.work, USER, "0755"),
                               (self.trusted, "root", "0755"), (self.home, USER, "0700")):
            _sudo("mkdir", "-p", str(d))
            _sudo("chown", f"{owner}:{owner}" if owner == "root" else f"{USER}:{USER}", str(d))
            _sudo("chmod", mode, str(d))
        import pwd
        self.uid, self.gid = pwd.getpwnam(USER).pw_uid, pwd.getpwnam(USER).pw_gid

    def load_workspace(self, source: Path) -> None:
        """Copy a validated tree (no symlinks) into the sandbox work dir, owned by the sandbox user."""
        for p in Path(source).rglob("*"):
            if p.is_symlink():
                raise ExecError("symlink in workspace refused", [str(p.relative_to(source))])
        r = _sudo("cp", "-a", "--no-dereference", f"{source}/.", str(self.work))
        if r.returncode != 0:
            raise ExecError("cannot load workspace", [r.stderr.decode()[-200:]])
        # cp -a source/. preserves the source root mode, including 0700
        # on a TemporaryDirectory. Restore only the fixed workspace root
        # mode so the unprivileged supervisor can traverse/read reports.
        # The sandbox home and candidate descendants retain their modes.
        for args in (("chown", "-R", f"{USER}:{USER}", str(self.work)),
                     ("chmod", "0755", str(self.work))):
            if _sudo(*args).returncode:
                raise ExecError("cannot establish workspace ownership or mode")
        info = self.work.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != self.uid or info.st_gid != self.gid
                or stat.S_IMODE(info.st_mode) != 0o755):
            raise ExecError("workspace root ownership or mode mismatch")

    def load_trusted(self, name: str, data: bytes) -> Path:
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", name)
                or not isinstance(data, bytes) or len(data) > 64 * 1024 * 1024):
            raise ExecError("invalid trusted file")
        target = self.trusted / name
        # Use a private supervisor-owned source and verify the copy.
        try:
            with tempfile.TemporaryDirectory() as directory:
                source = Path(directory) / "payload"
                source.write_bytes(data)
                result = _sudo("install", "-m", "0644", "-o", "root", "-g", "root",
                               "--", str(source), str(target))
                if result.returncode:
                    raise ExecError("trusted file installation failed")
            info = target.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != 0o644 or info.st_size != len(data)
                    or target.read_bytes() != data):
                raise ExecError("trusted file verification failed")
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ExecError("trusted file unavailable after installation") from exc
        return target

    def load_trusted_tree(self, name: str, source: Path) -> Path:
        """Copy a prepared directory (no links or special files) into the trusted
        area: root-owned, never writable by the sandbox user and mounted read-only
        inside every sandbox run. Candidate children cannot rewrite it."""
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", name):
            raise ExecError("invalid trusted tree name")
        source, target = Path(source), self.trusted / name
        expected = 0
        for path in source.rglob("*"):
            info = path.lstat()
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                raise ExecError("link or special file in trusted tree", [str(path.relative_to(source))])
            expected += 1
        if target.exists() or target.is_symlink():
            raise ExecError("trusted tree already present")
        for args in (("install", "-d", "-m", "0755", "-o", "root", "-g", "root", "--", str(target)),
                     ("cp", "-a", "--no-dereference", f"{source}/.", str(target)),
                     ("chown", "-R", "root:root", str(target)),
                     ("chmod", "-R", "u+rwX,go+rX,go-w", str(target))):
            if _sudo(*args, timeout=600).returncode:
                raise ExecError("trusted tree installation failed")
        count = 0
        for directory, subdirs, files in os.walk(target, followlinks=False):
            for entry in subdirs + files:
                info = (Path(directory) / entry).lstat()
                if (info.st_uid != 0 or info.st_mode & 0o022
                        or not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode))):
                    raise ExecError("trusted tree verification failed")
                count += 1
        if count != expected:
            raise ExecError("trusted tree verification failed")
        return target

    def _path(self) -> str:
        return f"{self.path_prefix}:{SAFE_PATH}" if getattr(self, "path_prefix", None) else SAFE_PATH

    def _node_env(self) -> str:
        # With the pinned Node on PATH (conventional execution), every Node process
        # (npm, npx, Vitest, Vite, next build) must fit the sandbox RLIMIT_AS (6 GiB,
        # unchanged). V8's WebAssembly trap handler and glibc's per-thread malloc
        # arenas (native bundler threads) reserve address space until Vite's Wasm
        # lexer cannot instantiate. Measured on hosted runners: only both settings
        # together pass under the unchanged limit. The engine's direct Node calls
        # already pass --disable-wasm-trap-handler.
        return (" NODE_OPTIONS=--disable-wasm-trap-handler MALLOC_ARENA_MAX=2"
                if getattr(self, "path_prefix", None) else "")

    def _script(self, argv: list[str], cwd: Path, network: bool, *, local_ipc: bool = False) -> list[str]:
        if local_ipc and network:
            raise ExecError("local IPC requires an isolated network namespace")
        # A new network namespace has only its own loopback device, no host
        # interface or route. Gradle daemon/worker IPC requires loopback up.
        # Do not enable it for other commands or in the host namespace.
        loopback = "/usr/sbin/ip link set dev lo up && " if local_ipc else ""
        hide = " && ".join(f"mount -t tmpfs -o size=1m,mode=000 none {shlex.quote(p)}"
                           for p in self.hide if Path(p).is_dir())
        inner = (f"mount --make-rprivate / && {loopback}{hide + ' && ' if hide else ''}"
                 f"mount -t tmpfs -o size=512m,mode=1777 none /tmp && "
                 f"mount --bind {self.trusted} {self.trusted} && mount -o remount,bind,ro {self.trusted} && "
                 f"cd {shlex.quote(str(cwd))} && exec prlimit {' '.join(LIMITS)} -- "
                 f"setpriv --reuid={self.uid} --regid={self.gid} --clear-groups --no-new-privs "
                 f"--inh-caps=-all --bounding-set=-all --reset-env -- "
                 f"/usr/bin/env -i PATH={self._path()} HOME={self.home} LANG=C.UTF-8{self._node_env()} \"$@\"")
        ns = ["unshare", "--pid", "--fork", "--kill-child", "--mount-proc", "--mount", "--ipc", "--uts"]
        if not network:
            ns.append("--net")
        return ["sudo", "-n", *ns, "--", "/bin/sh", "-c", inner, "sandbox", *argv]

    def run(self, argv: list[str], cwd: str = ".", network: bool = False, timeout: int = 600,
            stdin: bytes | None = None) -> subprocess.CompletedProcess:
        target = (self.work / cwd).resolve()
        if not target.is_relative_to(self.work):
            raise ExecError("cwd escapes the workspace", [cwd])
        cmd = self._script(argv, target, network)
        try:
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError as exc:
            raise ExecError("sandboxed command could not start") from exc
        captured = {"stdout": bytearray(), "stderr": bytearray()}
        overflow = threading.Event()

        def drain(name, stream):
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    return
                remaining = MAX_CAPTURE_BYTES - len(captured[name])
                if remaining > 0:
                    captured[name].extend(chunk[:remaining])
                if len(chunk) > remaining:
                    overflow.set()

        readers = [threading.Thread(target=drain, args=(name, stream), daemon=True)
                   for name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr))]
        for reader in readers:
            reader.start()
        if stdin is not None:
            try:
                proc.stdin.write(stdin)
                proc.stdin.close()
            except BrokenPipeError:
                pass
        deadline = time.monotonic() + timeout
        try:
            while proc.poll() is None:
                if overflow.is_set():
                    _sudo("pkill", "-KILL", "-u", USER)
                    proc.kill()
                    proc.wait()
                    raise ExecError("sandboxed command exceeded captured output limit",
                                    [f"{MAX_CAPTURE_BYTES} bytes per stream"])
                if time.monotonic() >= deadline:
                    _sudo("pkill", "-KILL", "-u", USER)
                    proc.kill()
                    proc.wait()
                    raise ExecError("sandboxed command timed out", [f"{timeout}s"])
                time.sleep(0.01)
            for reader in readers:
                reader.join(timeout=5)
            if any(reader.is_alive() for reader in readers):
                raise ExecError("sandbox output reader did not stop")
            if overflow.is_set():
                raise ExecError("sandboxed command exceeded captured output limit",
                                [f"{MAX_CAPTURE_BYTES} bytes per stream"])
            return subprocess.CompletedProcess(cmd, proc.returncode,
                                               bytes(captured["stdout"]), bytes(captured["stderr"]))
        finally:
            for stream in (proc.stdout, proc.stderr):
                stream.close()

    def run_quiet(self, argv: list[str], cwd: str = ".", timeout: int = 600, *,
                  local_ipc: bool = False) -> int:
        """Offline execution with no unbounded candidate-controlled output capture."""
        target = (self.work / cwd).resolve()
        if not target.is_relative_to(self.work):
            raise ExecError("cwd escapes the workspace", [cwd])
        cmd = self._script(argv, target, False, local_ipc=local_ipc)
        try:
            return subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=timeout).returncode
        except subprocess.TimeoutExpired as exc:
            raise ExecError("sandboxed regression timed out") from exc
        finally:
            stopped = _sudo("pkill", "-KILL", "-u", USER)
            if stopped.returncode not in (0, 1):
                raise ExecError("cannot quiesce sandbox after regression")

    def popen(self, argv: list[str], cwd: str = ".") -> subprocess.Popen:
        target = (self.work / cwd).resolve()
        if not target.is_relative_to(self.work):
            raise ExecError("cwd escapes the workspace", [cwd])
        return subprocess.Popen(self._script(argv, target, False), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, close_fds=True)

    def stop_process(self, proc: subprocess.Popen) -> None:
        _sudo("pkill", "-KILL", "-u", USER, timeout=5)
        proc.wait(timeout=5)

    def collect(self, rel: str) -> bytes | None:
        """Read bounded untrusted bytes without following any workspace symlinks."""
        if (not isinstance(rel, str) or "\\" in rel
                or any(ord(c) < 32 or ord(c) == 127 for c in rel)
                or any(part in ("", ".", "..") for part in rel.split("/"))):
            raise ExecError("invalid relative report path")
        stopped = _sudo("pkill", "-KILL", "-u", USER)
        if stopped.returncode not in (0, 1):
            raise ExecError("cannot quiesce sandbox before report collection")
        # Do not resolve candidate paths or read them through a privileged
        # helper. Open each directory relative to its already-open parent.
        parts = rel.split("/")
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        limit = 20 * 1024 * 1024
        try:
            parent = os.open(self.work, directory_flags)
            try:
                for part in parts[:-1]:
                    child = os.open(part, directory_flags, dir_fd=parent)
                    os.close(parent)
                    parent = child
                fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=parent)
                with os.fdopen(fd, "rb") as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
                        return None
                    data = stream.read(limit + 1)
                    return data if len(data) <= limit else None
            finally:
                os.close(parent)
        except OSError:
            return None

    def destroy(self) -> None:
        _sudo("pkill", "-KILL", "-u", USER)
        _sudo("rm", "-rf", "--one-file-system", str(self.root))


class SandboxExecutor:
    """factory_adapters Executor that runs every command in the sandbox."""

    def __init__(self, sandbox: Sandbox, tools: dict[str, str]):
        self.sandbox, self.tools = sandbox, tools      # tool name -> absolute trusted path

    def execute(self, cmd: Command, workdir: Path) -> Outcome:
        exe = self.tools.get(cmd.argv[0])
        if exe is None:
            return Outcome(cmd, None, 0.0, f"tool not provided to the sandbox: {cmd.argv[0]}")
        from factory_adapters.run import core_file
        args = []
        for a in cmd.argv[1:]:
            if a.startswith("@core:"):            # trusted helper copied into the read-only trusted dir
                src = Path(core_file(a))
                a = str(self.sandbox.load_trusted(src.name, src.read_bytes()))
            args.append(a)
        cmd = replace(cmd, argv=(exe, *args))
        start = time.monotonic()
        try:
            if cmd.report:
                report = Path(cmd.report)
                directory = report if cmd.report_format == "junit-dir" else report.parent
                prepared = self.sandbox.run(["/usr/bin/mkdir", "-p", "--", str(directory)], cmd.cwd, timeout=30)
                if prepared.returncode != 0:
                    return Outcome(cmd, None, time.monotonic() - start, "cannot create sandbox report directory")
            proc = self.sandbox.run(list(cmd.argv), cmd.cwd, network=cmd.network, timeout=cmd.timeout)
        except ExecError as exc:
            return Outcome(cmd, None, time.monotonic() - start, str(exc))
        tail = (proc.stdout + proc.stderr).decode("utf-8", "replace")[-2000:]
        return Outcome(cmd, proc.returncode, time.monotonic() - start, "", tail)
