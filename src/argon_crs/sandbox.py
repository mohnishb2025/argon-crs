"""Two-phase Docker verification of a candidate fix, on a throwaway copy of the repository.

Adapted from the hardened sandbox in the author's `repair_loop` project.

1. Install: network on (the registry is needed), `--ignore-scripts`, so no package or
   repository code runs. Updates package-lock.json, then `npm ci`.
2. Test: `--network none`, read-only root filesystem, all capabilities dropped,
   no-new-privileges, non-root user, CPU/memory/PID limits, wall-clock timeout.
   Runs the repository's own `npm test`.

Install scripts are skipped, so packages that need a native build cannot be verified.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from .actions import Candidate, apply
from .lockfile import LockfileError, parse_lockfile
from .models import Dependency

NPM_DEFAULT_TEST = 'echo "Error: no test specified" && exit 1'
LOG_TAIL = 4000
CI_SCRIPT = "npm ci --ignore-scripts --no-audit --no-fund"
INSTALL_SCRIPT = "npm install --package-lock-only --ignore-scripts --no-audit --no-fund && " + CI_SCRIPT
# The repository's .npmrc is never copied. These boolean settings are the only ones passed through,
# because projects depend on them to install at all and they cannot point npm at other code.
SAFE_NPMRC_KEYS = ("legacy-peer-deps", "strict-peer-deps", "engine-strict", "auto-install-peers")


@dataclass(frozen=True)
class SandboxConfig:
    image: str = "argon-sandbox:1"
    cpus: float = 1.0
    memory: str = "1g"
    pids_limit: int = 256
    tmpfs_size: str = "512m"
    install_timeout: int = 300
    test_timeout: int = 300
    npm_cache_volume: str | None = None  # named volume for the install step only; None = fresh cache each run
    network_retries: int = 2  # install retries after a registry/network error
    retry_wait: float = 120.0  # seconds before each retry


@dataclass(frozen=True)
class RunResult:
    install_ok: bool
    tests_ok: bool
    install_exit: int
    test_exit: int
    timed_out: bool
    duration_s: float
    install_log_tail: str
    test_log_tail: str
    lock_changed: int
    status: str  # ok | install_failed | tests_failed | timed_out | cannot_verify | manifest_changed | network_error


def has_usable_test_script(repo: Path) -> bool:
    try:
        scripts = json.loads((Path(repo) / "package.json").read_text(encoding="utf-8")).get("scripts") or {}
    except (OSError, json.JSONDecodeError):
        return False
    test = (scripts.get("test") or "").strip()
    return bool(test) and test != NPM_DEFAULT_TEST


def lock_changed(before: list[Dependency], after: list[Dependency]) -> int:
    """Number of package names whose set of installed versions differs."""

    def versions(deps: list[Dependency]) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for d in deps:
            out.setdefault(d.name, set()).add(d.version)
        return out

    b, a = versions(before), versions(after)
    return sum(1 for name in set(b) | set(a) if b.get(name) != a.get(name))


def _tail(*parts: str | bytes | None) -> str:
    text = "".join(p.decode("utf-8", "replace") if isinstance(p, bytes) else (p or "") for p in parts)
    return text[-LOG_TAIL:]


class SandboxError(RuntimeError):
    pass


MANIFEST_FILES = ("package.json", "package-lock.json")
# Never copied into the sandbox: version control, installed packages, and npm config files that
# can point npm at other executables or registries during the networked install step.
COPY_IGNORE = (".git", "node_modules", ".npmrc", ".yarnrc", ".yarnrc.yml")


def copy_repo(repo: Path, dest: Path) -> None:
    """Copy the repository without following or copying symbolic links (a link could expose host files)."""

    def ignore(directory: str, names: list[str]) -> set[str]:
        skipped = {n for n in names if n in COPY_IGNORE}
        return skipped | {n for n in names if os.path.islink(os.path.join(directory, n))}

    shutil.copytree(repo, dest, ignore=ignore)
    if os.name == "posix":  # the container runs as uid 65534, which must be able to write the copy
        for root, dirs, files in os.walk(dest):
            for name in dirs + files:
                path = os.path.join(root, name)
                os.chmod(path, os.stat(path).st_mode | 0o777 if name in dirs else os.stat(path).st_mode | 0o666)
        os.chmod(dest, os.stat(dest).st_mode | 0o777)


ENGINE_DOWN = ("failed to connect to the docker api", "cannot connect to the docker daemon",
               "error during connect", "docker daemon is not running")


NETWORK_ERRORS = ("enotfound", "eai_again", "econnreset", "etimedout", "econnrefused", "socket hang up",
                  "getaddrinfo", "network request to", "network connectivity")


def _network_error(log: str) -> bool:
    text = log.lower()
    return any(marker in text for marker in NETWORK_ERRORS)


def _engine_down(log: str) -> bool:
    text = log.lower()
    return any(marker in text for marker in ENGINE_DOWN)


def _snapshot(copy: Path) -> dict[str, bytes]:
    return {name: (copy / name).read_bytes() for name in MANIFEST_FILES if (copy / name).exists()}


def npm_settings(repo: Path) -> dict[str, str]:
    """Allow-listed true/false settings from the repository's .npmrc, as npm_config_* environment variables."""
    path = Path(repo) / ".npmrc"
    if not path.exists():
        return {}
    out = {}
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        key, sep, value = line.partition("=")
        key, value = key.strip(), value.strip().lower()
        if sep and key in SAFE_NPMRC_KEYS and value in ("true", "false"):
            out["npm_config_" + key.replace("-", "_")] = value
    return out


def remove_copy(path: Path) -> None:
    """Delete a copy made by `verify`, including its temporary parent folder."""
    path = Path(path)
    target = path.parent if path.parent.name.startswith("argon-") else path
    shutil.rmtree(target, ignore_errors=True)


class DockerSandbox:
    def __init__(self, config: SandboxConfig, run=subprocess.run, docker: str = "docker") -> None:
        self.config = config
        self.run = run
        self.docker = docker

    def _base(self, workdir: Path, name: str) -> list[str]:
        c = self.config
        return [
            self.docker, "run", "--rm", "--name", name,
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--user", "65534:65534",
            "--read-only",
            "--tmpfs", f"/tmp:rw,nosuid,size={c.tmpfs_size}",
            "--cpus", str(c.cpus),
            "--memory", c.memory,
            "--pids-limit", str(c.pids_limit),
            "-e", "HOME=/tmp",
            "-e", "CI=true",
            "-e", "npm_config_userconfig=/tmp/argon-no-user-npmrc",  # missing files: no npm config is loaded
            "-e", "npm_config_globalconfig=/tmp/argon-no-global-npmrc",
            "--mount", f"type=bind,src={Path(workdir).resolve()},dst=/workspace",
            "--workdir", "/workspace",
        ]

    def install_command(self, workdir: Path, name: str, resolve: bool = True,
                        settings: dict[str, str] | None = None) -> list[str]:
        """`resolve=False` (no change to package.json) installs the committed lockfile as it is."""
        cmd = self._base(workdir, name)
        for key, value in sorted((settings or {}).items()):
            cmd += ["-e", f"{key}={value}"]
        if self.config.npm_cache_volume:
            cmd += ["--mount", f"type=volume,src={self.config.npm_cache_volume},dst=/cache", "-e", "npm_config_cache=/cache"]
        else:
            cmd += ["-e", "npm_config_cache=/tmp/.npm"]
        return cmd + [self.config.image, "sh", "-c", INSTALL_SCRIPT if resolve else CI_SCRIPT]

    def test_command(self, workdir: Path, name: str) -> list[str]:
        return self._base(workdir, name) + ["--network", "none", "-e", "npm_config_cache=/tmp/.npm", self.config.image, "npm", "test"]

    def ensure_image(self, dockerfile_dir: Path) -> "DockerSandbox":
        """Check Docker is usable and build the runner image if it is missing."""
        if shutil.which(self.docker) is None:
            raise SandboxError("Docker was not found on PATH. Install Docker Desktop (or another Docker engine), "
                               "start it, then open a new terminal.")
        info = self.run([self.docker, "info"], capture_output=True, text=True, check=False)
        if info.returncode != 0:
            raise SandboxError("Docker is installed but its engine is not running. Start Docker Desktop and retry.")
        inspect = self.run([self.docker, "image", "inspect", self.config.image], capture_output=True, text=True, check=False)
        if inspect.returncode != 0:
            self.run([self.docker, "build", "-t", self.config.image, str(dockerfile_dir)], check=True)
        return self

    def _phase(self, cmd: list[str], name: str, timeout: int) -> tuple[int, str, bool]:
        try:
            done = self.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
            log = _tail(done.stdout, done.stderr)
            if done.returncode != 0 and _engine_down(log):
                # The Docker engine itself is unavailable: that says nothing about the candidate, so do not record it.
                raise SandboxError("the Docker engine stopped responding; start Docker Desktop and rerun (results so far are kept)")
            return done.returncode, log, False
        except subprocess.TimeoutExpired as exc:
            self.run([self.docker, "rm", "-f", name], capture_output=True, text=True, check=False)
            return 124, _tail(exc.output, exc.stderr, f"\ntimed out after {timeout}s"), True

    def verify(self, repo: Path, candidate: Candidate | list[Candidate] | None) -> tuple[RunResult, Path]:
        """Copy `repo`, apply the candidate(s) (None = baseline), install, test. Caller removes the copy."""
        started = time.monotonic()
        copy = Path(tempfile.mkdtemp(prefix="argon-")) / "repo"
        copy_repo(repo, copy)
        for c in candidate if isinstance(candidate, list) else ([candidate] if candidate else []):
            apply(c, copy)

        def result(**kw) -> RunResult:
            base = dict(install_ok=False, tests_ok=False, install_exit=-1, test_exit=-1, timed_out=False,
                        install_log_tail="", test_log_tail="", lock_changed=0)
            base.update(kw)
            return RunResult(duration_s=round(time.monotonic() - started, 2), **base)

        if not has_usable_test_script(copy):
            return result(status="cannot_verify", test_log_tail="no usable `test` script in package.json"), copy

        tag = uuid.uuid4().hex[:12]
        for attempt in range(self.config.network_retries + 1):
            name = f"argon-install-{tag}-{attempt}"
            install_exit, install_log, install_to = self._phase(
                self.install_command(copy, name, resolve=candidate is not None, settings=npm_settings(repo)),
                name, self.config.install_timeout,
            )
            if install_exit == 0 or install_to or not _network_error(install_log):
                break
            if attempt < self.config.network_retries:
                time.sleep(self.config.retry_wait)  # the registry or the connection was down; try again
        if install_exit != 0:
            if not install_to and _network_error(install_log):
                status = "network_error"  # says nothing about the candidate
            else:
                status = "timed_out" if install_to else "install_failed"
            return result(install_exit=install_exit, timed_out=install_to, install_log_tail=install_log, status=status), copy

        try:
            changed = lock_changed(parse_lockfile(repo), parse_lockfile(copy))
        except LockfileError:
            changed = 0
        installed = _snapshot(copy)  # what the install step produced; this is what a PR would ship
        test_exit, test_log, test_to = self._phase(
            self.test_command(copy, f"argon-test-{tag}"), f"argon-test-{tag}", self.config.test_timeout
        )
        status = "ok" if test_exit == 0 else ("timed_out" if test_to else "tests_failed")
        if _snapshot(copy) != installed:
            for name, data in installed.items():
                (copy / name).write_bytes(data)
            status = "manifest_changed"
            test_log = _tail(test_log, "\npackage.json or package-lock.json changed during the tests; result rejected")
        return result(
            install_ok=True, tests_ok=status == "ok", install_exit=0, test_exit=test_exit, timed_out=test_to,
            install_log_tail=install_log, test_log_tail=test_log, lock_changed=changed, status=status,
        ), copy
