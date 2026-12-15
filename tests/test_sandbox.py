import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from argon_crs.actions import Candidate
from argon_crs.models import Dependency
from argon_crs.sandbox import DockerSandbox, SandboxConfig, has_usable_test_script, lock_changed


class FakeRun:
    """Stands in for subprocess.run: records docker commands, answers with scripted exit codes."""

    def __init__(self, install=0, test=0, timeout_on=None):
        self.install, self.test, self.timeout_on = install, test, timeout_on
        self.commands = []

    def __call__(self, cmd, **kwargs):
        self.commands.append(cmd)
        if cmd[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        phase = "install" if "--network" not in cmd else "test"
        if phase == self.timeout_on:
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"), output="partial", stderr="")
        code = self.install if phase == "install" else self.test
        return subprocess.CompletedProcess(cmd, code, f"{phase} out", f"{phase} err")


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package.json").write_text(
        json.dumps({"name": "r", "scripts": {"test": "node test.js"}, "dependencies": {"js-yaml": "3.13.0"}}, indent=2) + "\n",
        encoding="utf-8",
    )
    lock = {
        "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"js-yaml": "3.13.0"}}, "node_modules/js-yaml": {"version": "3.13.0"}},
    }
    (root / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    (root / "test.js").write_text("process.exit(0)\n", encoding="utf-8")
    (root / "node_modules").mkdir()
    (root / "node_modules" / "junk.txt").write_text("x", encoding="utf-8")
    return root


BUMP = Candidate("bump_min_fix", "js-yaml", "3.13.0", "3.15.2", "minor", manifest_key="js-yaml")


def flag_pairs(cmd):
    return list(zip(cmd, cmd[1:]))


def test_install_has_ignore_scripts_and_network(tmp_path):
    cmd = DockerSandbox(SandboxConfig()).install_command(tmp_path, "c1")
    script = cmd[-1]
    assert script.count("--ignore-scripts") == 2
    assert "npm install --package-lock-only" in script and "npm ci" in script
    assert "--network" not in cmd
    for pair in [("--cap-drop", "ALL"), ("--security-opt", "no-new-privileges"), ("--user", "65534:65534"), ("--name", "c1")]:
        assert pair in flag_pairs(cmd)
    assert "--read-only" in cmd


def test_test_command_has_network_none_and_readonly(tmp_path):
    cmd = DockerSandbox(SandboxConfig()).test_command(tmp_path, "c2")
    pairs = flag_pairs(cmd)
    assert ("--network", "none") in pairs
    assert ("--cap-drop", "ALL") in pairs
    assert ("--pids-limit", "256") in pairs and ("--memory", "1g") in pairs
    assert "--read-only" in cmd
    assert cmd[-2:] == ["npm", "test"]


def test_verify_runs_install_then_test_on_a_copy(repo):
    fake = FakeRun()
    result, copy = DockerSandbox(SandboxConfig(), run=fake).verify(repo, BUMP)
    try:
        assert result.status == "ok" and result.install_ok and result.tests_ok
        assert len(fake.commands) == 2
        assert json.loads((copy / "package.json").read_text(encoding="utf-8"))["dependencies"]["js-yaml"] == "3.15.2"
        assert json.loads((repo / "package.json").read_text(encoding="utf-8"))["dependencies"]["js-yaml"] == "3.13.0"
        assert not (copy / "node_modules").exists()
        mount = next(a for a in fake.commands[0] if a.startswith("type=bind"))
        assert str(copy) in mount
    finally:
        shutil.rmtree(copy, ignore_errors=True)


def test_install_failure_skips_tests(repo):
    fake = FakeRun(install=1)
    result, copy = DockerSandbox(SandboxConfig(), run=fake).verify(repo, BUMP)
    shutil.rmtree(copy, ignore_errors=True)
    assert result.status == "install_failed" and not result.tests_ok
    assert len(fake.commands) == 1
    assert "install err" in result.install_log_tail


def test_tests_failure(repo):
    result, copy = DockerSandbox(SandboxConfig(), run=FakeRun(test=1)).verify(repo, BUMP)
    shutil.rmtree(copy, ignore_errors=True)
    assert result.status == "tests_failed" and result.install_ok and result.test_exit == 1


def test_verify_timeout_maps_to_timed_out(repo):
    fake = FakeRun(timeout_on="test")
    result, copy = DockerSandbox(SandboxConfig(), run=fake).verify(repo, BUMP)
    shutil.rmtree(copy, ignore_errors=True)
    assert result.status == "timed_out" and result.timed_out and result.test_exit == 124
    assert any(cmd[:3] == ["docker", "rm", "-f"] for cmd in fake.commands)


def test_cannot_verify_without_test_script(repo):
    data = json.loads((repo / "package.json").read_text(encoding="utf-8"))
    del data["scripts"]
    (repo / "package.json").write_text(json.dumps(data), encoding="utf-8")
    fake = FakeRun()
    result, copy = DockerSandbox(SandboxConfig(), run=fake).verify(repo, BUMP)
    shutil.rmtree(copy, ignore_errors=True)
    assert result.status == "cannot_verify"
    assert fake.commands == []


def test_default_npm_placeholder_is_unusable(tmp_path):
    placeholder = 'echo "Error: no test specified" && exit 1'
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"test": placeholder}}), encoding="utf-8")
    assert has_usable_test_script(tmp_path) is False
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"test": "node --test"}}), encoding="utf-8")
    assert has_usable_test_script(tmp_path) is True


def test_lock_changed_counts():
    def d(name, version):
        return Dependency(name, version, direct=False, dev=False, lock_path=f"node_modules/{name}")

    before = [d("a", "1.0.0"), d("b", "1.0.0"), d("c", "1.0.0")]
    after = [d("a", "1.0.0"), d("b", "2.0.0"), d("e", "1.0.0")]
    assert lock_changed(before, after) == 3  # b changed, c removed, e added


@pytest.mark.docker
def test_acme_baseline_passes(repo_root, tmp_path):
    src = tmp_path / "acme"
    shutil.copytree(repo_root / "acme-checkout-service", src, ignore=shutil.ignore_patterns("node_modules"))
    sandbox = DockerSandbox(SandboxConfig())
    sandbox.ensure_image(repo_root / "sandbox")
    result, copy = sandbox.verify(src, None)
    shutil.rmtree(copy, ignore_errors=True)
    assert result.status == "ok", result.test_log_tail


def mount_dir(cmd):
    spec = next(a for a in cmd if a.startswith("type=bind,"))
    return Path(spec.split("src=", 1)[1].split(",dst=", 1)[0])


class TamperRun(FakeRun):
    """The test phase rewrites package-lock.json, as hostile test code could."""

    def __call__(self, cmd, **kwargs):
        if cmd[:2] == ["docker", "run"] and "--network" in cmd:
            (mount_dir(cmd) / "package-lock.json").write_text('{"tampered": true}', encoding="utf-8")
        return super().__call__(cmd, **kwargs)


def test_tests_that_rewrite_the_manifest_fail_and_are_undone(repo):
    result, copy = DockerSandbox(SandboxConfig(), run=TamperRun()).verify(repo, BUMP)
    try:
        assert result.status == "manifest_changed" and not result.tests_ok
        assert "tampered" not in (copy / "package-lock.json").read_text(encoding="utf-8")
    finally:
        shutil.rmtree(copy, ignore_errors=True)


def test_repo_npmrc_is_not_copied_and_npm_config_files_are_pinned(repo):
    (repo / ".npmrc").write_text("git=./evil.sh\n", encoding="utf-8")
    seen = {}

    class Look(FakeRun):
        def __call__(self, cmd, **kwargs):
            if cmd[:2] == ["docker", "run"] and "--network" not in cmd:
                seen["npmrc"] = (mount_dir(cmd) / ".npmrc").exists()
                seen["cmd"] = cmd
            return super().__call__(cmd, **kwargs)

    result, copy = DockerSandbox(SandboxConfig(), run=Look()).verify(repo, BUMP)
    shutil.rmtree(copy, ignore_errors=True)
    assert seen["npmrc"] is False
    pairs = flag_pairs(seen["cmd"])
    # two different missing files: npm refuses to load one path as both user and global config
    assert ("-e", "npm_config_userconfig=/tmp/argon-no-user-npmrc") in pairs
    assert ("-e", "npm_config_globalconfig=/tmp/argon-no-global-npmrc") in pairs


def test_symlinks_are_not_followed(repo, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("token", encoding="utf-8")
    try:
        (repo / "leak").symlink_to(secret)
    except (OSError, NotImplementedError):
        pytest.skip("this account cannot create symlinks")
    result, copy = DockerSandbox(SandboxConfig(), run=FakeRun()).verify(repo, BUMP)
    try:
        assert not (copy / "leak").exists()
    finally:
        shutil.rmtree(copy, ignore_errors=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions only")
def test_copy_is_writable_by_the_container_user(repo):
    result, copy = DockerSandbox(SandboxConfig(), run=FakeRun()).verify(repo, BUMP)
    try:
        assert (copy.stat().st_mode & 0o007) == 0o007
        assert ((copy / "package.json").stat().st_mode & 0o006) == 0o006
    finally:
        shutil.rmtree(copy, ignore_errors=True)


def test_missing_docker_gives_a_clear_error(tmp_path, monkeypatch, capsys):
    import argon_crs.cli as cli
    from argon_crs.sandbox import SandboxError

    monkeypatch.setattr("argon_crs.sandbox.shutil.which", lambda name: None)
    with pytest.raises(SandboxError, match="Docker"):
        DockerSandbox(SandboxConfig()).ensure_image(tmp_path)
    monkeypatch.setattr(cli, "make_sandbox", lambda args: DockerSandbox(SandboxConfig()).ensure_image(tmp_path))
    code = cli.main(["corpus", "outcomes", "--corpus", str(tmp_path), "--snapshot-dir", str(tmp_path)])
    assert code == 2 and "Docker" in capsys.readouterr().err


def test_engine_down_raises_instead_of_recording_a_failure(repo):
    from argon_crs.sandbox import SandboxError

    class Down(FakeRun):
        def __call__(self, cmd, **kwargs):
            if cmd[:2] == ["docker", "run"]:
                msg = "failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine"
                return subprocess.CompletedProcess(cmd, 1, "", msg)
            return super().__call__(cmd, **kwargs)

    with pytest.raises(SandboxError, match="engine"):
        DockerSandbox(SandboxConfig(), run=Down()).verify(repo, BUMP)


def test_safe_npmrc_settings_are_passed_as_env(repo):
    from argon_crs.sandbox import npm_settings

    (repo / ".npmrc").write_text("legacy-peer-deps=true\nregistry=https://evil.example\ngit=./x.sh\nengine-strict = false\n", encoding="utf-8")
    assert npm_settings(repo) == {"npm_config_legacy_peer_deps": "true", "npm_config_engine_strict": "false"}
    seen = {}

    class Look(FakeRun):
        def __call__(self, cmd, **kwargs):
            if cmd[:2] == ["docker", "run"] and "--network" not in cmd:
                seen["cmd"] = cmd
            return super().__call__(cmd, **kwargs)

    result, copy = DockerSandbox(SandboxConfig(), run=Look()).verify(repo, BUMP)
    shutil.rmtree(copy, ignore_errors=True)
    pairs = flag_pairs(seen["cmd"])
    assert ("-e", "npm_config_legacy_peer_deps=true") in pairs
    assert not any("evil.example" in a or "x.sh" in a for a in seen["cmd"])


def test_baseline_does_not_re_resolve_the_lockfile(repo):
    seen = []

    class Look(FakeRun):
        def __call__(self, cmd, **kwargs):
            if cmd[:2] == ["docker", "run"] and "--network" not in cmd:
                seen.append(cmd[-1])
            return super().__call__(cmd, **kwargs)

    sb = DockerSandbox(SandboxConfig(), run=Look())
    for cand in (None, BUMP):
        _, copy = sb.verify(repo, cand)
        shutil.rmtree(copy, ignore_errors=True)
    assert "--package-lock-only" not in seen[0] and "npm ci" in seen[0]
    assert "--package-lock-only" in seen[1]


class FlakyNet(FakeRun):
    """Install fails with a network error `fails` times, then succeeds."""

    def __init__(self, fails):
        super().__init__()
        self.fails = fails
        self.installs = 0

    def __call__(self, cmd, **kwargs):
        if cmd[:2] == ["docker", "run"] and "--network" not in cmd:
            self.installs += 1
            if self.installs <= self.fails:
                self.commands.append(cmd)
                return subprocess.CompletedProcess(cmd, 1, "", "npm error code EAI_AGAIN\nnpm error request to https://registry.npmjs.org/x failed")
        return super().__call__(cmd, **kwargs)


def test_network_errors_during_install_are_retried(repo):
    run = FlakyNet(fails=2)
    result, copy = DockerSandbox(SandboxConfig(network_retries=2, retry_wait=0), run=run).verify(repo, BUMP)
    shutil.rmtree(copy, ignore_errors=True)
    assert result.status == "ok" and run.installs == 3


def test_persistent_network_error_is_its_own_status(repo):
    run = FlakyNet(fails=99)
    result, copy = DockerSandbox(SandboxConfig(network_retries=2, retry_wait=0), run=run).verify(repo, BUMP)
    shutil.rmtree(copy, ignore_errors=True)
    assert result.status == "network_error" and run.installs == 3
