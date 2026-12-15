import json
import subprocess

import pytest

from argon_crs.pr import open_pr, pr_title, render_pr_body
from test_pipeline import FakeSandbox
from test_scanner import acme, snapshot_dir  # noqa: F401  (pytest fixtures)


@pytest.fixture
def fixed(acme, snapshot_dir, repo_root):  # noqa: F811
    from argon_crs.advisories import SnapshotSource
    from argon_crs.kev import load_kev
    from argon_crs.pipeline import run_fix
    from argon_crs.policy.baselines import RulePolicy
    from argon_crs.reachability import analyze, load_symbols
    from argon_crs.registry import SnapshotRegistry
    from argon_crs.scanner import scan

    result = scan(acme, SnapshotSource(snapshot_dir / "osv.json"), SnapshotRegistry(snapshot_dir / "npm.json"), load_kev(snapshot_dir / "kev.json"))
    reach = analyze(acme, result.findings, load_symbols(repo_root / "data" / "vulnerable_symbols.json"))
    sandbox = FakeSandbox({("js-yaml", "bump_min_same_major"): "ok", ("lodash", "remove_unused"): "ok"})
    return result, reach, run_fix(acme, result, reach, RulePolicy(), sandbox)


@pytest.mark.node
def test_body_has_evidence(fixed):
    body = render_pr_body(*fixed)
    assert "https://osv.dev/vulnerability/GHSA-8j8c-7jfh-h6hx" in body
    assert "checkout.js:5" in body
    assert "3.13.0 -> 3.15.2" in body
    assert "Decisions were made by code, not by a language model." in body
    assert "CVE-2019-10766" not in body


@pytest.mark.node
def test_title_names_packages(fixed):
    assert pr_title(fixed[2]) == "Fix vulnerable dependencies: js-yaml, lodash"


class Recorder:
    def __init__(self):
        self.commands = []

    def __call__(self, cmd, **kwargs):
        self.commands.append(cmd)
        out = "https://github.com/o/r/pull/1\n" if cmd[:3] == ["gh", "pr", "create"] else ""
        return subprocess.CompletedProcess(cmd, 0, out, "")


@pytest.fixture
def patch_dir(tmp_path):
    d = tmp_path / "out"
    d.mkdir()
    (d / "package.json").write_text(json.dumps({"dependencies": {"js-yaml": "3.15.2"}}), encoding="utf-8")
    (d / "package-lock.json").write_text("{}", encoding="utf-8")
    return d


def test_refuses_without_confirm(tmp_path, patch_dir):
    run = Recorder()
    with pytest.raises(PermissionError, match="confirm"):
        open_pr(tmp_path, patch_dir, "t", "b", combined_ok=True, confirm=False, run=run)
    assert run.commands == []


def test_refuses_when_tests_did_not_pass(tmp_path, patch_dir):
    run = Recorder()
    with pytest.raises(PermissionError, match="tests"):
        open_pr(tmp_path, patch_dir, "t", "b", combined_ok=False, confirm=True, run=run)
    assert run.commands == []


def test_opens_pr_on_allowed_path(tmp_path, patch_dir):
    repo = tmp_path / "target"
    repo.mkdir()
    run = Recorder()
    url = open_pr(repo, patch_dir, "Fix vulnerable dependencies: js-yaml", "body text", combined_ok=True, confirm=True, run=run)
    assert url == "https://github.com/o/r/pull/1"
    names = [c[:2] for c in run.commands]
    switch = next(c for c in run.commands if c[:3] == ["git", "switch", "-c"])
    assert switch[3].startswith("argon/fix-")
    assert names.index(["git", "status"]) < run.commands.index(switch)  # checks for local edits first
    assert ["git", "push"] in names and ["gh", "pr"] in names
    gh = next(c for c in run.commands if c[:3] == ["gh", "pr", "create"])
    assert "--body-file" in gh
    assert json.loads((repo / "package.json").read_text(encoding="utf-8")) == {"dependencies": {"js-yaml": "3.15.2"}}


@pytest.mark.node
def test_cli_fix_open_pr_requires_typed_name(acme, snapshot_dir, tmp_path, monkeypatch):  # noqa: F811
    import argon_crs.cli as cli

    fake = FakeSandbox({("js-yaml", "bump_min_same_major"): "ok", ("lodash", "remove_unused"): "ok"})
    monkeypatch.setattr(cli, "make_sandbox", lambda args: fake)
    calls = []
    monkeypatch.setattr(cli, "open_pr", lambda *a, **k: calls.append(k) or "https://example/pull/1")
    monkeypatch.setattr("builtins.input", lambda prompt: "wrong-name")
    out = tmp_path / "out"
    code = cli.main(["fix", str(acme), "--snapshot-dir", str(snapshot_dir), "--out", str(out), "--open-pr"])
    assert code == 1 and calls == []
    assert (out / "pr-body.md").exists()

    monkeypatch.setattr("builtins.input", lambda prompt: acme.name)
    assert cli.main(["fix", str(acme), "--snapshot-dir", str(snapshot_dir), "--out", str(out), "--open-pr"]) == 0
    assert calls and calls[0]["confirm"] is True and calls[0]["combined_ok"] is True


@pytest.mark.node
def test_cli_open_pr_rejects_empty_answer_for_dot_path(acme, snapshot_dir, tmp_path, monkeypatch):  # noqa: F811
    import argon_crs.cli as cli

    fake = FakeSandbox({("js-yaml", "bump_min_same_major"): "ok", ("lodash", "remove_unused"): "ok"})
    monkeypatch.setattr(cli, "make_sandbox", lambda args: fake)
    calls = []
    monkeypatch.setattr(cli, "open_pr", lambda *a, **k: calls.append(k) or "url")
    monkeypatch.setattr("builtins.input", lambda prompt: "")
    monkeypatch.chdir(acme)
    assert cli.main(["fix", ".", "--snapshot-dir", str(snapshot_dir), "--out", str(tmp_path / "o"), "--open-pr"]) == 1
    assert calls == []


def test_open_pr_commits_only_manifest_files_and_restores_branch(tmp_path, patch_dir):
    repo = tmp_path / "target"
    repo.mkdir()

    class Git(Recorder):
        def __call__(self, cmd, **kwargs):
            if cmd[:3] == ["git", "rev-parse", "--abbrev-ref"]:
                self.commands.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, "main\n", "")
            return super().__call__(cmd, **kwargs)

    run = Git()
    open_pr(repo, patch_dir, "t", "b", combined_ok=True, confirm=True, run=run)
    commit = next(c for c in run.commands if c[:2] == ["git", "commit"])
    assert commit[-3:] == ["--", "package.json", "package-lock.json"]
    assert run.commands[-1] == ["git", "switch", "main"]


def test_open_pr_refuses_local_changes_to_manifest(tmp_path, patch_dir):
    repo = tmp_path / "target"
    repo.mkdir()

    class Dirty(Recorder):
        def __call__(self, cmd, **kwargs):
            if cmd[:3] == ["git", "status", "--porcelain"]:
                self.commands.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, " M package.json\n", "")
            return super().__call__(cmd, **kwargs)

    run = Dirty()
    with pytest.raises(PermissionError, match="uncommitted"):
        open_pr(repo, patch_dir, "t", "b", combined_ok=True, confirm=True, run=run)
    assert not any(c[:2] == ["git", "switch"] for c in run.commands)
