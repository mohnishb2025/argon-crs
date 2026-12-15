import json
import shutil
import tempfile
from pathlib import Path

import pytest

from argon_crs.actions import Candidate
from argon_crs.corpus.outcomes import collect_outcomes, load_outcomes
from argon_crs.models import Advisory, Dependency, PackageInfo
from argon_crs.policy.base import DecisionContext
from argon_crs.reachability import Reachability
from argon_crs.scanner import Finding
from test_pipeline import run_result


class FakeSandbox:
    """Baseline (candidate None) status per repo; candidate status per (repo, action)."""

    def __init__(self, baseline=None, outcomes=None):
        self.baseline = baseline or {}
        self.outcomes = outcomes or {}
        self.calls = []

    def verify(self, repo, candidate):
        copy = Path(tempfile.mkdtemp(prefix="argon-")) / "repo"
        shutil.copytree(repo, copy)
        if candidate is None:
            self.calls.append((repo.name, "baseline"))
            return run_result(self.baseline.get(repo.name, "ok"), lock_changed=0), copy
        lock = json.loads((copy / "package-lock.json").read_text(encoding="utf-8"))
        key = f"node_modules/{candidate.manifest_key}"
        if candidate.action == "remove_unused":
            lock["packages"].pop(key, None)
        else:
            lock["packages"][key]["version"] = candidate.to_version
        (copy / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
        self.calls.append((repo.name, candidate.action))
        return run_result(self.outcomes.get((repo.name, candidate.action), "ok"), lock_changed=2), copy


@pytest.fixture
def corpus(tmp_path):
    for name in ("repo-001", "repo-002"):
        repo = tmp_path / "repos" / name
        repo.mkdir(parents=True)
        (repo / "package.json").write_text(json.dumps({"dependencies": {"a": "1.0.0"}}), encoding="utf-8")
        lock = {"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "1.0.0"}}, "node_modules/a": {"version": "1.0.0"}}}
        (repo / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    return tmp_path


ADV = Advisory("GHSA-a", (), "", "HIGH", ({"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]},), ())


def contexts_for(repo):
    dep = Dependency("a", "1.0.0", direct=True, dev=False, lock_path="node_modules/a")
    f = Finding(dep, [ADV], PackageInfo("a", ("1.0.0", "1.1.0", "1.2.0"), "1.2.0"), [], "1.2.0", "1.2.0", True)
    cands = [
        Candidate("bump_min_same_major", "a", "1.0.0", "1.2.0", "minor", merged=("bump_min_fix", "bump_latest"), manifest_key="a"),
        Candidate("remove_unused", "a", "1.0.0", None, "none", manifest_key="a"),
        Candidate("suppress", "a", "1.0.0", None, "none", manifest_key="a"),
    ]
    return [DecisionContext(f, Reachability("not_imported", True, True), cands)]


def test_collects_rows_and_vuln_removed(corpus):
    out = corpus / "outcomes.jsonl"
    sandbox = FakeSandbox(outcomes={("repo-002", "bump_min_same_major"): "tests_failed"})
    collect_outcomes(corpus, sandbox, out, contexts_for, workers=1)
    rows = load_outcomes(out)
    bump = rows[("repo-001", "a", "bump_min_same_major")]
    assert bump["status"] == "ok" and bump["vuln_removed"] is True and bump["lock_changed"] == 2
    assert bump["merged"] == ["bump_min_fix", "bump_latest"] and bump["distance"] == "minor"
    assert rows[("repo-001", "a", "remove_unused")]["vuln_removed"] is True
    assert rows[("repo-002", "a", "bump_min_same_major")]["status"] == "tests_failed"
    assert rows[("repo-001", "", "baseline")]["status"] == "ok"  # baseline is per repo


def test_suppress_written_without_run(corpus):
    sandbox = FakeSandbox()
    collect_outcomes(corpus, sandbox, corpus / "o.jsonl", contexts_for, workers=1)
    assert ("repo-001", "suppress") not in sandbox.calls
    row = load_outcomes(corpus / "o.jsonl")[("repo-001", "a", "suppress")]
    assert row["status"] == "not_run" and row["vuln_removed"] is False


def test_resume_skips_done_keys(corpus):
    out = corpus / "o.jsonl"
    collect_outcomes(corpus, FakeSandbox(), out, contexts_for, workers=1)
    again = FakeSandbox()
    collect_outcomes(corpus, again, out, contexts_for, workers=1)
    assert again.calls == []
    assert len(out.read_text(encoding="utf-8").splitlines()) == 8  # 2 repos x (baseline + 3 actions)


def test_failed_baseline_excluded(corpus):
    sandbox = FakeSandbox(baseline={"repo-002": "tests_failed"})
    collect_outcomes(corpus, sandbox, corpus / "o.jsonl", contexts_for, workers=2)
    excluded = json.loads((corpus / "excluded.json").read_text(encoding="utf-8"))
    assert [e["repo"] for e in excluded] == ["repo-002"]
    assert not any(c[0] == "repo-002" and c[1] != "baseline" for c in sandbox.calls)


def test_only_repos_listed_in_splits_are_used(corpus):
    from argon_crs.corpus.outcomes import corpus_repos

    assert [p.name for p in corpus_repos(corpus)] == ["repo-001", "repo-002"]  # no splits.json: all repos
    (corpus / "splits.json").write_text(json.dumps({"realworld": ["repo-002"]}), encoding="utf-8")
    assert [p.name for p in corpus_repos(corpus)] == ["repo-002"]
    sandbox = FakeSandbox()
    collect_outcomes(corpus, sandbox, corpus / "o.jsonl", contexts_for, workers=1)
    assert {c[0] for c in sandbox.calls} == {"repo-002"}


def test_network_errors_are_not_recorded(corpus):
    sandbox = FakeSandbox(outcomes={("repo-001", "bump_min_same_major"): "network_error"})
    out = corpus / "o.jsonl"
    collect_outcomes(corpus, sandbox, out, contexts_for, workers=1)
    rows = load_outcomes(out)
    assert ("repo-001", "a", "bump_min_same_major") not in rows  # left for a later run to retry
    assert ("repo-001", "a", "remove_unused") in rows
