import json
import shutil
import tempfile
from pathlib import Path

import pytest

from argon_crs.actions import apply
from argon_crs.models import Advisory, Dependency, PackageInfo
from argon_crs.pipeline import run_fix
from argon_crs.policy.baselines import AlwaysPolicy, RulePolicy
from argon_crs.reachability import Reachability
from argon_crs.sandbox import RunResult
from argon_crs.scanner import Finding, ScanResult


def run_result(status, lock_changed=1):
    ok = status == "ok"
    return RunResult(
        install_ok=status in ("ok", "tests_failed"), tests_ok=ok, install_exit=0, test_exit=0 if ok else 1,
        timed_out=status == "timed_out", duration_s=0.1, install_log_tail="", test_log_tail=f"{status} log",
        lock_changed=lock_changed, status=status,
    )


class FakeSandbox:
    """Scripted outcomes keyed by (package, action); the combined run is keyed by 'combined'.

    Like the real sandbox it applies candidates to a copy and writes the resulting
    versions into the copy's package-lock.json.
    """

    def __init__(self, outcomes, combined="ok", baseline="ok"):
        self.outcomes, self.combined, self.baseline = outcomes, combined, baseline
        self.calls = []

    def verify(self, repo, candidate):
        copy = Path(tempfile.mkdtemp(prefix="argon-")) / "repo"
        shutil.copytree(repo, copy)
        if candidate is None:
            self.calls.append("baseline")
            return run_result(self.baseline, lock_changed=0), copy
        cands = candidate if isinstance(candidate, list) else [candidate]
        lock = json.loads((copy / "package-lock.json").read_text(encoding="utf-8"))
        for c in cands:
            apply(c, copy)
            key = f"node_modules/{c.manifest_key}"
            if c.action == "remove_unused":
                lock["packages"].pop(key, None)
            elif c.to_version:
                lock["packages"][key]["version"] = c.to_version
        (copy / "package-lock.json").write_text(json.dumps(lock))
        if isinstance(candidate, list):
            self.calls.append("combined")
            return run_result(self.combined), copy
        self.calls.append((candidate.package, candidate.action))
        return run_result(self.outcomes.get((candidate.package, candidate.action), "tests_failed")), copy


def adv(fixed):
    return Advisory("GHSA-test", (), "s", "HIGH", ({"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]},), ())


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package.json").write_text(json.dumps({"scripts": {"test": "node t.js"}, "dependencies": {"a": "1.0.0", "b": "1.0.0"}}, indent=2))
    lock = {
        "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"a": "1.0.0", "b": "1.0.0"}}, "node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"version": "1.0.0"}},
    }
    (root / "package-lock.json").write_text(json.dumps(lock))
    return root


def finding(name, fix_same="1.2.0", fix_any="1.2.0", latest="2.0.0"):
    dep = Dependency(name, "1.0.0", direct=True, dev=False, lock_path=f"node_modules/{name}")
    info = PackageInfo(name, ("1.0.0", "1.2.0", "2.0.0"), latest=latest)
    return Finding(dep, [adv("1.2.0")], info, [], fix_same, fix_any, True)


def scan_of(*findings):
    return ScanResult("repo", 2, list(findings), [])


def test_first_ok_kept_and_combined_verified(repo):
    sandbox = FakeSandbox({("a", "bump_min_same_major"): "ok"})
    reach = {"a": Reachability("vulnerable_call", True, True)}
    fix = run_fix(repo, scan_of(finding("a")), reach, RulePolicy(), sandbox, budget=3)
    d = fix.decisions[0]
    assert d.chosen.action == "bump_min_same_major"
    assert [c.action for c, _ in d.tried] == ["bump_min_same_major"]
    assert fix.combined_ok is True
    assert fix.vuln_removed == {"a": True}
    assert json.loads((fix.patch_dir / "package.json").read_text(encoding="utf-8"))["dependencies"]["a"] == "1.2.0"
    shutil.rmtree(fix.patch_dir.parent, ignore_errors=True)


def test_budget_stops_after_n_runs(repo):
    sandbox = FakeSandbox({})
    reach = {"a": Reachability("vulnerable_call", True, True)}
    f = finding("a", fix_same="1.2.0", fix_any="1.2.0", latest="2.0.0")
    fix = run_fix(repo, scan_of(f), reach, RulePolicy(), sandbox, budget=1)
    assert len(fix.decisions[0].tried) == 1
    assert fix.decisions[0].chosen is None
    assert fix.combined is None and fix.combined_ok is False


def test_falls_back_to_next_action(repo):
    sandbox = FakeSandbox({("a", "bump_latest"): "ok"})
    reach = {"a": Reachability("vulnerable_call", True, True)}
    fix = run_fix(repo, scan_of(finding("a")), reach, RulePolicy(), sandbox, budget=3)
    assert [c.action for c, _ in fix.decisions[0].tried] == ["bump_min_same_major", "bump_latest"]
    assert fix.decisions[0].chosen.action == "bump_latest"
    shutil.rmtree(fix.patch_dir.parent, ignore_errors=True)


def test_suppress_needs_no_run(repo):
    sandbox = FakeSandbox({})
    reach = {"b": Reachability("imported", True, True)}
    fix = run_fix(repo, scan_of(finding("b")), reach, RulePolicy(), sandbox, budget=3)
    d = fix.decisions[0]
    assert d.chosen.action == "suppress"
    assert d.tried == [(d.chosen, None)]
    assert sandbox.calls == ["baseline"]  # only the before-change test run
    assert fix.combined is None


def test_remove_unused_combined(repo):
    sandbox = FakeSandbox({("b", "remove_unused"): "ok"})
    reach = {"b": Reachability("not_imported", False, True)}
    fix = run_fix(repo, scan_of(finding("b")), reach, RulePolicy(), sandbox)
    assert fix.decisions[0].chosen.action == "remove_unused"
    assert fix.vuln_removed == {"b": True}
    assert "b" not in json.loads((fix.patch_dir / "package.json").read_text(encoding="utf-8"))["dependencies"]
    shutil.rmtree(fix.patch_dir.parent, ignore_errors=True)


def test_cannot_verify_stops_trying(repo):
    sandbox = FakeSandbox({("a", "bump_min_same_major"): "cannot_verify"})
    reach = {"a": Reachability("vulnerable_call", True, True)}
    fix = run_fix(repo, scan_of(finding("a")), reach, RulePolicy(), sandbox)
    assert len(fix.decisions[0].tried) == 1 and fix.decisions[0].chosen is None


def test_combined_failure_reported(repo):
    sandbox = FakeSandbox({("a", "bump_min_same_major"): "ok", ("b", "bump_min_same_major"): "ok"}, combined="tests_failed")
    reach = {n: Reachability("vulnerable_call", True, True) for n in "ab"}
    fix = run_fix(repo, scan_of(finding("a"), finding("b")), reach, RulePolicy(), sandbox)
    assert sandbox.calls[-1] == "combined"
    assert fix.combined.status == "tests_failed"
    assert fix.combined_ok is False and fix.patch_dir is None


def test_no_fix_available_recorded(repo):
    reach = {"a": Reachability("vulnerable_call", True, True)}
    fix = run_fix(repo, scan_of(finding("a", None, None, latest="1.0.0")), reach, AlwaysPolicy("bump_latest"), FakeSandbox({}))
    assert fix.decisions[0].note == "no fix available"


def test_vuln_removed_checks_every_known_advisory_on_the_package(repo):
    newer = Advisory("GHSA-newer", (), "s", "HIGH", ({"type": "SEMVER", "events": [{"introduced": "1.2.0"}, {"fixed": "1.3.0"}]},), ())
    f = finding("a")
    f = Finding(f.dep, f.advisories, f.info, [], "1.2.0", "1.2.0", True, package_advisories=(adv("1.2.0"), newer))
    sandbox = FakeSandbox({("a", "bump_min_same_major"): "ok"})
    fix = run_fix(repo, scan_of(f), {"a": Reachability("vulnerable_call", True, True)}, RulePolicy(), sandbox)
    assert fix.vuln_removed == {"a": False}
    shutil.rmtree(fix.patch_dir.parent, ignore_errors=True)


def test_baseline_failure_stops_before_any_candidate(repo):
    sandbox = FakeSandbox({("a", "bump_min_same_major"): "ok"}, baseline="tests_failed")
    fix = run_fix(repo, scan_of(finding("a")), {"a": Reachability("vulnerable_call", True, True)}, RulePolicy(), sandbox)
    assert sandbox.calls == ["baseline"]
    assert fix.baseline.status == "tests_failed"
    assert fix.decisions[0].tried == [] and fix.decisions[0].chosen is None
    assert "before any change" in fix.decisions[0].note
    assert fix.combined is None and fix.combined_ok is False


def test_no_suppress_after_removal_broke_the_tests(repo):
    sandbox = FakeSandbox({("b", "remove_unused"): "tests_failed", ("b", "bump_min_same_major"): "ok"})
    reach = {"b": Reachability("not_imported", False, True)}
    fix = run_fix(repo, scan_of(finding("b")), reach, RulePolicy(), sandbox)
    tried = [c.action for c, _ in fix.decisions[0].tried]
    assert tried == ["remove_unused", "bump_min_same_major"]
    assert fix.decisions[0].chosen.action == "bump_min_same_major"
    shutil.rmtree(fix.patch_dir.parent, ignore_errors=True)
