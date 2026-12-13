import json

import pytest

from argon_crs.advisories import SnapshotSource
from argon_crs.kev import load_kev
from argon_crs.pipeline import run_fix
from argon_crs.policy.baselines import RulePolicy
from argon_crs.reachability import analyze, load_symbols
from argon_crs.registry import SnapshotRegistry
from argon_crs.report import render_markdown, to_json
from argon_crs.scanner import scan
from test_pipeline import FakeSandbox
from test_scanner import acme, snapshot_dir  # noqa: F401  (pytest fixtures)


@pytest.mark.node
def test_report_acme(acme, snapshot_dir, repo_root):  # noqa: F811
    result = scan(acme, SnapshotSource(snapshot_dir / "osv.json"), SnapshotRegistry(snapshot_dir / "npm.json"), load_kev(snapshot_dir / "kev.json"))
    reach = analyze(acme, result.findings, load_symbols(repo_root / "data" / "vulnerable_symbols.json"))
    sandbox = FakeSandbox({("js-yaml", "bump_min_same_major"): "ok", ("lodash", "remove_unused"): "ok"})
    fix = run_fix(acme, result, reach, RulePolicy(), sandbox)
    md = render_markdown(result, reach, fix)
    assert "https://osv.dev/vulnerability/GHSA-8j8c-7jfh-h6hx" in md
    assert "checkout.js:5" in md
    assert "(3.x and 4.x) — CVE-2026-59870" in md  # UTF-8 text from OSV survives intact
    assert "import-level only" not in md  # a found vulnerable call needs no caveat
    assert "bump_min_same_major" in md and "remove_unused" in md
    assert "CVE-2019-10766" not in md
    data = to_json(result, reach, fix)
    assert data["combined"]["status"] == "ok"
    assert {d["package"]: d["chosen"]["action"] for d in data["decisions"]} == {"js-yaml": "bump_min_same_major", "lodash": "remove_unused"}
    assert "CVE-2019-10766" not in json.dumps(data)


@pytest.mark.node
def test_cli_fix_writes_outputs(acme, snapshot_dir, tmp_path, monkeypatch):  # noqa: F811
    import argon_crs.cli as cli

    fake = FakeSandbox({("js-yaml", "bump_min_same_major"): "ok", ("lodash", "remove_unused"): "ok"})
    monkeypatch.setattr(cli, "make_sandbox", lambda args: fake)
    out = tmp_path / "out"
    code = cli.main(["fix", str(acme), "--snapshot-dir", str(snapshot_dir), "--out", str(out)])
    assert code == 0
    assert (out / "report.md").exists() and (out / "result.json").exists()
    patched = json.loads((out / "package.json").read_text(encoding="utf-8"))
    assert patched["dependencies"] == {"js-yaml": "3.15.2"}
    assert (out / "package-lock.json").exists()
    assert json.loads((out / "result.json").read_text(encoding="utf-8"))["combined_ok"] is True


@pytest.mark.node
def test_cli_fix_no_patch_when_combined_fails(acme, snapshot_dir, tmp_path, monkeypatch):  # noqa: F811
    import argon_crs.cli as cli

    fake = FakeSandbox({("js-yaml", "bump_min_same_major"): "ok"}, combined="tests_failed")
    monkeypatch.setattr(cli, "make_sandbox", lambda args: fake)
    out = tmp_path / "out"
    assert cli.main(["fix", str(acme), "--snapshot-dir", str(snapshot_dir), "--out", str(out)]) == 1
    assert (out / "report.md").exists()
    assert not (out / "package.json").exists()


@pytest.mark.node
def test_report_states_baseline_and_only_claims_runs_that_happened(acme, snapshot_dir, repo_root):  # noqa: F811
    result = scan(acme, SnapshotSource(snapshot_dir / "osv.json"), SnapshotRegistry(snapshot_dir / "npm.json"), load_kev(snapshot_dir / "kev.json"))
    reach = analyze(acme, result.findings, load_symbols(repo_root / "data" / "vulnerable_symbols.json"))
    ok = run_fix(acme, result, reach, RulePolicy(), FakeSandbox({("js-yaml", "bump_min_same_major"): "ok", ("lodash", "remove_unused"): "ok"}))
    md = render_markdown(result, reach, ok)
    assert "Tests before any change: ok." in md
    assert "Candidate fixes were tested in the Docker sandbox." in md
    broken = run_fix(acme, result, reach, RulePolicy(), FakeSandbox({}, baseline="tests_failed"))
    md = render_markdown(result, reach, broken)
    assert "Tests before any change: tests_failed." in md
    assert "Docker sandbox." not in md.split("## Decisions")[0].replace("Tests before any change", "")


def test_report_lists_predicted_peer_conflicts():
    from argon_crs.peers import PeerCheck, PeerConflict
    from argon_crs.pipeline import DecisionRecord
    from argon_crs.report import _decision_section
    from test_features import ctx

    c = ctx()
    old = PeerConflict("tslint@5.0.0-dev.0", "typescript", ">=2.0.0", "2.8.0-dev.1")
    new = PeerConflict("webpack-dev-server@3.11.0", "p", "^1.0.0", "2.0.0")
    peers = PeerCheck(existing=(old,), by_action=(("bump_latest", (new,)),))
    d = DecisionRecord("p", c.finding, ["bump_min_same_major", "bump_latest"], note="no candidate passed the tests",
                       peers=peers)
    import dataclasses

    text = "\n".join(_decision_section(d, dataclasses.replace(c.reach, imports=[]), None))
    assert "tslint@5.0.0-dev.0 needs typescript >=2.0.0, would get 2.8.0-dev.1" in text
    assert "`bump_latest`: webpack-dev-server@3.11.0 needs p ^1.0.0, would get 2.0.0" in text
