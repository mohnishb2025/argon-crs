import json
import shutil

import pytest

from argon_crs.advisories import QUERY_URL, OsvClient, SnapshotSource, write_snapshot
from argon_crs.cli import main
from argon_crs.http import FakeTransport
from argon_crs.kev import load_kev
from argon_crs.lockfile import parse_lockfile
from argon_crs.registry import REGISTRY_URL, RegistryClient, SnapshotRegistry, write_registry_snapshot
from argon_crs.scanner import scan, scan_to_json
from test_advisories import recorded_transport


@pytest.fixture
def acme(tmp_path, repo_root):
    dest = tmp_path / "acme"
    shutil.copytree(repo_root / "acme-checkout-service", dest, ignore=shutil.ignore_patterns("node_modules"))
    return dest


@pytest.fixture
def snapshot_dir(tmp_path, fixtures_dir, acme):
    """Snapshot of OSV + npm data for every package in the acme lockfile, built from recordings."""
    out = tmp_path / "snap"
    deps = parse_lockfile(acme)
    # Only js-yaml and lodash were recorded; every other acme package gets an empty OSV result.
    recorded = json.loads((fixtures_dir / "osv" / "querybatch_response.json").read_text(encoding="utf-8"))["results"]
    by_label = {"js-yaml@3.13.0": recorded[0], "lodash@4.17.15": recorded[1]}
    labels = list(dict.fromkeys(f"{d.name}@{d.version}" for d in deps))
    transport = recorded_transport(fixtures_dir, querybatch={"results": [by_label.get(x, {}) for x in labels]})
    transport.routes[("POST", QUERY_URL)] = [  # package-wide answers, in sorted name order
        json.loads((fixtures_dir / "osv" / "package" / f"{n}.json").read_text(encoding="utf-8")) for n in ("js-yaml", "lodash")
    ]
    write_snapshot(out / "osv.json", deps, OsvClient(transport), package_names=["js-yaml", "lodash"])
    npm = FakeTransport(
        {("GET", REGISTRY_URL + n): json.loads((fixtures_dir / "npm" / f"{n}.json").read_text(encoding="utf-8")) for n in ("js-yaml", "lodash")}
    )
    write_registry_snapshot(out / "npm.json", ["js-yaml", "lodash"], RegistryClient(npm))
    shutil.copy(fixtures_dir / "kev.json", out / "kev.json")
    return out


def test_scan_acme_snapshot(acme, snapshot_dir):
    result = scan(
        acme,
        SnapshotSource(snapshot_dir / "osv.json"),
        SnapshotRegistry(snapshot_dir / "npm.json"),
        load_kev(snapshot_dir / "kev.json"),
    )
    assert sorted(f.dep.name for f in result.findings) == ["js-yaml", "lodash"]
    assert result.transitive == []
    yaml_finding = next(f for f in result.findings if f.dep.name == "js-yaml")
    assert yaml_finding.fix_same_major == "3.15.2"
    assert yaml_finding.kev_ids == []
    dumped = json.dumps(scan_to_json(result))
    assert "GHSA-8j8c-7jfh-h6hx" in dumped
    assert "CVE-2019-10766" not in dumped


def test_cli_scan_json(acme, snapshot_dir, capsys):
    code = main(["scan", str(acme), "--snapshot-dir", str(snapshot_dir), "--json"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert {f["package"] for f in data["findings"]} == {"js-yaml", "lodash"}


def test_cli_scan_text(acme, snapshot_dir, capsys):
    assert main(["scan", str(acme), "--snapshot-dir", str(snapshot_dir)]) == 0
    out = capsys.readouterr().out
    assert "js-yaml@3.13.0" in out
    assert "https://osv.dev/vulnerability/GHSA-8j8c-7jfh-h6hx" in out
    assert "2 vulnerable direct dependencies, 0 vulnerable transitive dependencies" in out


def test_cli_scan_missing_lockfile(tmp_path, capsys):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    assert main(["scan", str(tmp_path)]) == 2
    assert "package-lock.json" in capsys.readouterr().err


@pytest.mark.node
def test_cli_scan_reach(acme, snapshot_dir, capsys):
    assert main(["scan", str(acme), "--snapshot-dir", str(snapshot_dir), "--reach"]) == 0
    out = capsys.readouterr().out
    assert "reachability: vulnerable_call (checkout.js:5 load)" in out
    assert "reachability: not_imported" in out


@pytest.mark.node
def test_cli_scan_reach_json(acme, snapshot_dir, capsys):
    assert main(["scan", str(acme), "--snapshot-dir", str(snapshot_dir), "--reach", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    levels = {f["package"]: f["reachability"]["level"] for f in data["findings"]}
    assert levels == {"js-yaml": "vulnerable_call", "lodash": "not_imported"}


def test_fix_avoids_advisories_that_only_affect_newer_versions(tmp_path):
    """Installed 1.0.0 has advisory A (fixed 1.0.1); B affects 1.0.1 only (fixed 1.0.2). The fix must be 1.0.2."""
    from argon_crs.advisories import QUERY_URL, QUERYBATCH_URL, VULN_URL

    def rec(vid, introduced, fixed):
        return {"id": vid, "summary": vid, "database_specific": {"severity": "HIGH"},
                "affected": [{"package": {"name": "p", "ecosystem": "npm"},
                              "ranges": [{"type": "SEMVER", "events": [{"introduced": introduced}, {"fixed": fixed}]}]}]}

    a, b = rec("GHSA-a", "0", "1.0.1"), rec("GHSA-b", "1.0.1", "1.0.2")
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "package.json").write_text(json.dumps({"dependencies": {"p": "1.0.0"}}), encoding="utf-8")
    lock = {"lockfileVersion": 3, "packages": {"": {"dependencies": {"p": "1.0.0"}}, "node_modules/p": {"version": "1.0.0"}}}
    (repo / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    packument = {"name": "p", "dist-tags": {"latest": "1.0.2"},
                 "versions": {v: {"version": v} for v in ("1.0.0", "1.0.1", "1.0.2")}}
    t = FakeTransport({
        ("POST", QUERYBATCH_URL): {"results": [{"vulns": [{"id": "GHSA-a"}]}]},
        ("GET", VULN_URL.format(id="GHSA-a")): a,
        ("POST", QUERY_URL): {"vulns": [a, b]},
        ("GET", REGISTRY_URL + "p"): packument,
    })
    result = scan(repo, OsvClient(t), RegistryClient(t), frozenset())
    f = result.findings[0]
    assert [x.id for x in f.advisories] == ["GHSA-a"]
    assert sorted(x.id for x in f.package_advisories) == ["GHSA-a", "GHSA-b"]
    assert (f.fix_same_major, f.fix_any) == ("1.0.2", "1.0.2")
