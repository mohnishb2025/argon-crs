import json
import shutil

from argon_crs.advisories import QUERY_URL, QUERYBATCH_URL, VULN_URL, SnapshotSource
from argon_crs.corpus.snapshot import build_snapshot
from argon_crs.http import FakeTransport
from argon_crs.kev import KEV_URL, load_kev
from argon_crs.lockfile import parse_lockfile
from argon_crs.registry import REGISTRY_URL, SnapshotRegistry


def test_build_snapshot_covers_every_lockfile_package(tmp_path, fixtures_dir):
    repo = tmp_path / "corpus" / "repos" / "repo-001"
    repo.mkdir(parents=True)
    shutil.copy(fixtures_dir / "lock" / "v3" / "package.json", repo)
    shutil.copy(fixtures_dir / "lock" / "v3" / "package-lock.json", repo)
    deps = parse_lockfile(repo)
    labels = list(dict.fromkeys(f"{d.name}@{d.version}" for d in deps))
    recorded = json.loads((fixtures_dir / "osv" / "querybatch_response.json").read_text(encoding="utf-8"))["results"]
    by_label = {"js-yaml@3.13.0": recorded[0], "lodash@4.17.15": recorded[1]}
    routes = {
        ("POST", QUERYBATCH_URL): {"results": [by_label.get(x, {}) for x in labels]},
        ("GET", KEV_URL): {"catalogVersion": "x", "vulnerabilities": [{"cveID": "CVE-2021-21315", "product": "p"}]},
        ("POST", QUERY_URL): [json.loads((fixtures_dir / "osv" / "package" / f"{n}.json").read_text(encoding="utf-8"))
                              for n in ("js-yaml", "lodash")],
    }
    for path in (fixtures_dir / "osv" / "vulns").glob("*.json"):
        routes[("GET", VULN_URL.format(id=path.stem))] = json.loads(path.read_text(encoding="utf-8"))
    for name in ("js-yaml", "lodash"):
        routes[("GET", REGISTRY_URL + name)] = json.loads((fixtures_dir / "npm" / f"{name}.json").read_text(encoding="utf-8"))

    routes[("GET", REGISTRY_URL + "js-yaml/3.13.0")] = {"name": "js-yaml", "peerDependencies": {"x": "^1"}}
    out = tmp_path / "snap"
    build_snapshot(tmp_path / "corpus", out, FakeTransport(routes))

    from argon_crs.peers import PeerData

    peers = PeerData.load(out / "peers.json")
    assert peers("js-yaml", "3.13.0")["peerDependencies"] == {"x": "^1"}
    assert "lodash@4.18.1" in peers.table  # a candidate target version is covered too
    assert peers("lodash", "4.18.1") is None  # not served here: unknown, not "no peers"

    advisories = SnapshotSource(out / "osv.json").advisories_for(deps)
    assert "GHSA-8j8c-7jfh-h6hx" in [a.id for a in advisories[("js-yaml", "3.13.0")]]
    assert SnapshotRegistry(out / "npm.json").package_info("lodash").latest == "4.18.1"
    wide = SnapshotSource(out / "osv.json").package_advisories(["js-yaml"])["js-yaml"]
    assert len(wide) == 12  # recorded 2026-12-09: every advisory on js-yaml, any version
    assert load_kev(out / "kev.json") == frozenset({"CVE-2021-21315"})
    kev_doc = json.loads((out / "kev.json").read_text(encoding="utf-8"))
    assert kev_doc["vulnerabilities"] == [{"cveID": "CVE-2021-21315"}]  # trimmed to IDs
