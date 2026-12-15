import json

from argon_crs.http import FakeTransport
from argon_crs.models import Dependency
from argon_crs.peers import (
    PeerData,
    candidate_conflicts,
    existing_conflicts,
    fetch_peer_data,
    visible,
)


def dep(path, version, name=None):
    folder = path.rsplit("node_modules/", 1)[-1]
    return Dependency(name or folder, version, direct=path.count("node_modules/") == 1, dev=False, lock_path=path)


def tree(*deps):
    return {d.lock_path: d for d in deps}


def peers(table):
    return PeerData({k: {"peerDependencies": v} if isinstance(v, dict) else v for k, v in table.items()})


T = tree(
    dep("node_modules/webpack", "4.47.0"),
    dep("node_modules/webpack-dev-server", "3.11.0"),
    dep("node_modules/a", "1.0.0"),
    dep("node_modules/a/node_modules/webpack", "5.90.0"),
    dep("node_modules/a/node_modules/plugin", "2.0.0"),
    dep("node_modules/@scope/tool", "1.0.0"),
)


def test_visible_walks_up_node_modules():
    assert visible(T, "node_modules/a", "webpack").version == "5.90.0"
    assert visible(T, "", "webpack").version == "4.47.0"
    assert visible(T, "node_modules/@scope/tool", "webpack").version == "4.47.0"
    assert visible(T, "", "missing") is None


def test_no_conflicts_when_ranges_hold():
    data = peers({"webpack-dev-server@3.11.0": {"webpack": "^4.0.0 || ^5.0.0"}})
    assert existing_conflicts(T, data) == []


def test_existing_conflict_uses_the_version_the_dependent_sees():
    # plugin sits under a/, so it sees a's webpack 5, not the root webpack 4
    data = peers({"plugin@2.0.0": {"webpack": "^4.0.0"}})
    (c,) = existing_conflicts(T, data, direct_only=False)
    assert (c.dependent, c.peer, c.range, c.found) == ("plugin@2.0.0", "webpack", "^4.0.0", "5.90.0")


def test_existing_conflicts_default_to_direct_dependencies():
    # npm re-checks the root's own dependencies when package.json changes, not every old edge
    assert existing_conflicts(T, peers({"plugin@2.0.0": {"webpack": "^4.0.0"}})) == []
    data = peers({"webpack-dev-server@3.11.0": {"webpack": "^5.0.0"}})
    assert [c.dependent for c in existing_conflicts(T, data)] == ["webpack-dev-server@3.11.0"]


def test_prerelease_peer_outside_range_is_a_conflict():
    t = tree(dep("node_modules/typescript", "2.8.0-dev.20180224"), dep("node_modules/tslint", "5.0.0-dev.0"))
    data = peers({"tslint@5.0.0-dev.0": {"typescript": ">=2.0.0 || >=2.0.0-dev || >=2.3.0-dev"}})
    assert [c.found for c in existing_conflicts(t, data)] == ["2.8.0-dev.20180224"]


def test_optional_missing_and_unknown_peers_are_not_conflicts():
    data = PeerData({
        "webpack-dev-server@3.11.0": {"peerDependencies": {"webpack": "^5", "nothere": "^1"},
                                      "peerDependenciesMeta": {"webpack": {"optional": True}}},
        "a@1.0.0": None,  # could not be fetched
    })
    # optional but present and out of range still conflicts (npm checks it); missing peers do not
    assert [c.peer for c in existing_conflicts(T, data)] == ["webpack"]
    assert existing_conflicts(T, peers({"webpack-dev-server@3.11.0": {"webpack": "*"}})) == []
    assert existing_conflicts(T, peers({"webpack-dev-server@3.11.0": {"webpack": "not a range"}})) == []


def test_candidate_breaks_a_dependents_peer_range():
    data = peers({"webpack-dev-server@3.11.0": {"webpack": "^4.0.0"}, "webpack@5.90.0": {}})
    (c,) = candidate_conflicts(T, data, "node_modules/webpack", "webpack", "5.90.0")
    assert (c.dependent, c.peer, c.found) == ("webpack-dev-server@3.11.0", "webpack", "5.90.0")
    # a/plugin sees its own nested webpack, so it does not care about the root one
    assert candidate_conflicts(T, peers({"plugin@2.0.0": {"webpack": "^4"}, "webpack@5.90.0": {}}),
                               "node_modules/webpack", "webpack", "5.90.0") == []


def test_candidate_own_peers_checked_against_root():
    data = peers({"webpack-dev-server@4.0.0": {"webpack": "^5.0.0"}})
    (c,) = candidate_conflicts(T, data, "node_modules/webpack-dev-server", "webpack-dev-server", "4.0.0")
    assert (c.dependent, c.peer, c.found) == ("webpack-dev-server@4.0.0", "webpack", "4.47.0")


def test_packages_inside_the_replaced_subtree_are_ignored():
    t = tree(dep("node_modules/x", "1.0.0"), dep("node_modules/x/node_modules/y", "1.0.0"))
    data = peers({"y@1.0.0": {"x": "^1.0.0"}, "x@2.0.0": {}})
    assert candidate_conflicts(t, data, "node_modules/x", "x", "2.0.0") == []


def test_fetch_peer_data_keeps_only_peer_fields_and_marks_failures(tmp_path):
    transport = FakeTransport({
        ("GET", "https://registry.npmjs.org/@scope%2ftool/1.0.0"): {
            "name": "@scope/tool", "version": "1.0.0", "peerDependencies": {"react": ">=16"},
            "peerDependenciesMeta": {"react": {"optional": True}}, "dependencies": {"x": "1"}},
        ("GET", "https://registry.npmjs.org/plain/2.0.0"): {"name": "plain", "version": "2.0.0"},
    })
    table = fetch_peer_data(["@scope/tool@1.0.0", "plain@2.0.0", "gone@9.9.9"], transport, cache_dir=tmp_path, workers=2)
    assert table["@scope/tool@1.0.0"] == {"peerDependencies": {"react": ">=16"},
                                          "peerDependenciesMeta": {"react": {"optional": True}}}
    assert table["plain@2.0.0"] == {"peerDependencies": {}, "peerDependenciesMeta": {}}
    assert table["gone@9.9.9"] is None
    # cached: a second call needs no network
    again = fetch_peer_data(["@scope/tool@1.0.0", "plain@2.0.0"], FakeTransport({}), cache_dir=tmp_path)
    assert again["plain@2.0.0"] == {"peerDependencies": {}, "peerDependenciesMeta": {}}


def test_peer_data_snapshot_round_trip(tmp_path):
    data = PeerData({"a@1.0.0": {"peerDependencies": {"b": "^1"}, "peerDependenciesMeta": {}}, "c@1.0.0": None})
    path = tmp_path / "peers.json"
    data.save(path)
    loaded = PeerData.load(path)
    assert loaded("a", "1.0.0")["peerDependencies"] == {"b": "^1"}
    assert loaded("c", "1.0.0") is None and loaded("zzz", "1.0.0") is None
    assert "created" in json.loads(path.read_text(encoding="utf-8"))


from argon_crs.actions import Candidate
from argon_crs.peers import PeerCheck, peer_check


def test_peer_check_per_action_and_blocked():
    d = dep("node_modules/webpack", "4.47.0")
    cands = [Candidate("bump_min_same_major", "webpack", "4.47.0", "4.47.1", "patch", manifest_key="webpack"),
             Candidate("bump_latest", "webpack", "4.47.0", "5.90.0", "major", manifest_key="webpack"),
             Candidate("suppress", "webpack", "4.47.0", None, "none", manifest_key="webpack")]
    data = peers({"webpack-dev-server@3.11.0": {"webpack": "^4.0.0"}, "webpack@4.47.1": {}, "webpack@5.90.0": {}})
    check = peer_check(T, data, d, cands)
    assert check.existing == ()
    assert [c.dependent for c in check.for_action("bump_latest")] == ["webpack-dev-server@3.11.0"]
    assert check.for_action("bump_min_same_major") == ()
    assert [check.blocked(c) for c in cands] == [False, True, False]


def test_existing_conflict_blocks_every_manifest_change():
    t = tree(dep("node_modules/typescript", "2.8.0-dev.1"), dep("node_modules/tslint", "5.0.0-dev.0"),
             dep("node_modules/lodash", "4.17.15"))
    data = peers({"tslint@5.0.0-dev.0": {"typescript": ">=2.0.0"}, "lodash@4.18.1": {}})
    cands = [Candidate("bump_min_same_major", "lodash", "4.17.15", "4.18.1", "minor", manifest_key="lodash"),
             Candidate("remove_unused", "lodash", "4.17.15", None, "none", manifest_key="lodash"),
             Candidate("suppress", "lodash", "4.17.15", None, "none", manifest_key="lodash")]
    check = peer_check(t, data, t["node_modules/lodash"], cands)
    assert len(check.existing) == 1
    assert [check.blocked(c) for c in cands] == [True, True, False]
    assert PeerCheck().blocked(cands[0]) is False


def test_cli_live_peer_data_asks_registry_for_installed_and_target_versions(tmp_path, monkeypatch):
    import argon_crs.cli as cli

    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "package.json").write_text(json.dumps({"dependencies": {"a": "1.0.0"}}), encoding="utf-8")
    (tmp_path / "repo" / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"}}}),
        encoding="utf-8")
    fake = FakeTransport({("GET", "https://registry.npmjs.org/a/1.0.0"): {"peerDependencies": {"b": "^1"}},
                          ("GET", "https://registry.npmjs.org/a/1.2.0"): {}})
    monkeypatch.setattr(cli, "UrllibTransport", lambda: fake)

    class F:  # a finding with fix targets
        dep = Dependency("a", "1.0.0", direct=True, dev=False, lock_path="node_modules/a")
        fix_same_major, fix_any, info = "1.2.0", "1.2.0", None

    data = cli.load_peer_data(None, tmp_path / "cache", tmp_path / "repo", [F()])
    assert data("a", "1.0.0")["peerDependencies"] == {"b": "^1"}
    assert data("a", "1.2.0") == {"peerDependencies": {}, "peerDependenciesMeta": {}}
    assert cli.load_peer_data(tmp_path, tmp_path / "cache", tmp_path / "repo", []) is None  # snapshot without peers.json
