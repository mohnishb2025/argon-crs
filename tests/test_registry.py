import json

from argon_crs.http import FakeTransport
from argon_crs.registry import REGISTRY_URL, RegistryClient, SnapshotRegistry, info_from_packument, write_registry_snapshot


def packument(fixtures_dir, name):
    return json.loads((fixtures_dir / "npm" / f"{name}.json").read_text(encoding="utf-8"))


def test_info_from_recorded_js_yaml(fixtures_dir):
    info = info_from_packument(packument(fixtures_dir, "js-yaml"))
    assert info.name == "js-yaml"
    assert info.latest == "5.6.0"
    assert "3.13.0" in info.versions and "3.15.2" in info.versions


def test_deprecated_versions_collected(fixtures_dir):
    info = info_from_packument(packument(fixtures_dir, "lodash"))
    assert "4.18.0" in info.deprecated


def test_esm_only_detection():
    doc = {
        "name": "p",
        "dist-tags": {"latest": "3.0.0"},
        "versions": {
            "1.0.0": {"version": "1.0.0", "main": "index.js"},
            "2.0.0": {"version": "2.0.0", "type": "module", "exports": {".": {"import": "./a.js", "require": "./a.cjs"}}},
            "3.0.0": {"version": "3.0.0", "type": "module", "exports": {"import": "./a.js"}},
            "3.1.0": {"version": "3.1.0", "type": "module", "exports": "./a.js"},
        },
    }
    info = info_from_packument(doc)
    assert info.esm_only == frozenset({"3.0.0", "3.1.0"})


def test_engines_node_recorded():
    doc = {"name": "p", "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {"version": "1.0.0", "engines": {"node": ">=24"}}}}
    assert info_from_packument(doc).engines_node == {"1.0.0": ">=24"}


def test_scoped_name_url_encoded():
    doc = {"name": "@scope/pkg", "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {"version": "1.0.0"}}}
    transport = FakeTransport({("GET", REGISTRY_URL + "@scope%2fpkg"): doc})
    assert RegistryClient(transport).package_info("@scope/pkg").latest == "1.0.0"


def test_registry_snapshot_roundtrip(fixtures_dir, tmp_path):
    transport = FakeTransport({("GET", REGISTRY_URL + "js-yaml"): packument(fixtures_dir, "js-yaml")})
    client = RegistryClient(transport)
    path = tmp_path / "npm.json"
    write_registry_snapshot(path, ["js-yaml"], client)
    assert SnapshotRegistry(path).package_info("js-yaml") == client.package_info("js-yaml")
