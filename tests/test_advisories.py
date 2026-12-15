import json

import pytest

from argon_crs.advisories import (
    QUERYBATCH_URL,
    VULN_URL,
    OsvClient,
    SnapshotMiss,
    SnapshotSource,
    advisory_from_osv,
    write_snapshot,
)
from argon_crs.http import FakeTransport
from argon_crs.models import Dependency

JS_YAML = Dependency("js-yaml", "3.13.0", direct=True, dev=False, lock_path="node_modules/js-yaml")
LODASH = Dependency("lodash", "4.17.15", direct=True, dev=False, lock_path="node_modules/lodash")


# querybatch_response.json was recorded for [js-yaml@3.13.0, lodash@4.17.15], in that order.
RECORDED_ORDER = ["js-yaml@3.13.0", "lodash@4.17.15"]


def recorded_transport(fixtures_dir, deps=(JS_YAML, LODASH), querybatch=None):
    osv = fixtures_dir / "osv"
    if querybatch is None:
        recorded = json.loads((osv / "querybatch_response.json").read_text(encoding="utf-8"))["results"]
        by_label = dict(zip(RECORDED_ORDER, recorded, strict=True))
        labels = list(dict.fromkeys(f"{d.name}@{d.version}" for d in deps))
        querybatch = {"results": [by_label[label] for label in labels]}
    routes = {("POST", QUERYBATCH_URL): querybatch}
    for path in (osv / "vulns").glob("*.json"):
        routes[("GET", VULN_URL.format(id=path.stem))] = json.loads(path.read_text(encoding="utf-8"))
    return FakeTransport(routes)


def test_querybatch_maps_ids(fixtures_dir):
    client = OsvClient(recorded_transport(fixtures_dir))
    result = client.advisories_for([JS_YAML, LODASH])
    yaml_ids = [a.id for a in result[("js-yaml", "3.13.0")]]
    assert "GHSA-8j8c-7jfh-h6hx" in yaml_ids
    code_injection = next(a for a in result[("js-yaml", "3.13.0")] if a.id == "GHSA-8j8c-7jfh-h6hx")
    assert code_injection.severity == "HIGH"
    assert code_injection.aliases == ()
    assert code_injection.ranges == ({"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.13.1"}]},)
    assert "GHSA-p6mc-m468-83gw" in [a.id for a in result[("lodash", "4.17.15")]]


def test_querybatch_request_shape(fixtures_dir):
    transport = recorded_transport(fixtures_dir, deps=[JS_YAML])
    OsvClient(transport).advisories_for([JS_YAML])
    method, url, body = transport.calls[0]
    assert (method, url) == ("POST", QUERYBATCH_URL)
    assert body == {"queries": [{"package": {"name": "js-yaml", "ecosystem": "npm"}, "version": "3.13.0"}]}


def test_each_vuln_fetched_once(fixtures_dir):
    transport = recorded_transport(fixtures_dir, deps=[JS_YAML])
    dup = Dependency("js-yaml", "3.13.0", direct=False, dev=False, lock_path="node_modules/x/node_modules/js-yaml")
    OsvClient(transport).advisories_for([JS_YAML, dup])
    gets = [url for method, url, _ in transport.calls if method == "GET"]
    assert len(gets) == len(set(gets))


def test_pagination_followed(fixtures_dir):
    pages = [
        {"results": [{"vulns": [{"id": "GHSA-8j8c-7jfh-h6hx"}], "next_page_token": "tok"}]},
        {"results": [{"vulns": [{"id": "GHSA-mh29-5h37-fv8m"}]}]},
    ]
    transport = recorded_transport(fixtures_dir, deps=[JS_YAML], querybatch=pages)
    result = OsvClient(transport).advisories_for([JS_YAML])
    assert [a.id for a in result[("js-yaml", "3.13.0")]] == ["GHSA-8j8c-7jfh-h6hx", "GHSA-mh29-5h37-fv8m"]
    second_body = [body for method, _, body in transport.calls if method == "POST"][1]
    assert second_body["queries"][0]["page_token"] == "tok"


def test_withdrawn_advisory_dropped():
    raw = {"id": "GHSA-x", "withdrawn": "2024-01-01T00:00:00Z", "affected": []}
    assert advisory_from_osv(raw, "pkg") is None


def test_unknown_severity_label():
    raw = {
        "id": "MAL-1",
        "affected": [{"package": {"name": "evil", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}],
    }
    assert advisory_from_osv(raw, "evil").severity == "UNKNOWN"


def test_snapshot_roundtrip(fixtures_dir, tmp_path):
    client = OsvClient(recorded_transport(fixtures_dir))
    path = tmp_path / "osv.json"
    write_snapshot(path, [JS_YAML, LODASH], client)
    live = OsvClient(recorded_transport(fixtures_dir)).advisories_for([JS_YAML, LODASH])
    assert SnapshotSource(path).advisories_for([JS_YAML, LODASH]) == live


def test_snapshot_miss_raises(fixtures_dir, tmp_path):
    path = tmp_path / "osv.json"
    write_snapshot(path, [JS_YAML], OsvClient(recorded_transport(fixtures_dir, deps=[JS_YAML])))
    with pytest.raises(SnapshotMiss, match="lodash@4.17.15"):
        SnapshotSource(path).advisories_for([LODASH])
