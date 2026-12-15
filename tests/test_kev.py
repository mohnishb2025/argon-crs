from argon_crs.http import FakeTransport
from argon_crs.kev import KEV_URL, kev_ids_for, load_kev
from argon_crs.models import Advisory


def test_load_kev_from_path(fixtures_dir):
    ids = load_kev(fixtures_dir / "kev.json")
    assert "CVE-2021-44228" in ids


def test_load_kev_from_transport():
    t = FakeTransport({("GET", KEV_URL): {"vulnerabilities": [{"cveID": "CVE-2021-21315"}]}})
    assert load_kev(t) == frozenset({"CVE-2021-21315"})


def test_kev_matches_alias():
    a = Advisory(id="GHSA-x", aliases=("CVE-2021-44228", "OTHER-1"), summary="", severity="CRITICAL", ranges=(), versions=())
    assert kev_ids_for([a], frozenset({"CVE-2021-44228"})) == ["CVE-2021-44228"]
    assert kev_ids_for([a], frozenset()) == []
