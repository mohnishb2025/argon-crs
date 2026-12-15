import pytest

from argon_crs.http import FakeTransport
from argon_crs.models import SEVERITY_RANK, Advisory


def test_severity_rank_orders_levels():
    assert (
        SEVERITY_RANK["CRITICAL"]
        > SEVERITY_RANK["HIGH"]
        > SEVERITY_RANK["MODERATE"]
        > SEVERITY_RANK["LOW"]
        > SEVERITY_RANK["UNKNOWN"]
    )


def test_advisory_url_points_to_osv():
    adv = Advisory(id="GHSA-8j8c-7jfh-h6hx", aliases=(), summary="", severity="HIGH", ranges=(), versions=())
    assert adv.url == "https://osv.dev/vulnerability/GHSA-8j8c-7jfh-h6hx"


def test_fake_transport_returns_route():
    t = FakeTransport({("GET", "https://x/a"): {"ok": 1}, ("POST", "https://x/b"): {"ok": 2}})
    assert t.get_json("https://x/a") == {"ok": 1}
    assert t.post_json("https://x/b", {"q": 1}) == {"ok": 2}
    assert t.calls == [("GET", "https://x/a", None), ("POST", "https://x/b", {"q": 1})]


def test_fake_transport_unknown_route_raises():
    t = FakeTransport({})
    with pytest.raises(KeyError):
        t.get_json("https://x/missing")


def test_fake_transport_serves_list_routes_in_order():
    t = FakeTransport({("POST", "https://x/b"): [{"page": 1}, {"page": 2}]})
    assert t.post_json("https://x/b", {}) == {"page": 1}
    assert t.post_json("https://x/b", {}) == {"page": 2}
    with pytest.raises(KeyError):
        t.post_json("https://x/b", {})
