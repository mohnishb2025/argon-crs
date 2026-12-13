import math

import numpy as np
import pytest

from argon_crs.actions import Candidate
from argon_crs.features import FEATURE_NAMES, SANDBOX_NODE, features
from argon_crs.models import Advisory, Dependency, PackageInfo
from argon_crs.policy.base import DecisionContext
from argon_crs.reachability import Reachability
from argon_crs.scanner import Finding
from argon_crs.semver import satisfies


def ctx(level="vulnerable_call", dev=False, esm=frozenset(), engines=None, calls=3, members=2):
    advs = [Advisory(f"A{i}", (), "", sev, (), ()) for i, sev in enumerate(["MODERATE", "HIGH"])]
    dep = Dependency("p", "1.0.0", direct=True, dev=dev, lock_path="node_modules/p")
    info = PackageInfo("p", ("1.0.0", "1.2.0", "2.0.0"), "2.0.0", esm_only=esm, engines_node=engines or {})
    f = Finding(dep, advs, info, [], "1.2.0", "1.2.0", True)
    call_list = [{"member": f"m{i % members}", "file": "a.js", "line": i, "kind": "call"} for i in range(calls)]
    r = Reachability(level, True, True, imports=[{"file": "a.js", "line": 1}], calls=call_list)
    cands = [
        Candidate("bump_min_same_major", "p", "1.0.0", "1.2.0", "minor", manifest_key="p"),
        Candidate("bump_latest", "p", "1.0.0", "2.0.0", "major", manifest_key="p"),
        Candidate("suppress", "p", "1.0.0", None, "none", manifest_key="p"),
    ]
    return DecisionContext(f, r, cands)


def named(x):
    return dict(zip(FEATURE_NAMES, x.tolist()))


def test_feature_names_and_shape():
    assert len(FEATURE_NAMES) == 17
    x = features(ctx(), "bump_min_same_major")
    assert x.shape == (17,) and x.dtype == np.float64


def test_peer_features():
    import dataclasses

    from argon_crs.peers import PeerCheck, PeerConflict

    c = ctx()
    x = named(features(c, "bump_latest"))
    assert x["target_peer_conflict"] == 0.0 and x["tree_peer_conflict"] == 0.0
    conflict = PeerConflict("x@1.0.0", "p", "^1.0.0", "2.0.0")
    c = dataclasses.replace(c, peers=PeerCheck(existing=(conflict,), by_action=(("bump_latest", (conflict,)),)))
    assert named(features(c, "bump_latest"))["target_peer_conflict"] == 1.0
    assert named(features(c, "bump_min_same_major"))["target_peer_conflict"] == 0.0
    assert named(features(c, "bump_min_same_major"))["tree_peer_conflict"] == 1.0
    assert named(features(c, "suppress"))["tree_peer_conflict"] == 0.0  # suppress changes nothing


def test_context_features():
    v = named(features(ctx(dev=True), "bump_min_same_major"))
    assert v["bias"] == 1.0
    assert v["severity"] == 0.75  # max is HIGH -> 3/4
    assert v["log_n_adv"] == pytest.approx(math.log1p(2))
    assert (v["reach_not_imported"], v["reach_imported"], v["reach_vuln_call"]) == (0.0, 0.0, 1.0)
    assert v["has_symbol_data"] == 1.0
    assert v["log_call_sites"] == pytest.approx(math.log1p(3))
    assert v["log_members"] == pytest.approx(math.log1p(2))
    assert v["is_dev"] == 1.0


def test_distance_one_hot_per_action():
    c = ctx()
    minor = named(features(c, "bump_min_same_major"))
    major = named(features(c, "bump_latest"))
    none = named(features(c, "suppress"))
    assert (minor["dist_patch"], minor["dist_minor"], minor["dist_major"]) == (0.0, 1.0, 0.0)
    assert (major["dist_patch"], major["dist_minor"], major["dist_major"]) == (0.0, 0.0, 1.0)
    assert none["dist_patch"] + none["dist_minor"] + none["dist_major"] == 0.0


def test_target_esm_and_engines():
    c = ctx(esm=frozenset({"2.0.0"}), engines={"2.0.0": ">=99", "1.2.0": ">=18"})
    major = named(features(c, "bump_latest"))
    minor = named(features(c, "bump_min_same_major"))
    assert major["target_esm_only"] == 1.0 and minor["target_esm_only"] == 0.0
    assert major["target_engines_mismatch"] == 1.0 and minor["target_engines_mismatch"] == 0.0


@pytest.mark.parametrize(
    "version,rng,expected",
    [
        ("22.12.0", ">=20", True),
        ("22.12.0", ">= 22.15.0", False),
        ("22.12.0", "^22.22.2 || ^24.15.0 || >=26.0.0", False),
        ("22.22.2", "^22.22.2 || ^24.15.0 || >=26.0.0", True),
        ("22.12.0", "^12.20.0 || ^14.13.1 || >=16.0.0", True),
        ("22.12.0", "20 || >=22", True),
        ("22.12.0", ">=0.10.0", True),
        ("22.12.0", "*", True),
        ("22.12.0", "22.x", True),
        ("22.12.0", ">=10 <20", False),
        ("22.12.0", "~22.12.1", False),
        ("22.12.0", "18 - 23", True),
    ],
)
def test_satisfies(version, rng, expected):
    assert satisfies(version, rng) is expected


def test_sandbox_node_is_a_version():
    assert satisfies(SANDBOX_NODE, ">=22 <23")
