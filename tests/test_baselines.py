import dataclasses
from argon_crs.actions import Candidate
from argon_crs.policy.base import DecisionContext, parse_policy
from argon_crs.policy.baselines import AlwaysPolicy, RandomPolicy, RulePolicy
from argon_crs.reachability import Reachability


def ctx(actions, merged=None):
    merged = merged or {}
    cands = [Candidate(a, "p", "1.0.0", None, "none", merged=tuple(merged.get(a, ()))) for a in actions]
    return DecisionContext(finding=None, reach=Reachability("imported", True, True), candidates=cands)


def test_rule_prefers_remove_when_unused():
    c = ctx(["bump_min_same_major", "bump_latest", "remove_unused", "suppress"])
    assert RulePolicy().rank(c, c.valid)[0] == "remove_unused"


def test_rule_suppress_before_bumps():
    c = ctx(["bump_min_same_major", "bump_latest", "suppress"])
    assert RulePolicy().rank(c, c.valid) == ["suppress", "bump_min_same_major", "bump_latest"]


def test_rule_bump_order():
    c = ctx(["bump_min_fix", "bump_latest"])
    assert RulePolicy().rank(c, c.valid) == ["bump_min_fix", "bump_latest"]


def test_always_policy_uses_merged_candidate():
    c = ctx(["bump_min_same_major", "bump_latest"], merged={"bump_min_same_major": ["bump_min_fix"]})
    assert AlwaysPolicy("bump_min_fix").rank(c, c.valid)[0] == "bump_min_same_major"
    assert AlwaysPolicy("bump_latest").rank(c, c.valid) == ["bump_latest", "bump_min_same_major"]


def test_always_policy_falls_back_in_action_order():
    c = ctx(["bump_min_same_major", "suppress"])
    assert AlwaysPolicy("bump_latest").rank(c, c.valid) == ["bump_min_same_major", "suppress"]


def test_random_policy_is_seeded_permutation():
    c = ctx(["bump_min_same_major", "bump_min_fix", "bump_latest", "suppress"])
    a = RandomPolicy(seed=7).rank(c, c.valid)
    b = RandomPolicy(seed=7).rank(c, c.valid)
    assert a == b and sorted(a) == sorted(c.valid)


def test_parse_policy():
    assert parse_policy("rule").name == "rule"
    assert parse_policy("always:bump_latest").name == "always:bump_latest"
    assert parse_policy("random:3").name == "random"


def test_peer_aware_policy_tries_blocked_actions_last():
    from argon_crs.actions import Candidate
    from argon_crs.peers import PeerCheck, PeerConflict
    from argon_crs.policy.base import parse_policy
    from argon_crs.policy.baselines import PeerAware, RulePolicy
    from test_features import ctx

    c = ctx(level="imported")
    conflict = PeerConflict("x@1.0.0", "p", "^1.0.0", "1.2.0")
    blocked = dataclasses.replace(c, peers=PeerCheck(by_action=(("bump_min_same_major", (conflict,)),)))
    policy = PeerAware(RulePolicy())
    assert policy.name == "rule+peers"
    assert RulePolicy().rank(blocked, blocked.valid) == ["suppress", "bump_min_same_major", "bump_latest"]
    assert policy.rank(blocked, blocked.valid) == ["suppress", "bump_latest", "bump_min_same_major"]
    assert policy.rank(c, c.valid) == RulePolicy().rank(c, c.valid)  # no peer data: same as the rule
    assert parse_policy("rule+peers").name == "rule+peers"
