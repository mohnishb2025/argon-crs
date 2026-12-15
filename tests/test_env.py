import pytest

from argon_crs.env import Decision, RemediationEnv, RewardConfig, reward
from test_features import ctx

CFG = RewardConfig()


def row(action="bump_min_same_major", status="ok", vuln_removed=True, distance="minor", lock_changed=3):
    return {"action": action, "status": status, "vuln_removed": vuln_removed, "distance": distance, "lock_changed": lock_changed}


REACHABLE = {"reachable": True}
UNREACHABLE = {"reachable": False}


def test_reward_failure():
    assert reward(row(status="tests_failed"), REACHABLE, CFG) == -1.0
    assert reward(row(status="install_failed"), REACHABLE, CFG) == -1.0
    assert reward(row(status="timed_out"), REACHABLE, CFG) == -1.0


def test_reward_minor_bump():
    assert reward(row(), REACHABLE, CFG) == pytest.approx(1 - 0.1 - 0.03)


def test_reward_major_bump_lock_cap():
    assert reward(row(distance="major", lock_changed=50), REACHABLE, CFG) == pytest.approx(1 - 0.3 - 0.2)


def test_reward_patch_bump():
    assert reward(row(distance="patch", lock_changed=0), REACHABLE, CFG) == pytest.approx(1.0)


def test_reward_bump_without_removal():
    assert reward(row(vuln_removed=False), REACHABLE, CFG) == -0.5


def test_reward_remove_unused():
    assert reward(row(action="remove_unused", distance="none", lock_changed=4), UNREACHABLE, CFG) == 1.0


def test_reward_suppress():
    s = row(action="suppress", status="not_run", vuln_removed=False, distance="none", lock_changed=0)
    assert reward(s, UNREACHABLE, CFG) == 0.3
    assert reward(s, REACHABLE, CFG) == -1.0


@pytest.fixture
def env():
    c1, c2 = ctx(level="imported"), ctx(level="vulnerable_call")
    decisions = {
        ("repo-001", "p"): Decision("repo-001", c1, {"reachable": False}),
        ("repo-002", "p"): Decision("repo-002", c2, {"reachable": True}),
    }
    outcomes = {
        ("repo-001", "p", "bump_min_same_major"): row(),
        ("repo-001", "p", "bump_latest"): row(action="bump_latest", status="tests_failed", distance="major"),
        ("repo-001", "p", "suppress"): row(action="suppress", status="not_run", vuln_removed=False, distance="none", lock_changed=0),
        ("repo-002", "p", "bump_min_same_major"): row(status="tests_failed"),
        ("repo-002", "p", "bump_latest"): row(action="bump_latest", distance="major", lock_changed=0),
        ("repo-002", "p", "suppress"): row(action="suppress", status="not_run", vuln_removed=False, distance="none", lock_changed=0),
    }
    splits = {"train": ["repo-001"], "heldout_repo": ["repo-002"], "heldout_package": []}
    return RemediationEnv(decisions, outcomes, splits, CFG)


def test_env_split_and_valid(env):
    train = env.decisions("train")
    assert [d.repo for d in train] == ["repo-001"]
    assert env.valid(train[0]) == ["bump_min_same_major", "bump_latest", "suppress"]


def test_env_oracle(env):
    assert env.oracle(env.decisions("train")[0]) == "bump_min_same_major"
    assert env.oracle(env.decisions("heldout_repo")[0]) == "bump_latest"


def test_env_reward_lookup(env):
    d = env.decisions("heldout_repo")[0]
    assert env.reward(d, "bump_min_same_major") == -1.0
    assert env.reward(d, "suppress") == -1.0  # reachable


def test_env_drops_decisions_without_outcomes(env):
    env.outcomes.pop(("repo-002", "p", "bump_latest"))
    assert env.decisions("heldout_repo") == []
    assert env.dropped["heldout_repo"] == 1


def test_suppress_with_unknown_reachability_scores_zero():
    s = row(action="suppress", status="not_run", vuln_removed=False, distance="none", lock_changed=0)
    assert reward(s, {"reachable": None}, CFG) == 0.0


def test_env_counts_decisions_without_any_fix_apart(env):
    from dataclasses import replace

    d = env.contexts[("repo-002", "p")]
    env.contexts[("repo-002", "p")] = replace(d, ctx=replace(d.ctx, candidates=[]))
    assert env.decisions("heldout_repo") == []
    assert env.dropped["heldout_repo"] == 0
    assert env.no_candidates["heldout_repo"] == 1
