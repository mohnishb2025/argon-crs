import random

import numpy as np
import pytest

from argon_crs.features import FEATURE_NAMES
from argon_crs.policy.linucb import LinUCB
from test_features import ctx


def toy_features(h, action):
    return np.array([1.0, h])


def toy_reward(h, action):
    return 1.0 if (action == "B") == (h > 0.5) else 0.0


def train_toy(seed=0, steps=500, alpha=1.0):
    policy = LinUCB(actions=("A", "B"), dim=2, alpha=alpha, featurizer=toy_features)
    rng = random.Random(seed)
    for _ in range(steps):
        h = rng.random()
        a = policy.rank(h, ["A", "B"])[0]
        policy.update(h, a, toy_reward(h, a))
    return policy


def test_learns_contextual_rule():
    greedy = train_toy().greedy()
    grid = np.linspace(0, 1, 201)
    accuracy = np.mean([greedy.rank(h, ["A", "B"])[0] == ("B" if h > 0.5 else "A") for h in grid])
    assert accuracy > 0.9


def test_untried_action_gets_exploration_bonus():
    policy = LinUCB(actions=("A", "B"), dim=2, alpha=1.0, featurizer=toy_features)
    for _ in range(20):
        policy.update(0.3, "A", 0.5)
    scores = policy.scores(0.3, ["A", "B"])
    # A's mean is 0.5 with a shrinking bonus; B is untried: mean 0, bonus sqrt(x.x)
    assert scores["B"] == pytest.approx(np.sqrt(1 + 0.3**2))
    assert scores["B"] > scores["A"]


def test_greedy_has_no_bonus():
    g = train_toy().greedy()
    assert g.alpha == 0.0
    assert g.name == "linucb"


def test_rank_ties_follow_action_order():
    policy = LinUCB(actions=("A", "B"), dim=2, alpha=0.0, featurizer=toy_features)
    assert policy.rank(0.2, ["B", "A"]) == ["A", "B"]


def test_rank_only_valid_actions():
    policy = LinUCB(actions=("A", "B"), dim=2, alpha=1.0, featurizer=toy_features)
    assert policy.rank(0.2, ["B"]) == ["B"]


def test_save_load_roundtrip(tmp_path):
    policy = LinUCB(alpha=0.5)
    c = ctx()
    for a in c.valid:
        policy.update(c, a, 0.7)
    path = tmp_path / "model.json"
    policy.save(path)
    loaded = LinUCB.load(path)
    assert loaded.alpha == 0.5
    assert loaded.scores(c, c.valid) == pytest.approx(policy.scores(c, c.valid))


def test_load_rejects_feature_mismatch(tmp_path):
    policy = LinUCB()
    path = tmp_path / "model.json"
    policy.save(path)
    text = path.read_text(encoding="utf-8").replace(FEATURE_NAMES[1], "renamed_feature")
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="feature"):
        LinUCB.load(path)
