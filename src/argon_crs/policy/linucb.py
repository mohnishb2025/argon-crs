"""LinUCB (Li et al., 2010), disjoint arms: one ridge-regression reward model per action.

score(a) = theta_a . x + alpha * sqrt(x . A_a^-1 . x),  theta_a = A_a^-1 b_a,  x = features(ctx, a)

Trained with bandit feedback: after choosing an action it sees only that action's reward.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Callable

import numpy as np

from ..actions import ACTIONS
from ..features import DIM, FEATURE_NAMES, features


class LinUCB:
    name = "linucb"

    def __init__(
        self,
        actions: tuple[str, ...] = ACTIONS,
        dim: int = DIM,
        alpha: float = 1.0,
        ridge: float = 1.0,
        featurizer: Callable = features,
        feature_names: tuple[str, ...] = FEATURE_NAMES,
    ) -> None:
        self.actions = tuple(actions)
        self.dim = dim
        self.alpha = float(alpha)
        self.ridge = float(ridge)
        self.featurizer = featurizer
        self.feature_names = tuple(feature_names)
        self.A = {a: ridge * np.eye(dim) for a in self.actions}
        self.b = {a: np.zeros(dim) for a in self.actions}

    def _score(self, ctx, action: str) -> float:
        x = self.featurizer(ctx, action)
        a_inv = np.linalg.inv(self.A[action])
        theta = a_inv @ self.b[action]
        return float(theta @ x + self.alpha * np.sqrt(x @ a_inv @ x))

    def scores(self, ctx, valid: list[str]) -> dict[str, float]:
        return {a: self._score(ctx, a) for a in valid}

    def rank(self, ctx, valid: list[str]) -> list[str]:
        s = self.scores(ctx, valid)
        return sorted(valid, key=lambda a: (-s[a], self.actions.index(a)))

    def update(self, ctx, action: str, reward: float) -> None:
        x = self.featurizer(ctx, action)
        self.A[action] += np.outer(x, x)
        self.b[action] += reward * x

    def greedy(self) -> "LinUCB":
        g = copy.deepcopy(self)
        g.alpha = 0.0
        return g

    def save(self, path: Path) -> None:
        payload = {
            "model": "LinUCB (disjoint)",
            "alpha": self.alpha,
            "ridge": self.ridge,
            "feature_names": list(self.feature_names),
            "actions": list(self.actions),
            "A": {a: self.A[a].tolist() for a in self.actions},
            "b": {a: self.b[a].tolist() for a in self.actions},
        }
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(payload, indent=1), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "LinUCB":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if tuple(data["feature_names"]) != FEATURE_NAMES:
            raise ValueError("model was trained with different feature names than this code computes")
        policy = cls(actions=tuple(data["actions"]), alpha=data["alpha"], ridge=data["ridge"])
        policy.A = {a: np.array(m) for a, m in data["A"].items()}
        policy.b = {a: np.array(v) for a, v in data["b"].items()}
        return policy
