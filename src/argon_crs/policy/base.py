"""What a remediation policy sees and must do."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..actions import ACTIONS, Candidate
from ..peers import PeerCheck
from ..reachability import Reachability
from ..scanner import Finding


@dataclass(frozen=True)
class DecisionContext:
    """One decision: which candidate action to try first for one vulnerable direct dependency."""

    finding: Finding
    reach: Reachability
    candidates: list[Candidate]
    peers: PeerCheck | None = None  # predicted npm peer-dependency conflicts; None if not checked

    @property
    def valid(self) -> list[str]:
        return [c.action for c in self.candidates]

    def candidate(self, action: str) -> Candidate:
        return next(c for c in self.candidates if c.action == action)

    def provider(self, action: str) -> str | None:
        """The valid action whose candidate also stands for `action` (bumps to the same version are merged)."""
        for c in self.candidates:
            if c.action == action or action in c.merged:
                return c.action
        return None


class Policy(Protocol):
    name: str

    def rank(self, ctx: DecisionContext, valid: list[str]) -> list[str]: ...

    def update(self, ctx: DecisionContext, action: str, reward: float) -> None: ...


def in_action_order(actions: list[str]) -> list[str]:
    return sorted(actions, key=ACTIONS.index)


def parse_policy(spec: str) -> Policy:
    """`rule`, `rule+peers`, `random[:seed]`, `always:<action>` or `linucb:<model.json>`."""
    from .baselines import AlwaysPolicy, PeerAware, RandomPolicy, RulePolicy

    if spec == "rule+peers":
        return PeerAware(RulePolicy())
    kind, _, arg = spec.partition(":")
    if kind == "rule":
        return RulePolicy()
    if kind == "random":
        return RandomPolicy(seed=int(arg) if arg else 0)
    if kind == "always" and arg in ACTIONS:
        return AlwaysPolicy(arg)
    if kind == "linucb" and arg:
        from pathlib import Path

        from .linucb import LinUCB

        return LinUCB.load(Path(arg)).greedy()
    raise ValueError(f"unknown policy {spec!r}")
