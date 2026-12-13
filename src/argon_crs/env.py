"""The remediation environment over the corpus: one decision per vulnerable direct dependency.

Each decision is a single step (choose which action to try first), so this is a contextual
bandit, not a multi-step reinforcement-learning problem. Rewards come from the measured outcome
table; the environment never runs tests itself.
"""

from __future__ import annotations

import hashlib
import json
import pickle
from dataclasses import dataclass, field
from pathlib import Path

from .corpus.outcomes import load_outcomes
from .policy.base import DecisionContext

FAILED = {"install_failed", "tests_failed", "timed_out", "cannot_verify"}


@dataclass(frozen=True)
class RewardConfig:
    fail: float = -1.0
    fixed: float = 1.0
    minor: float = 0.1
    major: float = 0.3
    per_lock_change: float = 0.01
    lock_cap: int = 20
    remove: float = 1.0
    suppress_ok: float = 0.3
    suppress_bad: float = -1.0
    suppress_unknown: float = 0.0  # real repositories: no ground truth for reachability
    not_removed: float = -0.5


def reward(row: dict, truth: dict, cfg: RewardConfig) -> float:
    """Reward for one measured outcome. `truth["reachable"]` is corpus ground truth, used only for `suppress`."""
    if row["action"] == "suppress":
        if truth.get("reachable") is None:
            return cfg.suppress_unknown
        return cfg.suppress_bad if truth["reachable"] else cfg.suppress_ok
    if row["status"] != "ok":
        return cfg.fail
    if row["action"] == "remove_unused":
        return cfg.remove
    if not row["vuln_removed"]:
        return cfg.not_removed
    penalty = {"major": cfg.major, "minor": cfg.minor}.get(row["distance"], 0.0)
    return cfg.fixed - penalty - cfg.per_lock_change * min(row["lock_changed"], cfg.lock_cap)


@dataclass(frozen=True)
class Decision:
    repo: str
    ctx: DecisionContext
    truth: dict

    @property
    def package(self) -> str:
        return self.ctx.finding.dep.name


@dataclass
class RemediationEnv:
    contexts: dict[tuple[str, str], Decision]
    outcomes: dict[tuple[str, str, str], dict]
    splits: dict[str, list[str]]
    cfg: RewardConfig = field(default_factory=RewardConfig)
    dropped: dict[str, int] = field(default_factory=dict)  # had candidates, but some outcome is missing
    no_candidates: dict[str, int] = field(default_factory=dict)  # no fix, removal or suppress to try

    def _complete(self, d: Decision) -> bool:
        return bool(d.ctx.candidates) and all((d.repo, d.package, a) in self.outcomes for a in d.ctx.valid)

    def decisions(self, split: str) -> list[Decision]:
        repos = set(self.splits[split])
        chosen = [d for key, d in sorted(self.contexts.items()) if d.repo in repos]
        complete = [d for d in chosen if self._complete(d)]
        self.no_candidates[split] = sum(1 for d in chosen if not d.ctx.candidates)
        self.dropped[split] = len(chosen) - len(complete) - self.no_candidates[split]
        return complete

    def valid(self, d: Decision) -> list[str]:
        return d.ctx.valid

    def outcome(self, d: Decision, action: str) -> dict:
        return self.outcomes[(d.repo, d.package, action)]

    def reward(self, d: Decision, action: str) -> float:
        return reward(self.outcome(d, action), d.truth, self.cfg)

    def oracle(self, d: Decision) -> str:
        return max(self.valid(d), key=lambda a: (self.reward(d, a), -d.ctx.valid.index(a)))

    @classmethod
    def from_corpus(cls, corpus_dir: Path, snapshot_dir: Path, symbols: dict, cfg: RewardConfig | None = None,
                    cache_dir: Path | None = None) -> "RemediationEnv":
        """Build from a corpus folder. Without truth.jsonl (real repositories), reachability truth is unknown."""
        corpus_dir = Path(corpus_dir)
        truth = {}
        truth_path = corpus_dir / "truth.jsonl"
        for line in (truth_path.read_text(encoding="utf-8").splitlines() if truth_path.exists() else []):
            row = json.loads(line)
            truth[(row["repo"], row["package"])] = row
        splits = json.loads((corpus_dir / "splits.json").read_text(encoding="utf-8"))
        outcomes = load_outcomes(corpus_dir / "outcomes.jsonl")
        excluded = {e["repo"] for e in json.loads((corpus_dir / "excluded.json").read_text(encoding="utf-8"))} \
            if (corpus_dir / "excluded.json").exists() else set()
        contexts = _cached_contexts(corpus_dir, Path(snapshot_dir), symbols, cache_dir, excluded)
        if truth_path.exists():
            decisions = {key: Decision(key[0], ctx, truth[key]) for key, ctx in contexts.items() if key in truth}
        else:
            decisions = {key: Decision(key[0], ctx, {"reachable": None}) for key, ctx in contexts.items()}
        return cls(decisions, outcomes, splits, cfg or RewardConfig())


def _cached_contexts(corpus_dir: Path, snapshot_dir: Path, symbols: dict, cache_dir: Path | None,
                     excluded: set[str]) -> dict[tuple[str, str], DecisionContext]:
    h = hashlib.sha256()
    for path in (corpus_dir / "truth.jsonl", snapshot_dir / "osv.json", snapshot_dir / "npm.json",
                 snapshot_dir / "peers.json"):
        if path.exists():
            h.update(path.read_bytes())
    h.update(str(corpus_dir.resolve()).encode())
    h.update(json.dumps(symbols, sort_keys=True).encode())
    h.update(",".join(sorted(excluded)).encode())
    cache = (cache_dir / f"contexts-{h.hexdigest()[:16]}.pkl") if cache_dir else None
    if cache and cache.exists():
        return pickle.loads(cache.read_bytes())
    from .corpus.outcomes import corpus_repos, default_contexts_for

    contexts_for = default_contexts_for(snapshot_dir, symbols)
    out = {}
    for repo in (p for p in corpus_repos(corpus_dir) if p.name not in excluded):
        for ctx in contexts_for(repo):
            out[(repo.name, ctx.finding.dep.name)] = ctx
    if cache:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_bytes(pickle.dumps(out))
    return out
