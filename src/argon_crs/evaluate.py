"""Held-out evaluation of the learned policy against simple baselines.

Every number here comes from the measured outcome table. Seeded policies (random, LinUCB) are
run with several seeds; per-decision results are averaged over seeds. 95% intervals come from a
bootstrap that resamples repositories (decisions in one repository are not independent).
LinUCB vs a baseline is judged on paired per-decision rewards, resampled the same way.
"""

from __future__ import annotations

import dataclasses
import random
from datetime import datetime, timezone

import numpy as np

from .env import Decision, RemediationEnv, RewardConfig
from .policy.baselines import AlwaysPolicy, PeerAware, RandomPolicy, RulePolicy
from .policy.linucb import LinUCB

POLICY_NAMES = ("random", "always:bump_min_fix", "always:bump_latest", "rule", "rule+peers", "linucb", "oracle")
# Real-world evaluation adds "linucb+real": trained on the corpus plus the other real repositories.
REAL_POLICY_NAMES = (*POLICY_NAMES[:-1], "linucb+real", "oracle")
COMPARE = (("linucb", "rule"), ("linucb", "rule+peers"), ("linucb", "always:bump_min_fix"),
           ("linucb", "always:bump_latest"))
REAL_COMPARE = (*COMPARE, ("linucb+real", "rule"), ("linucb+real", "rule+peers"), ("linucb+real", "linucb"))
METRICS = ("reward", "fixed_first", "broke_tests", "suppressed", "unsafe_suppress", "fixed_within_budget", "runs")
METRIC_LABELS = {
    "reward": "Mean reward",
    "fixed_first": "Fixed at first try",
    "broke_tests": "First try broke tests",
    "suppressed": "Suppressed",
    "unsafe_suppress": "Unsafe suppress",
    "fixed_within_budget": "Fixed within {budget} runs",
    "runs": "Sandbox runs used",
}


def decision_metrics(env: RemediationEnv, d: Decision, order: list[str], budget: int = 3) -> dict[str, float]:
    """Metrics for one ranked list of actions, following the pipeline's rules (suppress ends the decision)."""

    def is_fix(action: str) -> bool:
        row = env.outcome(d, action)
        return row["status"] == "ok" and (action == "remove_unused" or bool(row["vuln_removed"]))

    first = order[0]
    first_row = env.outcome(d, first)
    runs, fixed, removal_failed = 0, False, False
    for action in order:  # same rules as pipeline._decide
        if action == "suppress" and removal_failed:
            continue
        if action == "suppress" or runs >= budget:
            break
        runs += 1
        status = env.outcome(d, action)["status"]
        if status == "ok":
            fixed = is_fix(action)
            break
        if status == "cannot_verify":
            break
        if action == "remove_unused":
            removal_failed = True
    return {
        "reward": env.reward(d, first),
        "fixed_first": float(first != "suppress" and is_fix(first)),
        "broke_tests": float(first != "suppress" and first_row["status"] != "ok"),
        "suppressed": float(first == "suppress"),
        "unsafe_suppress": float(first == "suppress" and d.truth.get("reachable") is True),
        "fixed_within_budget": float(fixed),
        "runs": float(runs),
    }


def train_linucb(env: RemediationEnv, decisions: list[Decision], alpha: float, seed: int, epochs: int = 5) -> LinUCB:
    policy = LinUCB(alpha=alpha)
    rng = random.Random(seed)
    order = list(decisions)
    for _ in range(epochs):
        rng.shuffle(order)
        for d in order:
            action = policy.rank(d.ctx, d.ctx.valid)[0]
            policy.update(d.ctx, action, env.reward(d, action))  # bandit feedback: chosen action only
    return policy


def select_alpha(env: RemediationEnv, train: list[Decision], grid=(0.1, 0.3, 1.0, 3.0), folds: int = 5,
                 seed: int = 2026) -> float:
    """k-fold over training repos: the exploration weight with the best greedy reward on the held-out fold."""
    repos = sorted({d.repo for d in train})
    random.Random(seed).shuffle(repos)
    fold_of = {repo: i % folds for i, repo in enumerate(repos)}
    best, best_score = grid[0], -np.inf
    for alpha in grid:
        scores = []
        for k in range(folds):
            fit = [d for d in train if fold_of[d.repo] != k]
            held = [d for d in train if fold_of[d.repo] == k]
            if not fit or not held:
                continue
            g = train_linucb(env, fit, alpha, seed=0).greedy()
            scores += [env.reward(d, g.rank(d.ctx, d.ctx.valid)[0]) for d in held]
        score = float(np.mean(scores)) if scores else -np.inf
        if score > best_score:
            best, best_score = alpha, score
    return best


def bootstrap_ci(values: np.ndarray, n: int = 2000, seed: int = 2026, level: float = 0.95,
                 groups: np.ndarray | None = None) -> tuple[float, float]:
    """Percentile bootstrap of the mean. With `groups`, whole groups (repositories) are resampled."""
    values = np.asarray(values, dtype=float)
    if len(values) == 0:
        return (float("nan"), float("nan"))
    rng = np.random.default_rng(seed)
    if groups is None:
        means = rng.choice(values, size=(n, len(values)), replace=True).mean(axis=1)
    else:
        groups = np.asarray(groups)
        labels = np.unique(groups)
        sums = np.array([values[groups == g].sum() for g in labels])
        counts = np.array([(groups == g).sum() for g in labels])
        picks = rng.integers(0, len(labels), size=(n, len(labels)))
        means = sums[picks].sum(axis=1) / counts[picks].sum(axis=1)
    tail = (1 - level) / 2 * 100
    return float(np.percentile(means, tail)), float(np.percentile(means, 100 - tail))


def paired_verdict(a: np.ndarray, b: np.ndarray, seed: int = 2026, groups: np.ndarray | None = None) -> dict:
    """Is policy a's per-decision reward higher than b's? Bootstrap CI of the mean paired difference."""
    # Seeded policies are averaged over seeds, so equal rewards can differ by ~1e-16. Round that away.
    diff = np.round(np.asarray(a, dtype=float) - np.asarray(b, dtype=float), 9)
    lo, hi = bootstrap_ci(diff, seed=seed, groups=groups)
    verdict = "better" if lo > 0 else ("worse" if hi < 0 else "no clear difference")
    return {"mean_diff": float(diff.mean()) if len(diff) else float("nan"), "ci": [lo, hi], "verdict": verdict,
            "wins": int((diff > 0).sum()), "losses": int((diff < 0).sum())}


def _orders(env: RemediationEnv, name: str, decisions: list[Decision], train: list[Decision], seed: int,
            alpha: float, epochs: int, train_env: RemediationEnv | None = None) -> list[list[str]]:
    if name == "oracle":
        return [sorted(d.ctx.valid, key=lambda a: (-env.reward(d, a), d.ctx.valid.index(a))) for d in decisions]
    if name == "linucb+real":
        return _leave_one_repo_out(env, decisions, train, seed, alpha, epochs, train_env or env)
    if name == "linucb":
        policy = train_linucb(train_env or env, train, alpha, seed, epochs).greedy()
    elif name == "random":
        policy = RandomPolicy(seed)
    elif name == "rule":
        policy = RulePolicy()
    elif name == "rule+peers":
        policy = PeerAware(RulePolicy())
    else:
        policy = AlwaysPolicy(name.split(":", 1)[1])
    return [policy.rank(d.ctx, d.ctx.valid) for d in decisions]


def merge_envs(a: RemediationEnv, b: RemediationEnv) -> RemediationEnv:
    """One env holding both envs' decisions and outcomes (repository names must not clash)."""
    clash = {k[0] for k in a.contexts} & {k[0] for k in b.contexts}
    if clash:
        raise ValueError(f"repositories in both envs: {sorted(clash)[:3]}")
    return RemediationEnv({**a.contexts, **b.contexts}, {**a.outcomes, **b.outcomes}, {**a.splits, **b.splits}, a.cfg)


def _leave_one_repo_out(env: RemediationEnv, decisions: list[Decision], train: list[Decision], seed: int,
                        alpha: float, epochs: int, train_env: RemediationEnv) -> list[list[str]]:
    """For each repository: LinUCB trained on `train` plus every complete decision of `env` in other repositories."""
    pool = {(d.repo, d.package): d for split in env.splits for d in env.decisions(split)}
    merged = merge_envs(train_env, env) if train_env is not env else env
    policies: dict[str, object] = {}
    out = []
    for d in decisions:
        if d.repo not in policies:
            others = [x for key, x in sorted(pool.items()) if x.repo != d.repo]
            policies[d.repo] = train_linucb(merged, [*train, *others], alpha, seed, epochs).greedy()
        out.append(policies[d.repo].rank(d.ctx, d.ctx.valid))
    return out


def evaluate(env: RemediationEnv, split: str, seeds: int = 20, alpha: float | None = None, train_split: str = "train",
             budget: int = 3, epochs: int = 5, train_env: RemediationEnv | None = None,
             policies: tuple[str, ...] = POLICY_NAMES, compare: tuple[tuple[str, str], ...] | None = None) -> dict:
    """Evaluate on `split` of `env`; LinUCB is trained on `train_split` of `train_env` (default: the same env)."""
    source = train_env or env
    decisions = env.decisions(split)
    train = source.decisions(train_split)
    alpha = select_alpha(source, train) if alpha is None else alpha
    per_policy: dict[str, dict[str, np.ndarray]] = {}
    seed_means: dict[str, list[float]] = {}
    for name in policies:
        seeded = name in ("random", "linucb", "linucb+real")
        runs = []
        for seed in range(seeds if seeded else 1):
            orders = _orders(env, name, decisions, train, seed, alpha, epochs, source)
            runs.append([decision_metrics(env, d, o, budget) for d, o in zip(decisions, orders)])
        per_policy[name] = {m: np.array([[r[i][m] for i in range(len(decisions))] for r in runs]).mean(axis=0)
                            for m in METRICS}
        seed_means[name] = [float(np.mean([x["reward"] for x in r])) if r else float("nan") for r in runs]
    groups = np.array([d.repo for d in decisions])
    summary = {
        name: {m: {"mean": float(v.mean()) if len(v) else float("nan"), "ci": list(bootstrap_ci(v, groups=groups))}
               for m, v in metrics.items()}
        for name, metrics in per_policy.items()
    }
    pairs = compare if compare is not None else tuple(c for c in REAL_COMPARE if c[0] in policies and c[1] in policies)
    verdicts = {
        f"{a} vs {b}": paired_verdict(per_policy[a]["reward"], per_policy[b]["reward"], groups=groups)
        for a, b in pairs
    }
    return {
        "split": split,
        "ground_truth": any(d.truth.get("reachable") is not None for d in decisions),
        "n_decisions": len(decisions),
        "n_repos": len({d.repo for d in decisions}),
        "dropped": env.dropped.get(split, 0),
        "no_candidates": env.no_candidates.get(split, 0),
        "alpha": alpha,
        "seeds": seeds,
        "budget": budget,
        "policies": summary,
        "verdicts": verdicts,
        "linucb_seed_reward_std": float(np.std(seed_means["linucb"])) if "linucb" in seed_means else float("nan"),
    }


def sensitivity(env: RemediationEnv, split: str, alpha: float, seeds: int, majors=(0.1, 0.5)) -> dict:
    """Mean held-out reward of rule vs LinUCB when the major-bump penalty changes."""
    out = {}
    for major in majors:
        e = dataclasses.replace(env, cfg=dataclasses.replace(env.cfg, major=major), dropped={}, no_candidates={})
        r = evaluate(e, split, seeds=seeds, alpha=alpha)
        out[str(major)] = {name: r["policies"][name]["reward"]["mean"] for name in ("rule", "linucb", "oracle")}
        out[str(major)]["verdict"] = r["verdicts"]["linucb vs rule"]["verdict"]
    return out


def run_full_evaluation(env: RemediationEnv, seeds: int = 20, extra: dict | None = None) -> dict:
    train = env.decisions("train")
    alpha = select_alpha(env, train)
    results = {
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "reward_config": dataclasses.asdict(env.cfg),
        "train_decisions": len(train),
        "alpha": alpha,
        "splits": {split: evaluate(env, split, seeds=seeds, alpha=alpha) for split in ("heldout_repo", "heldout_package")},
    }
    results["sensitivity"] = sensitivity(env, "heldout_repo", alpha, seeds)
    results.update(extra or {})
    return results


def _n(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def _fmt(x: dict, pct: bool) -> str:
    if pct:
        return f"{x['mean'] * 100:.1f}% [{x['ci'][0] * 100:.1f}, {x['ci'][1] * 100:.1f}]"
    return f"{x['mean']:.3f} [{x['ci'][0]:.3f}, {x['ci'][1]:.3f}]"


def run_realworld_evaluation(real_env: RemediationEnv, train_env: RemediationEnv, alpha: float, seeds: int = 20,
                             extra: dict | None = None) -> dict:
    """LinUCB trained on the synthetic corpus's train split, tested on every split of the real-world env."""
    results = {
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "reward_config": dataclasses.asdict(real_env.cfg),
        "train_decisions": len(train_env.decisions("train")),
        "alpha": alpha,
        "splits": {split: evaluate(real_env, split, seeds=seeds, alpha=alpha, train_env=train_env,
                                   policies=REAL_POLICY_NAMES)
                   for split in real_env.splits},
    }
    results.update(extra or {})
    return results


def render_evaluation_md(results: dict, title: str = "Evaluation", command: str = "argon eval") -> str:
    lines = [f"# {title}", ""]
    if "intro" in results:
        lines += [*results["intro"], ""]
    if "created" in results:
        lines += [f"Generated by `{command}` on {results['created']}. Numbers are from the measured outcome table.", ""]
    if "corpus" in results:
        c = results["corpus"]
        lines += [
            "## Corpus",
            "",
            f"- {c['repos']} synthetic repositories generated from {c['scenarios']} hand-written scenarios "
            f"({c['packages']} npm packages with real OSV advisories). They are not real-world projects.",
            f"- {c['excluded']} repositories excluded because their own tests failed before any change.",
            f"- {c['decisions']} decisions (vulnerable direct dependencies); {c['runs']} sandbox runs measured.",
            f"- Upgrades that broke tests: {c['broken_bumps']} of {c['bump_runs']} upgrade runs.",
            "",
        ]
    if "reachability" in results:
        r = results["reachability"]

        def pr(m):
            p = "n/a" if m["precision"] is None else f"{m['precision']:.3f}"
            q = "n/a" if m["recall"] is None else f"{m['recall']:.3f}"
            return p, q

        ip, ir = pr(r["imported"])
        vp, vr = pr(r["vulnerable_call"])
        lines += [
            "## Reachability analysis vs ground truth",
            "",
            "| Level | Precision | Recall |",
            "| --- | --- | --- |",
            f"| imported | {ip} | {ir} |",
            f"| vulnerable function used | {vp} | {vr} |",
            "",
        ]
    if "reward_config" in results:
        lines += ["## Reward", "", "```json", __import__("json").dumps(results["reward_config"], indent=2), "```", ""]
    for split, res in results["splits"].items():
        lines += [
            f"## Split: {split}",
            "",
            f"{res['n_decisions']} decisions in {res['n_repos']} repositories ({res['dropped']} dropped for missing outcomes"
            + (f"; {res['no_candidates']} had no fix to try" if res.get("no_candidates") else "") + "). "
            f"LinUCB alpha {res['alpha']}, {res['seeds']} seeds. Brackets: 95% bootstrap interval, resampling repositories.",
            "",
            "| Policy | " + " | ".join(METRIC_LABELS[m].format(budget=res.get("budget", 3)) for m in METRICS) + " |",
            "| --- " * (len(METRICS) + 1) + "|",
        ]
        for name in res["policies"]:
            p = res["policies"][name]
            cells = [_fmt(p[m], pct=m not in ("reward", "runs"))
                     if m in p and (m != "unsafe_suppress" or res.get("ground_truth", True)) else "n/a" for m in METRICS]
            lines.append(f"| {name} | " + " | ".join(cells) + " |")
        lines.append("")
        for label, v in res["verdicts"].items():
            pretty = label.replace("linucb", "LinUCB")
            first = pretty.split(" vs ", 1)[0]
            lines.append(
                f"- {pretty}: mean reward difference {v['mean_diff']:+.3f} "
                f"[{v['ci'][0]:+.3f}, {v['ci'][1]:+.3f}]: **{v['verdict']}**."
                + (f" Averaged over seeds, {first}'s first choice scored higher on {_n(v['wins'], 'decision')} and lower on {v['losses']}."
                   if "wins" in v else "")
            )
        lines.append(f"- LinUCB mean reward varies by {res['linucb_seed_reward_std']:.3f} (std) across seeds.")
        if not res.get("ground_truth", True):
            lines.append("- Unsafe suppress: n/a. These repositories have no ground truth for whether the vulnerable "
                         "code is reached, so suppress scores 0 and cannot be judged safe or unsafe.")
        lines.append("")
    if "sensitivity" in results:
        lines += ["## Sensitivity to the major-upgrade penalty (heldout_repo)", "",
                  "| Major penalty | rule | LinUCB | oracle | LinUCB vs rule |", "| --- | --- | --- | --- | --- |"]
        for major, v in results["sensitivity"].items():
            lines.append(f"| {major} | {v['rule']:.3f} | {v['linucb']:.3f} | {v['oracle']:.3f} | {v['verdict']} |")
        lines.append("")
    return "\n".join(lines) + "\n"
