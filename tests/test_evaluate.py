import numpy as np
import pytest

from argon_crs.env import Decision, RemediationEnv, RewardConfig
from argon_crs.evaluate import (
    bootstrap_ci,
    decision_metrics,
    evaluate,
    paired_verdict,
    render_evaluation_md,
    train_linucb,
)
from argon_crs.policy.baselines import AlwaysPolicy, RulePolicy
from test_env import row
from test_features import ctx


def make_env(n=12):
    """Half the decisions: minor bump passes, major bump fails. Other half: minor fails, major passes."""
    contexts, outcomes = {}, {}
    for i in range(n):
        repo = f"repo-{i:03d}"
        c = ctx(level="vulnerable_call", esm=frozenset({"2.0.0"}) if i % 2 == 0 else frozenset())
        contexts[(repo, "p")] = Decision(repo, c, {"reachable": True})
        minor_ok, major_ok = (False, True) if i % 2 else (True, False)
        outcomes[(repo, "p", "bump_min_same_major")] = row(status="ok" if minor_ok else "tests_failed")
        outcomes[(repo, "p", "bump_latest")] = row(action="bump_latest", distance="major", lock_changed=0,
                                                    status="ok" if major_ok else "tests_failed")
        outcomes[(repo, "p", "suppress")] = row(action="suppress", status="not_run", vuln_removed=False, distance="none", lock_changed=0)
    repos = [f"repo-{i:03d}" for i in range(n)]
    splits = {"train": repos[: n // 2 * 1], "heldout_repo": repos[n // 2:], "heldout_package": []}
    return RemediationEnv(contexts, outcomes, splits, RewardConfig())


def test_decision_metrics_first_action():
    env = make_env()
    d = env.decisions("train")[0]  # even index: minor ok, major fails
    m = decision_metrics(env, d, ["bump_latest", "bump_min_same_major", "suppress"], budget=3)
    assert m["reward"] == -1.0 and m["fixed_first"] == 0.0 and m["broke_tests"] == 1.0
    assert m["fixed_within_budget"] == 1.0 and m["runs"] == 2


def test_suppress_first_ends_without_fix():
    env = make_env()
    d = env.decisions("train")[0]
    m = decision_metrics(env, d, ["suppress", "bump_min_same_major"], budget=3)
    assert m["unsafe_suppress"] == 1.0 and m["runs"] == 0 and m["fixed_within_budget"] == 0.0


def test_always_latest_fix_rate_matches_hand_count():
    env = make_env()
    res = evaluate(env, "train", seeds=2, alpha=1.0)
    latest = res["policies"]["always:bump_latest"]
    # train = repo-000..005: odd indices (3 of 6) pass the major bump
    assert latest["fixed_first"]["mean"] == pytest.approx(0.5)
    assert res["policies"]["oracle"]["reward"]["mean"] >= max(p["reward"]["mean"] for p in res["policies"].values())


def test_linucb_learns_esm_signal():
    env = make_env(40)
    env.splits = {"train": [f"repo-{i:03d}" for i in range(30)], "heldout_repo": [f"repo-{i:03d}" for i in range(30, 40)], "heldout_package": []}
    policy = train_linucb(env, env.decisions("train"), alpha=0.3, seed=1, epochs=5).greedy()
    picks = [policy.rank(d.ctx, d.ctx.valid)[0] for d in env.decisions("heldout_repo")]
    oracle = [env.oracle(d) for d in env.decisions("heldout_repo")]
    assert np.mean([p == o for p, o in zip(picks, oracle)]) >= 0.9


def test_bootstrap_ci_contains_mean():
    values = np.array([0.0, 1.0, 1.0, 0.5, 0.2, 0.9])
    lo, hi = bootstrap_ci(values, seed=3)
    assert lo <= values.mean() <= hi


def test_paired_verdict():
    a = np.array([1.0, 0.0, 1.0, 0.0])
    assert paired_verdict(a, a.copy(), seed=0)["verdict"] == "no clear difference"
    assert paired_verdict(a + 1.0, a, seed=0)["verdict"] == "better"
    assert paired_verdict(a, a + 1.0, seed=0)["verdict"] == "worse"


def test_render_mentions_verdict_and_policies():
    env = make_env()
    results = {"splits": {"heldout_repo": evaluate(env, "heldout_repo", seeds=2, alpha=1.0, train_split="train")}}
    md = render_evaluation_md(results)
    for name in ("random", "always:bump_min_fix", "always:bump_latest", "rule", "linucb", "oracle"):
        assert f"| {name} |" in md
    assert "LinUCB vs rule" in md


def test_cli_eval_writes_report(tmp_path, monkeypatch):
    import json

    import argon_crs.cli as cli
    from argon_crs.env import RemediationEnv

    env = make_env(24)
    env.splits = {"train": [f"repo-{i:03d}" for i in range(12)], "heldout_repo": [f"repo-{i:03d}" for i in range(12, 18)],
                  "heldout_package": [f"repo-{i:03d}" for i in range(18, 24)]}
    monkeypatch.setattr(RemediationEnv, "from_corpus", classmethod(lambda cls, *a, **k: env))
    monkeypatch.setattr(cli, "corpus_stats", lambda corpus, env: {"repos": 24, "scenarios": 1, "packages": 1, "excluded": 0,
                                                                   "decisions": 24, "runs": 48, "broken_bumps": 24, "bump_runs": 48})
    out_json, out_md, model = tmp_path / "eval.json", tmp_path / "evaluation.md", tmp_path / "linucb.json"
    code = cli.main(["eval", "--corpus", str(tmp_path), "--snapshot-dir", str(tmp_path), "--seeds", "2",
                     "--out", str(out_json), "--md", str(out_md), "--model", str(model)])
    assert code == 0
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert set(data["splits"]) == {"heldout_repo", "heldout_package"}
    assert "LinUCB vs rule" in out_md.read_text(encoding="utf-8")
    assert model.exists()


def test_repo_level_bootstrap_is_wider_for_correlated_decisions():
    values = np.array([1.0] * 10 + [0.0] * 10 + [1.0] * 10 + [0.0] * 10 + [1.0] * 10 + [0.0] * 10)
    groups = np.repeat(np.arange(6), 10)
    lo_d, hi_d = bootstrap_ci(values, seed=1)
    lo_g, hi_g = bootstrap_ci(values, seed=1, groups=groups)
    assert (hi_g - lo_g) > 2 * (hi_d - lo_d)


def test_metrics_skip_suppress_after_failed_removal():
    from dataclasses import replace

    from argon_crs.actions import Candidate

    env = make_env()
    d = env.decisions("train")[0]
    cands = [Candidate("bump_min_same_major", "p", "1.0.0", "1.2.0", "minor", manifest_key="p"),
             Candidate("remove_unused", "p", "1.0.0", None, "none", manifest_key="p"),
             Candidate("suppress", "p", "1.0.0", None, "none", manifest_key="p")]
    d = replace(d, ctx=replace(d.ctx, candidates=cands))
    env.outcomes[(d.repo, "p", "remove_unused")] = row(action="remove_unused", status="tests_failed", distance="none")
    m = decision_metrics(env, d, ["remove_unused", "suppress", "bump_min_same_major"], budget=3)
    assert m["runs"] == 2 and m["fixed_within_budget"] == 1.0


def test_budget_label_follows_budget():
    env = make_env()
    results = {"splits": {"heldout_repo": evaluate(env, "heldout_repo", seeds=1, alpha=1.0, budget=2)}}
    assert "Fixed within 2 runs" in render_evaluation_md(results)


def test_evaluate_can_train_on_one_env_and_test_on_another():
    train_env = make_env(30)
    train_env.splits = {"train": [f"repo-{i:03d}" for i in range(30)], "heldout_repo": [], "heldout_package": []}
    real = make_env(10)
    real.splits = {"realworld": [f"repo-{i:03d}" for i in range(10)]}
    for d in list(real.contexts.values()):
        real.contexts[(d.repo, d.package)] = type(d)(d.repo, d.ctx, {"reachable": None})
    res = evaluate(real, "realworld", seeds=2, alpha=0.3, train_env=train_env)
    assert res["n_decisions"] == 10
    assert res["policies"]["linucb"]["reward"]["mean"] >= res["policies"]["random"]["reward"]["mean"]
    assert res["policies"]["oracle"]["suppressed"]["mean"] == 0.0
