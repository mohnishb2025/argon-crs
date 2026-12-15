"""How accurate is the reachability analysis on the corpus? Compared with the generator's ground truth."""

from __future__ import annotations

import json
from pathlib import Path

from ..advisories import AdvisorySource
from ..reachability import Reachability, analyze
from ..registry import PackageRegistry
from ..scanner import scan


def _scores(tp: int, fp: int, fn: int, tn: int) -> dict:
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall}


def reach_metrics(pairs: list[tuple[dict, Reachability]]) -> dict:
    """`imported`: any import found vs truth. `vulnerable_call`: level vs truth `reachable`, curated packages only."""
    imp = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    vul = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for truth, r in pairs:
        predicted = r.level != "not_imported"
        imp[("t" if predicted == truth["imported"] else "f") + ("p" if predicted else "n")] += 1
        if truth.get("curated", True):
            predicted_v = r.level == "vulnerable_call"
            vul[("t" if predicted_v == truth["reachable"] else "f") + ("p" if predicted_v else "n")] += 1
    return {"decisions": len(pairs), "imported": _scores(**imp), "vulnerable_call": _scores(**vul)}


def evaluate_reachability(
    corpus_dir: Path, advisories: AdvisorySource, registry: PackageRegistry, symbols: dict
) -> dict:
    corpus_dir = Path(corpus_dir)
    truth_rows = [json.loads(line) for line in (corpus_dir / "truth.jsonl").read_text(encoding="utf-8").splitlines()]
    by_repo: dict[str, list[dict]] = {}
    for row in truth_rows:
        by_repo.setdefault(row["repo"], []).append(row)
    pairs = []
    missing = []
    for repo_id, rows in sorted(by_repo.items()):
        repo = corpus_dir / "repos" / repo_id
        result = scan(repo, advisories, registry, frozenset())
        reach = analyze(repo, result.findings, symbols)
        for row in rows:
            if row["package"] in reach:
                pairs.append((row, reach[row["package"]]))
            else:
                missing.append(f"{repo_id}:{row['package']}")
    metrics = reach_metrics(pairs)
    metrics["missing_findings"] = missing
    return metrics
