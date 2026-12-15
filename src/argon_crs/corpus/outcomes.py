"""Measure every valid action on every corpus decision once, in the sandbox: the outcome table.

The learner never runs tests itself; it reads rewards from this table, one chosen action at a
time (bandit feedback). Rows are appended as JSON lines, so an interrupted run can resume.
"""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable

from ..lockfile import LockfileError, parse_lockfile
from ..policy.base import DecisionContext
from ..sandbox import remove_copy
from ..semver import is_affected

ContextsFor = Callable[[Path], list[DecisionContext]]


def load_outcomes(path: Path) -> dict[tuple[str, str, str], dict]:
    rows = {}
    if Path(path).exists():
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                rows[(row["repo"], row["package"], row["action"])] = row
    return rows


def _vuln_removed(copy: Path, ctx: DecisionContext) -> bool:
    try:
        installed = {d.lock_path: d.version for d in parse_lockfile(copy)}
    except LockfileError:
        return False
    version = installed.get(ctx.finding.dep.lock_path)
    return version is None or not any(is_affected(version, a) for a in ctx.finding.all_advisories)


def corpus_repos(corpus_dir: Path) -> list[Path]:
    """Repository folders to use: those named in splits.json if it exists, else every folder in repos/."""
    corpus_dir = Path(corpus_dir)
    repos = sorted(p for p in (corpus_dir / "repos").iterdir() if p.is_dir())
    splits_path = corpus_dir / "splits.json"
    if splits_path.exists():
        splits = json.loads(splits_path.read_text(encoding="utf-8"))
        listed = {r for v in splits.values() if isinstance(v, list) for r in v}
        repos = [p for p in repos if p.name in listed]
    return repos


def default_contexts_for(snapshot_dir: Path, symbols: dict) -> ContextsFor:
    from ..cli import build_sources
    from ..pipeline import decision_contexts
    from ..reachability import analyze
    from ..scanner import scan

    from ..peers import PeerData

    advisories, registry, kev = build_sources(Path(snapshot_dir), Path(".argon-cache"))
    peers_path = Path(snapshot_dir) / "peers.json"
    peer_data = PeerData.load(peers_path) if peers_path.exists() else None

    def contexts_for(repo: Path) -> list[DecisionContext]:
        result = scan(repo, advisories, registry, kev)
        return decision_contexts(result, analyze(repo, result.findings, symbols), peer_data, repo)

    return contexts_for


def collect_outcomes(corpus_dir: Path, sandbox, out: Path, contexts_for: ContextsFor, workers: int = 4) -> None:
    corpus_dir, out = Path(corpus_dir), Path(out)
    done = load_outcomes(out)
    lock = threading.Lock()
    excluded: list[dict] = []

    def write(row: dict) -> None:
        with lock:
            with out.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(row, sort_keys=True) + "\n")

    def run_repo(repo: Path) -> None:
        name = repo.name
        baseline = done.get((name, "", "baseline"))
        if baseline is None:
            result, copy = sandbox.verify(repo, None)
            remove_copy(copy)
            if result.status == "network_error":
                return  # not recorded: a later run retries this repository
            baseline = {"repo": name, "package": "", "action": "baseline", "status": result.status,
                        "duration_s": result.duration_s, "log_tail": (result.test_log_tail or result.install_log_tail)[-800:]}
            write(baseline)
        if baseline["status"] != "ok":
            with lock:
                excluded.append({"repo": name, "status": baseline["status"], "log_tail": baseline.get("log_tail", "")})
            return
        for ctx in contexts_for(repo):
            for c in ctx.candidates:
                key = (name, c.package, c.action)
                if key in done:
                    continue
                row = {"repo": name, "package": c.package, "action": c.action, "to_version": c.to_version,
                       "distance": c.distance, "merged": list(c.merged)}
                if c.action == "suppress":
                    row.update(status="not_run", install_ok=None, tests_ok=None, vuln_removed=False,
                               lock_changed=0, duration_s=0.0)
                else:
                    result, copy = sandbox.verify(repo, c)
                    if result.status == "network_error":
                        remove_copy(copy)
                        continue  # not recorded: a later run retries it
                    row.update(status=result.status, install_ok=result.install_ok, tests_ok=result.tests_ok,
                               vuln_removed=result.install_ok and _vuln_removed(copy, ctx),
                               lock_changed=result.lock_changed, duration_s=result.duration_s,
                               log_tail=(result.test_log_tail or result.install_log_tail)[-800:])
                    remove_copy(copy)
                write(row)

    repos = corpus_repos(corpus_dir)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(run_repo, repos))
    (corpus_dir / "excluded.json").write_text(
        json.dumps(sorted(excluded, key=lambda e: e["repo"]), indent=2) + "\n", encoding="utf-8"
    )
