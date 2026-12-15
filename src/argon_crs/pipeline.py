"""Try candidate fixes in the order a policy gives, keep the first that passes, verify them together."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .actions import Candidate, candidates
from .lockfile import LockfileError, parse_lockfile
from .peers import PeerCheck, PeerData, peer_check
from .policy.base import DecisionContext, Policy
from .reachability import Reachability
from .sandbox import RunResult, remove_copy
from .scanner import Finding, ScanResult
from .semver import is_affected


@dataclass
class DecisionRecord:
    package: str
    finding: Finding
    policy_order: list[str]
    tried: list[tuple[Candidate, RunResult | None]] = field(default_factory=list)
    chosen: Candidate | None = None
    scores: dict[str, float] | None = None
    note: str = ""
    peers: PeerCheck | None = None  # predicted npm peer-dependency conflicts


@dataclass
class FixResult:
    policy: str
    budget: int
    decisions: list[DecisionRecord]
    combined: RunResult | None
    combined_ok: bool
    patch_dir: Path | None
    vuln_removed: dict[str, bool]
    baseline: RunResult | None = None  # the repository's own tests before any change


def decision_contexts(scan: ScanResult, reach: dict[str, Reachability], peer_data: PeerData | None = None,
                      repo: Path | None = None) -> list[DecisionContext]:
    """One context per vulnerable direct dependency. With `peer_data` and `repo`, peer conflicts are predicted."""
    tree = {d.lock_path: d for d in parse_lockfile(repo)} if peer_data is not None and repo is not None else None
    out = []
    for f in scan.findings:
        cands = candidates(f, reach[f.dep.name])
        peers = peer_check(tree, peer_data, f.dep, cands) if tree is not None else None
        out.append(DecisionContext(f, reach[f.dep.name], cands, peers))
    return out


def _decide(repo: Path, ctx: DecisionContext, policy: Policy, sandbox, budget: int) -> DecisionRecord:
    f = ctx.finding
    if not ctx.candidates:
        return DecisionRecord(f.dep.name, f, [], note="no fix available")
    order = policy.rank(ctx, ctx.valid)
    scores = policy.scores(ctx, ctx.valid) if hasattr(policy, "scores") else None
    record = DecisionRecord(f.dep.name, f, order, scores=scores, peers=ctx.peers)
    runs = 0
    removal_failed = False
    for action in order:
        c = ctx.candidate(action)
        if action == "suppress" and removal_failed:
            continue  # removing the package broke the tests, so it is used after all: do not suppress
        if action == "suppress":
            record.tried.append((c, None))
            record.chosen = c
            record.note = "suppressed: the analysis found no use of a vulnerable function"
            return record
        if runs >= budget:
            record.note = f"test-run budget of {budget} used up"
            return record
        result, copy = sandbox.verify(repo, c)
        remove_copy(copy)
        runs += 1
        record.tried.append((c, result))
        if result.status == "ok":
            record.chosen = c
            return record
        if result.status == "cannot_verify":
            record.note = "cannot verify: the repository has no usable test script"
            return record
        if action == "remove_unused":
            removal_failed = True
    record.note = record.note or "no candidate passed the tests"
    return record


def _vuln_removed(patch_dir: Path, records: list[DecisionRecord]) -> dict[str, bool]:
    try:
        installed = {d.lock_path: d.version for d in parse_lockfile(patch_dir)}
    except LockfileError:
        return {}
    out = {}
    for r in records:
        if r.chosen is None or not r.chosen.changes_manifest:
            continue
        version = installed.get(r.finding.dep.lock_path)
        out[r.package] = version is None or not any(is_affected(version, a) for a in r.finding.all_advisories)
    return out


def run_fix(
    repo: Path, scan: ScanResult, reach: dict[str, Reachability], policy: Policy, sandbox, budget: int = 3,
    peer_data: PeerData | None = None,
) -> FixResult:
    contexts = decision_contexts(scan, reach, peer_data, repo)
    baseline = None
    if contexts:
        baseline, copy = sandbox.verify(repo, None)
        remove_copy(copy)
        if baseline.status != "ok":
            why = ("cannot verify: the repository has no usable test script" if baseline.status == "cannot_verify"
                   else f"not tried: the repository's tests fail before any change ({baseline.status})")
            records = [DecisionRecord(c.finding.dep.name, c.finding, [], note=why) for c in contexts]
            return FixResult(policy.name, budget, records, None, False, None, {}, baseline)
    records = [_decide(repo, ctx, policy, sandbox, budget) for ctx in contexts]
    kept = [r.chosen for r in records if r.chosen is not None and r.chosen.changes_manifest]
    if not kept:
        return FixResult(policy.name, budget, records, None, False, None, {}, baseline)
    combined, copy = sandbox.verify(repo, kept)
    if combined.status != "ok":
        remove_copy(copy)
        return FixResult(policy.name, budget, records, combined, False, None, {}, baseline)
    return FixResult(policy.name, budget, records, combined, True, copy, _vuln_removed(copy, records), baseline)
