"""Markdown and JSON reports. Every line is built from computed data; nothing is a fixed claim."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from .actions import Candidate
from .peers import PeerCheck, describe_conflict
from .pipeline import DecisionRecord, FixResult
from .reachability import Reachability, describe_reachability, reachability_to_json
from .sandbox import RunResult
from .scanner import Finding, ScanResult, finding_to_json, scan_to_json


def _target(c: Candidate) -> str:
    if c.action == "remove_unused":
        return "remove from package.json"
    if c.action == "suppress":
        return "no change"
    return f"{c.from_version} -> {c.to_version} ({c.distance})"


def _advisory_lines(f: Finding) -> list[str]:
    lines = []
    for a in f.advisories:
        kev = " **CISA KEV**" if any(c in f.kev_ids for c in a.cve_ids) else ""
        aliases = f" ({', '.join(a.aliases)})" if a.aliases else ""
        lines.append(f"- [{a.id}]({a.url}){aliases} {a.severity}{kev}: {a.summary}")
    return lines


def _decision_section(d: DecisionRecord, r: Reachability, removed: bool | None) -> list[str]:
    f = d.finding
    kind = "dev" if f.dep.dev else "prod"
    lines = [f"### {f.dep.name}@{f.dep.version} ({kind} dependency)", "", "Advisories:", *_advisory_lines(f), ""]
    lines.append(describe_reachability(r).replace("reachability:", "Reachability:", 1))
    for i in r.imports:
        lines.append(f"- imported at `{i['file']}:{i['line']}` ({i['kind']} `{i['specifier']}`)")
    for c in r.vulnerable_calls:
        lines.append(f"- vulnerable function `{c['member']}` used at `{c['file']}:{c['line']}` ({c['kind']})")
    lines.append("")
    if not d.policy_order:
        lines += [f"Outcome: {d.note}.", ""]
        return lines
    lines.append(f"Policy order: {', '.join(d.policy_order)}")
    if d.scores:
        lines.append("Policy scores: " + ", ".join(f"{a} {s:.3f}" for a, s in d.scores.items()))
    lines += _peer_lines(d.peers)
    lines += ["", "| Try | Action | Change | Result | Seconds |", "| --- | --- | --- | --- | --- |"]
    for n, (c, res) in enumerate(d.tried, 1):
        result = res.status if res else "not run (no change to test)"
        seconds = f"{res.duration_s:.1f}" if res else "-"
        lines.append(f"| {n} | {c.action} | {_target(c)} | {result} | {seconds} |")
    lines.append("")
    if d.chosen is None:
        lines.append(f"Outcome: no fix kept ({d.note}).")
    else:
        extra = ""
        if removed is not None:
            extra = " Advisories gone after the combined run." if removed else " Advisories still present after the combined run."
        lines.append(f"Outcome: kept `{d.chosen.action}`.{extra}")
    lines.append("")
    return lines


def _peer_lines(peers: PeerCheck | None) -> list[str]:
    if peers is None or not (peers.existing or peers.by_action):
        return []
    lines = ["", "npm peer-dependency check (predicted from the lockfile, not run):"]
    for c in peers.existing:
        lines.append(f"- already in the tree: {describe_conflict(c)}. npm is expected to refuse any change to package.json.")
    for action, conflicts in peers.by_action:
        lines.append(f"- `{action}`: " + "; ".join(describe_conflict(c) for c in conflicts))
    return lines


def _peers_json(peers: PeerCheck | None) -> dict | None:
    if peers is None:
        return None
    return {"existing": [describe_conflict(c) for c in peers.existing],
            "by_action": {a: [describe_conflict(c) for c in cs] for a, cs in peers.by_action}}


def _run_lines(res: RunResult) -> list[str]:
    return [
        f"Status: **{res.status}** (install exit {res.install_exit}, test exit {res.test_exit}, "
        f"{res.lock_changed} lockfile packages changed, {res.duration_s:.1f} s)",
        "",
        "```text",
        (res.test_log_tail or res.install_log_tail).strip()[-1500:],
        "```",
    ]


def render_markdown(scan: ScanResult, reach: dict[str, Reachability], fix: FixResult) -> str:
    name = Path(scan.repo).name
    ran = any(res is not None for d in fix.decisions for _, res in d.tried)
    lines = [
        f"# argon-crs report: {name}",
        "",
        f"{scan.dependencies_checked} installed packages checked against OSV.dev. "
        f"{len(scan.findings)} vulnerable direct dependencies, {len(scan.transitive)} vulnerable transitive dependencies.",
        f"Policy: `{fix.policy}`, test-run budget {fix.budget} per dependency.",
    ]
    if fix.baseline is not None:
        lines.append(f"Tests before any change: {fix.baseline.status}.")
    lines.append("Candidate fixes were tested in the Docker sandbox." if ran else "No candidate fix was tested.")
    lines += [
        "",
        "| Package | Version | Advisories | Max severity | Reachability | Kept action |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for d in fix.decisions:
        f = d.finding
        kept = d.chosen.action if d.chosen else f"none ({d.note})"
        lines.append(
            f"| {f.dep.name} | {f.dep.version} | {len(f.advisories)} | {f.max_severity} | {reach[f.dep.name].level} | {kept} |"
        )
    lines += ["", "## Decisions", ""]
    for d in fix.decisions:
        lines += _decision_section(d, reach[d.package], fix.vuln_removed.get(d.package))
    lines += ["## Combined verification", ""]
    if fix.combined is None:
        lines += ["No package.json change to verify.", ""]
    else:
        lines += _run_lines(fix.combined) + [""]
    if scan.transitive:
        lines += ["## Transitive dependencies (reported, not fixed in this version)", ""]
        for f in scan.transitive:
            lines.append(f"- {f.dep.name}@{f.dep.version} at `{f.dep.lock_path}`: " + ", ".join(a.id for a in f.advisories))
        lines.append("")
    lines.append(f"Decisions were made by code (policy `{fix.policy}`), not by a language model.")
    return "\n".join(lines) + "\n"


def _run_json(res: RunResult | None) -> dict | None:
    return asdict(res) if res else None


def _candidate_json(c: Candidate | None) -> dict | None:
    return asdict(c) if c else None


def to_json(scan: ScanResult, reach: dict[str, Reachability], fix: FixResult) -> dict:
    return {
        "scan": scan_to_json(scan),
        "policy": fix.policy,
        "budget": fix.budget,
        "decisions": [
            {
                "package": d.package,
                "finding": finding_to_json(d.finding),
                "reachability": reachability_to_json(reach[d.package]),
                "policy_order": d.policy_order,
                "scores": d.scores,
                "tried": [{"candidate": _candidate_json(c), "result": _run_json(r)} for c, r in d.tried],
                "chosen": _candidate_json(d.chosen),
                "note": d.note,
                "peer_conflicts": _peers_json(d.peers),
                "vuln_removed": fix.vuln_removed.get(d.package),
            }
            for d in fix.decisions
        ],
        "combined": _run_json(fix.combined),
        "combined_ok": fix.combined_ok,
    }
