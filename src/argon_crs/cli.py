"""Command-line entry point: `argon scan`, `argon fix`, `argon corpus ...`, `argon eval`."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from .advisories import AdvisorySource, OsvClient, SnapshotSource
from .http import UrllibTransport
from .kev import load_kev
from .lockfile import LockfileError
from .reachability import Reachability, ReachabilityError, analyze, describe_reachability, load_symbols, reachability_to_json
from .registry import PackageRegistry, RegistryClient, SnapshotRegistry
from .pipeline import run_fix
from .policy.base import parse_policy
from .pr import open_pr, pr_title, render_pr_body
from .report import render_markdown, to_json
from .sandbox import DockerSandbox, SandboxConfig, SandboxError, remove_copy
from .scanner import Finding, ScanResult, scan, scan_to_json

DEFAULT_CACHE = Path(".argon-cache")
DEFAULT_SYMBOLS = Path(__file__).resolve().parents[2] / "data" / "vulnerable_symbols.json"
SANDBOX_DIR = Path(__file__).resolve().parents[2] / "sandbox"


def build_sources(snapshot_dir: Path | None, cache_dir: Path) -> tuple[AdvisorySource, PackageRegistry, frozenset[str]]:
    """Snapshot mode reads `osv.json`, `npm.json` and optional `kev.json` from one folder; live mode uses the network."""
    if snapshot_dir is not None:
        kev_path = snapshot_dir / "kev.json"
        kev = load_kev(kev_path) if kev_path.exists() else frozenset()
        return SnapshotSource(snapshot_dir / "osv.json"), SnapshotRegistry(snapshot_dir / "npm.json"), kev
    transport = UrllibTransport()
    return OsvClient(transport, cache_dir), RegistryClient(transport, cache_dir), load_kev(transport)


def _print_finding(f: Finding, out, reach: dict[str, Reachability] | None = None) -> None:
    scope = "dev" if f.dep.dev else "prod"
    kind = "direct" if f.dep.direct else "transitive"
    print(f"{f.dep.name}@{f.dep.version} ({kind}, {scope}): {len(f.advisories)} advisories, max {f.max_severity}", file=out)
    for a in f.advisories:
        kev = " [CISA KEV]" if any(c in f.kev_ids for c in a.cve_ids) else ""
        print(f"  {a.id} {a.severity}{kev} {a.summary}  {a.url}", file=out)
    if f.dep.direct:
        latest = f.info.latest if f.info else "?"
        print(
            f"  fix in same major: {f.fix_same_major or 'none'} | lowest fix: {f.fix_any or 'none'}"
            f" | latest {latest} ({'fixes' if f.latest_is_fix else 'does not fix'})",
            file=out,
        )
        if reach and f.dep.name in reach:
            print(f"  {describe_reachability(reach[f.dep.name])}", file=out)


def print_scan(result: ScanResult, out=None, reach: dict[str, Reachability] | None = None) -> None:
    out = out or sys.stdout
    for f in result.findings:
        _print_finding(f, out, reach)
    for f in result.transitive:
        _print_finding(f, out)
    print(
        f"{len(result.findings)} vulnerable direct dependencies, {len(result.transitive)} vulnerable transitive "
        f"dependencies ({result.dependencies_checked} installed packages checked).",
        file=out,
    )


def _cmd_scan(args: argparse.Namespace) -> int:
    advisories, registry, kev = build_sources(args.snapshot_dir, args.cache_dir)
    result = scan(args.path, advisories, registry, kev)
    reach = analyze(args.path, result.findings, load_symbols(args.symbols)) if args.reach else None
    if args.json:
        data = scan_to_json(result)
        if reach is not None:
            for item in data["findings"]:
                item["reachability"] = reachability_to_json(reach[item["package"]])
        print(json.dumps(data, indent=2))
    else:
        print_scan(result, reach=reach)
    return 0


def make_sandbox(args: argparse.Namespace) -> DockerSandbox:
    sandbox = DockerSandbox(SandboxConfig(npm_cache_volume=args.npm_cache_volume))
    sandbox.ensure_image(SANDBOX_DIR)
    return sandbox


def _cmd_fix(args: argparse.Namespace) -> int:
    sandbox = make_sandbox(args)  # fail fast if Docker is missing
    advisories, registry, kev = build_sources(args.snapshot_dir, args.cache_dir)
    result = scan(args.path, advisories, registry, kev)
    reach = analyze(args.path, result.findings, load_symbols(args.symbols))
    policy = parse_policy(args.policy)
    peer_data = load_peer_data(args.snapshot_dir, args.cache_dir, args.path, result.findings)
    fix = run_fix(args.path, result, reach, policy, sandbox, budget=args.budget, peer_data=peer_data)
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(render_markdown(result, reach, fix), encoding="utf-8")
    (out / "result.json").write_text(json.dumps(to_json(result, reach, fix), indent=2), encoding="utf-8")
    if fix.combined_ok and fix.patch_dir is not None:
        for name in ("package.json", "package-lock.json"):
            shutil.copyfile(fix.patch_dir / name, out / name)
        remove_copy(fix.patch_dir)
        (out / "pr-title.txt").write_text(pr_title(fix) + "\n", encoding="utf-8")
        (out / "pr-body.md").write_text(render_pr_body(result, reach, fix), encoding="utf-8")
    print(f"report: {out / 'report.md'}")
    if not fix.combined_ok:
        return 0 if not result.findings else 1
    print(f"patched package.json, package-lock.json and pr-body.md written to {out}")
    if args.open_pr:
        expected = args.path.resolve().name
        typed = input(f"Opening a pull request pushes a branch from {args.path.resolve()}. Type the folder name "
                      f"'{expected}' to confirm: ").strip()
        if not typed or typed != expected:
            print("not confirmed; no pull request opened", file=sys.stderr)
            return 1
        url = open_pr(args.path, out, pr_title(fix), render_pr_body(result, reach, fix),
                      combined_ok=fix.combined_ok, confirm=True)
        print(f"pull request: {url}")
    return 0


def _cmd_corpus_generate(args: argparse.Namespace) -> int:
    from .corpus.generate import generate

    generate(args.scenarios, args.out, n_repos=args.n, n_heldout_package_repos=args.heldout_package_repos, seed=args.seed)
    print(f"corpus written to {args.out}")
    return 0


def _cmd_corpus_lockfiles(args: argparse.Namespace) -> int:
    from .corpus.generate import make_lockfiles

    failed = make_lockfiles(args.corpus)
    print(f"lockfile failures: {failed or 'none'}")
    return 1 if failed else 0


def _cmd_corpus_snapshot(args: argparse.Namespace) -> int:
    from .corpus.snapshot import build_snapshot

    build_snapshot(args.corpus, args.out, UrllibTransport(), args.cache_dir)
    print(f"snapshot written to {args.out}")
    return 0


def _cmd_corpus_peers(args: argparse.Namespace) -> int:
    from .corpus.snapshot import build_peer_snapshot

    unknown = build_peer_snapshot(args.corpus, args.snapshot_dir, UrllibTransport(), args.cache_dir)
    print(f"peers.json written to {args.snapshot_dir} ({unknown} versions could not be fetched)")
    return 0


def load_peer_data(snapshot_dir: Path | None, cache_dir: Path, repo: Path, findings) -> "PeerData | None":
    """Snapshot mode: peers.json if the snapshot has one. Live mode: ask the npm registry (cached)."""
    from .peers import PeerData, fetch_peer_data, peer_keys

    if snapshot_dir is not None:
        path = snapshot_dir / "peers.json"
        return PeerData.load(path) if path.exists() else None
    return PeerData(fetch_peer_data(peer_keys(repo, findings), UrllibTransport(), cache_dir))


def _cmd_corpus_eval_reach(args: argparse.Namespace) -> int:
    from .corpus.reach_eval import evaluate_reachability

    advisories, registry, _ = build_sources(args.snapshot_dir, DEFAULT_CACHE)
    metrics = evaluate_reachability(args.corpus, advisories, registry, load_symbols(args.symbols))
    text = json.dumps(metrics, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


def _cmd_corpus_outcomes(args: argparse.Namespace) -> int:
    from .corpus.outcomes import collect_outcomes, default_contexts_for

    sandbox = make_sandbox(args)  # fail fast if Docker is missing
    contexts_for = default_contexts_for(args.snapshot_dir, load_symbols(args.symbols))
    collect_outcomes(args.corpus, sandbox, args.corpus / "outcomes.jsonl", contexts_for, workers=args.workers)
    print(f"outcomes written to {args.corpus / 'outcomes.jsonl'}")
    return 0


def _add_corpus_parser(sub) -> None:
    corpus = sub.add_parser("corpus", help="build and inspect the synthetic evaluation corpus")
    csub = corpus.add_subparsers(dest="corpus_command", required=True)
    gen = csub.add_parser("generate", help="write repos, truth.jsonl and splits.json from scenario files")
    gen.add_argument("--scenarios", type=Path, default=Path("corpus/scenarios"))
    gen.add_argument("--out", type=Path, default=Path("corpus"))
    gen.add_argument("--n", type=int, default=150)
    gen.add_argument("--heldout-package-repos", type=int, default=30)
    gen.add_argument("--seed", type=int, default=2026)
    gen.set_defaults(func=_cmd_corpus_generate)
    lock = csub.add_parser("lockfiles", help="npm install --package-lock-only --ignore-scripts in every repo")
    lock.add_argument("--corpus", type=Path, default=Path("corpus"))
    lock.set_defaults(func=_cmd_corpus_lockfiles)
    snap = csub.add_parser("snapshot", help="freeze OSV, npm and KEV data for every corpus package")
    snap.add_argument("--corpus", type=Path, default=Path("corpus"))
    snap.add_argument("--out", type=Path, required=True)
    snap.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    snap.set_defaults(func=_cmd_corpus_snapshot)
    peers = csub.add_parser("peers", help="add peers.json (npm peerDependencies) to an existing snapshot")
    peers.add_argument("--corpus", type=Path, default=Path("corpus"))
    peers.add_argument("--snapshot-dir", type=Path, required=True)
    peers.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    peers.set_defaults(func=_cmd_corpus_peers)
    reach = csub.add_parser("eval-reach", help="reachability precision and recall against corpus ground truth")
    reach.add_argument("--corpus", type=Path, default=Path("corpus"))
    reach.add_argument("--snapshot-dir", type=Path, required=True)
    reach.add_argument("--symbols", type=Path, default=DEFAULT_SYMBOLS)
    reach.add_argument("--out", type=Path, default=None)
    reach.set_defaults(func=_cmd_corpus_eval_reach)
    outc = csub.add_parser("outcomes", help="run every valid action on every decision in the sandbox (resumable)")
    outc.add_argument("--corpus", type=Path, default=Path("corpus"))
    outc.add_argument("--snapshot-dir", type=Path, required=True)
    outc.add_argument("--symbols", type=Path, default=DEFAULT_SYMBOLS)
    outc.add_argument("--workers", type=int, default=4)
    outc.add_argument("--npm-cache-volume", default="argon-npm-cache")
    outc.set_defaults(func=_cmd_corpus_outcomes)


def corpus_stats(corpus: Path, env) -> dict:
    """Counts for the evaluation report, all read from the corpus files."""
    from .corpus.outcomes import load_outcomes

    rows = load_outcomes(corpus / "outcomes.jsonl").values()
    runs = [r for r in rows if r["action"] not in ("baseline", "suppress")]
    bumps = [r for r in runs if r["action"].startswith("bump_")]
    excluded_path = corpus / "excluded.json"
    truth = [json.loads(line) for line in (corpus / "truth.jsonl").read_text(encoding="utf-8").splitlines()]
    return {
        "repos": len([p for p in (corpus / "repos").iterdir() if p.is_dir()]),
        "scenarios": len(list((corpus / "scenarios").glob("*.toml"))),
        "packages": len({t["package"] for t in truth}),
        "excluded": len(json.loads(excluded_path.read_text(encoding="utf-8"))) if excluded_path.exists() else 0,
        "decisions": len(env.contexts),
        "runs": len(runs),
        "broken_bumps": sum(1 for r in bumps if r["status"] != "ok"),
        "bump_runs": len(bumps),
    }


def _cmd_eval(args: argparse.Namespace) -> int:
    from .env import RemediationEnv
    from .evaluate import render_evaluation_md, run_full_evaluation, train_linucb

    env = RemediationEnv.from_corpus(args.corpus, args.snapshot_dir, load_symbols(args.symbols), cache_dir=Path("results/tmp"))
    extra = {"corpus": corpus_stats(args.corpus, env)}
    if args.reachability and args.reachability.exists():
        extra["reachability"] = json.loads(args.reachability.read_text(encoding="utf-8"))
    results = run_full_evaluation(env, seeds=args.seeds, extra=extra)
    for path in (args.out, args.md, args.model):
        path.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    args.md.write_text(render_evaluation_md(results), encoding="utf-8")
    train_linucb(env, env.decisions("train"), results["alpha"], seed=0).save(args.model)
    for split, res in results["splits"].items():
        print(f"{split}: {res['verdicts']['linucb vs rule']['verdict']} (LinUCB vs rule)")
    print(f"report: {args.md}")
    return 0


def _cmd_eval_real(args: argparse.Namespace) -> int:
    from .env import RemediationEnv
    from .evaluate import render_evaluation_md, run_realworld_evaluation, select_alpha

    symbols = load_symbols(args.symbols)
    cache = Path("results/tmp")
    train_env = RemediationEnv.from_corpus(args.corpus, args.snapshot_dir, symbols, cache_dir=cache)
    real_env = RemediationEnv.from_corpus(args.real, args.real_snapshot, symbols, cache_dir=cache)
    if args.alpha_from and args.alpha_from.exists():
        alpha = float(json.loads(args.alpha_from.read_text(encoding="utf-8"))["alpha"])
    else:
        alpha = select_alpha(train_env, train_env.decisions("train"))
    intro = json.loads(args.intro.read_text(encoding="utf-8")) if args.intro and args.intro.exists() else None
    results = run_realworld_evaluation(real_env, train_env, alpha, seeds=args.seeds,
                                       extra={"intro": intro} if intro else None)
    for path in (args.out, args.md):
        path.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    args.md.write_text(render_evaluation_md(results, title="Real-world check", command="argon eval-real"), encoding="utf-8")
    for split, res in results["splits"].items():
        print(f"{split}: {res['n_decisions']} decisions, {res['verdicts']['linucb vs rule']['verdict']} (LinUCB vs rule)")
    print(f"report: {args.md}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="argon", description="Find and fix vulnerable npm dependencies.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="list vulnerable dependencies from package-lock.json")
    p_scan.add_argument("path", type=Path)
    p_scan.add_argument("--snapshot-dir", type=Path, default=None, help="read osv.json, npm.json, kev.json from here")
    p_scan.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    p_scan.add_argument("--json", action="store_true")
    p_scan.add_argument("--reach", action="store_true", help="also check where each vulnerable package is used")
    p_scan.add_argument("--symbols", type=Path, default=DEFAULT_SYMBOLS, help="curated vulnerable-function list")
    p_scan.set_defaults(func=_cmd_scan)

    p_fix = sub.add_parser("fix", help="test candidate fixes in the sandbox and write a verified patch")
    p_fix.add_argument("path", type=Path)
    p_fix.add_argument("--out", type=Path, required=True, help="folder for report.md, result.json and the patch")
    p_fix.add_argument("--policy", default="rule+peers",
                       help="rule+peers | rule | random[:seed] | always:<action> | linucb:<model.json>")
    p_fix.add_argument("--budget", type=int, default=3, help="sandbox test runs per dependency")
    p_fix.add_argument("--snapshot-dir", type=Path, default=None)
    p_fix.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    p_fix.add_argument("--symbols", type=Path, default=DEFAULT_SYMBOLS)
    p_fix.add_argument("--npm-cache-volume", default=None, help="Docker volume to reuse as the npm cache during installs")
    p_fix.add_argument("--open-pr", action="store_true",
                       help="after a verified fix, push a branch and open a pull request with gh (asks for confirmation)")
    p_fix.set_defaults(func=_cmd_fix)

    _add_corpus_parser(sub)

    p_eval = sub.add_parser("eval", help="train LinUCB on the corpus and compare it with baselines on held-out repos")
    p_eval.add_argument("--corpus", type=Path, default=Path("corpus"))
    p_eval.add_argument("--snapshot-dir", type=Path, required=True)
    p_eval.add_argument("--symbols", type=Path, default=DEFAULT_SYMBOLS)
    p_eval.add_argument("--seeds", type=int, default=20)
    p_eval.add_argument("--reachability", type=Path, default=Path("results/reachability.json"))
    p_eval.add_argument("--out", type=Path, default=Path("results/eval.json"))
    p_eval.add_argument("--md", type=Path, default=Path("docs/evaluation.md"))
    p_eval.add_argument("--model", type=Path, default=Path("results/linucb.json"))
    p_eval.set_defaults(func=_cmd_eval)
    p_real = sub.add_parser("eval-real", help="test the policy trained on the synthetic corpus on real repositories")
    p_real.add_argument("--real", type=Path, default=Path("realworld"))
    p_real.add_argument("--real-snapshot", type=Path, required=True)
    p_real.add_argument("--corpus", type=Path, default=Path("corpus"))
    p_real.add_argument("--snapshot-dir", type=Path, required=True, help="the synthetic corpus's snapshot")
    p_real.add_argument("--symbols", type=Path, default=DEFAULT_SYMBOLS)
    p_real.add_argument("--alpha-from", type=Path, default=Path("results/eval.json"),
                        help="reuse the exploration weight chosen by `argon eval`")
    p_real.add_argument("--intro", type=Path, default=None, help="JSON list of lines to put at the top of the report")
    p_real.add_argument("--seeds", type=int, default=20)
    p_real.add_argument("--out", type=Path, default=Path("results/realworld/eval.json"))
    p_real.add_argument("--md", type=Path, default=Path("docs/realworld.md"))
    p_real.set_defaults(func=_cmd_eval_real)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (LockfileError, ReachabilityError, SandboxError) as exc:
        print(f"argon: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
