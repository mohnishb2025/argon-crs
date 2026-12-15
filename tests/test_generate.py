import hashlib
import json
from pathlib import Path

import pytest

from argon_crs.corpus.generate import generate, load_scenarios, render_module

SCENARIOS = Path(__file__).resolve().parents[1] / "corpus" / "scenarios"
SYMBOLS = Path(__file__).resolve().parents[1] / "data" / "vulnerable_symbols.json"


def tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        h.update(path.relative_to(root).as_posix().encode())
        h.update(path.read_bytes())
    return h.hexdigest()


@pytest.fixture(scope="module")
def corpus(tmp_path_factory):
    out = tmp_path_factory.mktemp("corpus")
    generate(SCENARIOS, out, n_repos=40, n_heldout_package_repos=10, seed=11)
    return out


def test_deterministic(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    generate(SCENARIOS, a, n_repos=12, n_heldout_package_repos=4, seed=5)
    generate(SCENARIOS, b, n_repos=12, n_heldout_package_repos=4, seed=5)
    assert tree_hash(a) == tree_hash(b)


def test_placeholders_resolved(corpus):
    for path in (corpus / "repos").rglob("*"):
        if path.is_file() and path.suffix in (".js", ".mjs"):
            text = path.read_text(encoding="utf-8")
            assert "{call:" not in text and "{ref:" not in text, path


def test_every_repo_has_a_test_script_and_tests(corpus):
    for repo in (corpus / "repos").iterdir():
        manifest = json.loads((repo / "package.json").read_text(encoding="utf-8"))
        assert manifest["scripts"]["test"] == "node --test"
        assert list((repo / "test").glob("*.test.*"))


def test_splits_disjoint_and_package_holdout(corpus):
    splits = json.loads((corpus / "splits.json").read_text(encoding="utf-8"))
    groups = [set(splits[k]) for k in ("train", "heldout_repo", "heldout_package")]
    assert sum(len(g) for g in groups) == len(set().union(*groups)) == 40
    held = set(splits["heldout_packages"])
    truth = [json.loads(line) for line in (corpus / "truth.jsonl").read_text(encoding="utf-8").splitlines()]
    for row in truth:
        if row["repo"] in groups[0] | groups[1]:
            assert row["package"] not in held
        else:
            assert row["package"] in held


def test_truth_matches_manifests(corpus):
    truth = [json.loads(line) for line in (corpus / "truth.jsonl").read_text(encoding="utf-8").splitlines()]
    by_repo = {}
    for row in truth:
        by_repo.setdefault(row["repo"], set()).add(row["package"])
        if not row["imported"]:
            assert row["called"] == [] and row["reachable"] is False
    for repo in (corpus / "repos").iterdir():
        manifest = json.loads((repo / "package.json").read_text(encoding="utf-8"))
        declared = set(manifest.get("dependencies", {})) | set(manifest.get("devDependencies", {}))
        assert declared == by_repo[repo.name]


def test_scenarios_match_curated_symbols():
    symbols = {k: v for k, v in json.loads(SYMBOLS.read_text(encoding="utf-8")).items() if not k.startswith("_")}
    for s in load_scenarios(SCENARIOS):
        curated = {fn for e in symbols.values() if e["package"] == s.package for fn in e["functions"]}
        if s.curated:
            assert curated == set(s.vulnerable_fns), s.package
        else:
            assert curated == set() and s.vulnerable_fns == [], s.package


def test_render_styles():
    s = next(x for x in load_scenarios(SCENARIOS) if x.package == "js-yaml")
    _, cjs = render_module(s, "vulnerable", "cjs_destructure", "m1")
    assert "const { load: load_fn } = require('js-yaml');" in cjs and "load_fn(input)" in cjs
    _, ns = render_module(s, "vulnerable", "cjs_namespace", "m1")
    assert "require('js-yaml')" in ns and ".load(input)" in ns
    name, esm = render_module(s, "vulnerable", "esm_default", "m1")
    assert name.endswith(".mjs") and "import lib from 'js-yaml';" in esm and "export function run" in esm


def test_cli_corpus_generate(tmp_path):
    from argon_crs.cli import main

    code = main(["corpus", "generate", "--scenarios", str(SCENARIOS), "--out", str(tmp_path),
                 "--n", "6", "--heldout-package-repos", "2", "--seed", "1"])
    assert code == 0
    assert len(list((tmp_path / "repos").iterdir())) == 6
    assert (tmp_path / "splits.json").exists()
