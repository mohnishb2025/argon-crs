"""Generate the synthetic evaluation corpus from hand-written scenario files.

Each generated repository declares 1-3 vulnerable packages. For each package it picks a usage
variant and an import style:

  vulnerable     calls a function the package's advisories name
  safe           imports the package but calls only functions no advisory names
  legacy         calls an API that later major versions removed (also vulnerable)
  declared_only  listed in package.json, never imported

Ground truth (imported, called, reachable) goes to truth.jsonl, outside the repository folders,
so the agent never sees it. Whether an upgrade breaks a repository is not decided here: it is
measured later by running the repository's tests in the sandbox.
"""

from __future__ import annotations

import json
import random
import re
import shutil
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

VARIANT_WEIGHTS = {"vulnerable": 0.35, "safe": 0.2, "legacy": 0.15, "declared_only": 0.3}
PACKAGES_PER_REPO = {1: 0.45, 2: 0.35, 3: 0.2}
_PLACEHOLDER = re.compile(r"\{(call|ref):([A-Za-z_$][\w$]*)\}")


@dataclass(frozen=True)
class Use:
    calls: list[str]
    body: str
    test: str
    refs: list[str] = field(default_factory=list)
    is_async: bool = False
    note: str = ""


@dataclass(frozen=True)
class Scenario:
    package: str
    version: str
    curated: bool
    esm_named: bool
    vulnerable_fns: list[str]
    uses: dict[str, Use]

    @property
    def slug(self) -> str:
        return re.sub(r"[^a-z0-9]+", "_", self.package.lower()).strip("_")

    def variants(self) -> list[str]:
        return [*self.uses, "declared_only"]

    def styles(self, variant: str) -> list[str]:
        use = self.uses[variant]
        if "default" in use.calls:
            return ["cjs_namespace", "esm_default"]
        styles = ["cjs_namespace", "cjs_destructure", "esm_default"]
        return styles + (["esm_named"] if self.esm_named else [])


def load_scenarios(directory: Path) -> list[Scenario]:
    out = []
    for path in sorted(Path(directory).glob("*.toml")):
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        uses = {
            name: Use(
                calls=list(u["calls"]), body=u["body"], test=u["test"], refs=list(u.get("refs", [])),
                is_async=bool(u.get("async", False)), note=u.get("note", ""),
            )
            for name, u in raw["uses"].items()
        }
        out.append(Scenario(raw["package"], raw["version"], bool(raw["curated"]), bool(raw.get("esm_named", False)),
                            list(raw["vulnerable_fns"]), uses))
    return out


def _indent(text: str, spaces: int = 2) -> str:
    return "\n".join((" " * spaces + line) if line else line for line in text.splitlines())


def render_module(s: Scenario, variant: str, style: str, module: str) -> tuple[str, str]:
    """Return (file name, source) for one scenario use rendered in one import style."""
    use = s.uses[variant]
    members = sorted(set(use.calls + use.refs) - {"default"})
    esm = style.startswith("esm_")

    def ref(name: str) -> str:
        if style in ("cjs_namespace", "esm_default"):
            return "lib" if name == "default" else f"lib.{name}"
        return f"{name}_fn"

    if style in ("cjs_namespace",):
        header = f"const lib = require('{s.package}');"
    elif style == "cjs_destructure":
        header = "const { " + ", ".join(f"{m}: {m}_fn" for m in members) + f" }} = require('{s.package}');"
    elif style == "esm_default":
        header = f"import lib from '{s.package}';"
    elif style == "esm_named":
        header = "import { " + ", ".join(f"{m} as {m}_fn" for m in members) + f" }} from '{s.package}';"
    else:
        raise ValueError(f"unknown style {style}")
    body = _PLACEHOLDER.sub(lambda m: ref(m.group(2)), use.body)
    fn = f"{'async ' if use.is_async else ''}function run(input) {{\n{_indent(body)}\n}}"
    note = f"// Generated corpus module: {variant} use of {s.package}@{s.version} ({style})."
    if esm:
        return f"{module}.mjs", f"{note}\n{header}\n\nexport {fn}\n"
    return f"{module}.js", f"'use strict';\n{note}\n{header}\n\n{fn}\n\nmodule.exports = {{ run }};\n"


def render_test(s: Scenario, variant: str, file_name: str, module: str) -> tuple[str, str]:
    use = s.uses[variant]
    test_fn = f"{'async ' if use.is_async else ''}() => {{\n{_indent(use.test)}\n}}"
    if file_name.endswith(".mjs"):
        head = (
            "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\n"
            f"import {{ run }} from '../src/{file_name}';\n"
        )
        return f"{module}.test.mjs", f"{head}\ntest('{module}', {test_fn});\n"
    head = (
        "'use strict';\nconst { test } = require('node:test');\nconst assert = require('node:assert/strict');\n"
        f"const {{ run }} = require('../src/{file_name}');\n"
    )
    return f"{module}.test.js", f"{head}\ntest('{module}', {test_fn});\n"


UTIL_SRC = "'use strict';\n\nfunction add(a, b) {\n  return a + b;\n}\n\nmodule.exports = { add };\n"
UTIL_TEST = (
    "'use strict';\nconst { test } = require('node:test');\nconst assert = require('node:assert/strict');\n"
    "const { add } = require('../src/util.js');\n\ntest('util', () => {\n  assert.equal(add(2, 3), 5);\n});\n"
)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def _pick(rng: random.Random, weights: dict) -> object:
    keys = list(weights)
    return rng.choices(keys, weights=[weights[k] for k in keys])[0]


def _build_repo(rng: random.Random, repo_id: str, pool: list[Scenario], out: Path) -> list[dict]:
    k = min(int(_pick(rng, PACKAGES_PER_REPO)), len(pool))
    chosen = sorted(rng.sample(pool, k), key=lambda s: s.package)
    root = out / "repos" / repo_id
    deps: dict[str, str] = {}
    dev_deps: dict[str, str] = {}
    truth = []
    _write(root / "src" / "util.js", UTIL_SRC)
    _write(root / "test" / "util.test.js", UTIL_TEST)
    for s in chosen:
        variant = str(_pick(rng, {v: VARIANT_WEIGHTS[v] for v in s.variants()}))
        row = {"repo": repo_id, "package": s.package, "version": s.version, "variant": variant, "style": None,
               "imported": False, "called": [], "reachable": False, "curated": s.curated}
        if variant == "declared_only":
            (dev_deps if rng.random() < 0.5 else deps)[s.package] = s.version
        else:
            style = rng.choice(s.styles(variant))
            module = f"{s.slug}_{variant}"
            file_name, source = render_module(s, variant, style, module)
            test_name, test_source = render_test(s, variant, file_name, module)
            _write(root / "src" / file_name, source)
            _write(root / "test" / test_name, test_source)
            deps[s.package] = s.version
            calls = sorted(s.uses[variant].calls)
            reachable = bool(set(calls) & set(s.vulnerable_fns)) if s.curated else True
            row.update(style=style, imported=True, called=calls, reachable=reachable)
        truth.append(row)
    manifest = {
        "name": repo_id,
        "version": "1.0.0",
        "private": True,
        "description": "Synthetic argon-crs corpus repository (generated; see corpus/README.md).",
        "scripts": {"test": "node --test"},
        "dependencies": dict(sorted(deps.items())),
    }
    if dev_deps:
        manifest["devDependencies"] = dict(sorted(dev_deps.items()))
    _write(root / "package.json", json.dumps(manifest, indent=2) + "\n")
    return truth


def generate(
    scenarios_dir: Path,
    out_dir: Path,
    n_repos: int = 150,
    n_heldout_package_repos: int = 30,
    seed: int = 2026,
    heldout_package_fraction: float = 1 / 3,
) -> None:
    """Write out_dir/repos/*, truth.jsonl and splits.json. Replaces earlier generated output there."""
    scenarios = load_scenarios(scenarios_dir)
    out = Path(out_dir)
    shutil.rmtree(out / "repos", ignore_errors=True)
    rng = random.Random(seed)
    packages = sorted(s.package for s in scenarios)
    heldout_packages = sorted(rng.sample(packages, round(len(packages) * heldout_package_fraction)))
    train_pool = [s for s in scenarios if s.package not in heldout_packages]
    held_pool = [s for s in scenarios if s.package in heldout_packages]

    truth: list[dict] = []
    ids = [f"repo-{i:03d}" for i in range(1, n_repos + 1)]
    held_ids = ids[n_repos - n_heldout_package_repos:]
    other_ids = ids[: n_repos - n_heldout_package_repos]
    for repo_id in other_ids:
        truth += _build_repo(rng, repo_id, train_pool, out)
    for repo_id in held_ids:
        truth += _build_repo(rng, repo_id, held_pool, out)
    shuffled = list(other_ids)
    rng.shuffle(shuffled)
    n_train = round(len(shuffled) * 0.7)
    splits = {
        "seed": seed,
        "heldout_packages": heldout_packages,
        "train": sorted(shuffled[:n_train]),
        "heldout_repo": sorted(shuffled[n_train:]),
        "heldout_package": held_ids,
    }
    _write(out / "truth.jsonl", "".join(json.dumps(row, sort_keys=True) + "\n" for row in truth))
    _write(out / "splits.json", json.dumps(splits, indent=2) + "\n")


def make_lockfiles(corpus_dir: Path, npm: str | None = None, timeout: int = 300) -> list[str]:
    """Create package-lock.json for every repo. Network on, `--ignore-scripts`, lockfile only: no package code runs."""
    npm = npm or shutil.which("npm")
    if npm is None:
        raise RuntimeError("npm is not on PATH")
    failed = []
    for repo in sorted((Path(corpus_dir) / "repos").iterdir()):
        if (repo / "package-lock.json").exists():
            continue
        done = subprocess.run(
            [npm, "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"],
            cwd=repo, capture_output=True, text=True, timeout=timeout, check=False,
        )
        if done.returncode != 0:
            failed.append(repo.name)
    return failed
