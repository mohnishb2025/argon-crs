"""Reachability levels per vulnerable package, from the Babel helper in tools/reach.

Levels:
  not_imported     no file imports the package
  imported         imported, but no call to a function an advisory names (or no curated data)
  vulnerable_call  a curated vulnerable function is called or passed as a value

`has_symbol_data` is True only when every advisory on the package has a curated entry in
data/vulnerable_symbols.json; otherwise the result is import-level reachability.
`complete` is False when any source file failed to parse, so absence of an import is unproven.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from .scanner import Finding

Level = Literal["not_imported", "imported", "vulnerable_call"]
_DEFAULT_REACH_DIR = Path(__file__).resolve().parents[2] / "tools" / "reach"
TIMEOUT_SECONDS = 120


class ReachabilityError(RuntimeError):
    pass


@dataclass(frozen=True)
class Reachability:
    level: Level
    has_symbol_data: bool
    complete: bool
    imports: list[dict] = field(default_factory=list)
    calls: list[dict] = field(default_factory=list)
    vulnerable_calls: list[dict] = field(default_factory=list)
    parse_errors: list[dict] = field(default_factory=list)
    unresolved: bool = False  # some use could not be tied to a named function (so it may reach anything)

    @property
    def call_sites(self) -> int:
        return len(self.calls)

    @property
    def distinct_members(self) -> int:
        return len({c["member"] for c in self.calls})


def load_symbols(path: Path) -> dict[str, dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {key: value for key, value in data.items() if not key.startswith("_")}


def _reach_dir() -> Path:
    return Path(os.environ.get("ARGON_REACH_DIR", _DEFAULT_REACH_DIR))


def run_helper(repo: Path, packages: list[str]) -> dict:
    reach_dir = _reach_dir()
    node = shutil.which("node")
    if node is None:
        raise ReachabilityError("node is not on PATH; reachability needs Node.js 22 or later")
    if not (reach_dir / "node_modules").is_dir():
        raise ReachabilityError(f"{reach_dir} has no node_modules; run `npm install --ignore-scripts` there")
    completed = subprocess.run(
        [node, str(reach_dir / "reach.mjs"), str(repo)],
        input=json.dumps({"packages": packages}),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=TIMEOUT_SECONDS,
        check=False,
    )
    if completed.returncode != 0:
        raise ReachabilityError(f"reach.mjs failed: {completed.stderr.strip()[:500]}")
    return json.loads(completed.stdout)


def manifest_key(finding: Finding) -> str:
    """The name the code imports: the package.json key, which differs from the package for npm aliases."""
    return finding.dep.lock_path.rsplit("node_modules/", 1)[-1]


def _script_uses(repo: Path, key: str) -> list[dict]:
    """package.json scripts that mention the package (CLI tools are used without any import)."""
    try:
        scripts = json.loads((Path(repo) / "package.json").read_text(encoding="utf-8-sig")).get("scripts") or {}
    except (OSError, json.JSONDecodeError):
        return []
    pattern = re.compile(rf"(?<![\w@/.-]){re.escape(key)}(?![\w-])")
    return [
        {"file": "package.json", "line": 0, "kind": "script", "specifier": f"scripts.{name}", "local": None}
        for name, command in sorted(scripts.items())
        if isinstance(command, str) and pattern.search(command)
    ]


def _level_for(data: dict, finding: Finding, symbols: dict[str, dict], complete: bool, errors: list[dict],
               scripts: list[dict]) -> Reachability:
    entries = [symbols.get(a.id) for a in finding.advisories]
    has_symbol_data = bool(entries) and all(e is not None and e.get("package") == finding.dep.name for e in entries)
    vulnerable_names = {fn for e in entries if e is not None for fn in e.get("functions", [])}
    calls = data["calls"]
    vulnerable_calls = [c for c in calls if c["member"] in vulnerable_names or c.get("via") in vulnerable_names]
    imports = data["imports"] + scripts
    unresolved = bool(scripts) or any(
        c["member"] == "<computed>" or (c["member"] == "default" and "default" not in vulnerable_names) for c in calls
    )
    if not imports:
        level: Level = "not_imported"
    elif vulnerable_calls:
        level = "vulnerable_call"
    else:
        level = "imported"
    return Reachability(level, has_symbol_data, complete, imports, calls, vulnerable_calls, errors, unresolved)


def analyze(repo: Path, findings: list[Finding], symbols: dict[str, dict]) -> dict[str, Reachability]:
    if not findings:
        return {}
    keys = sorted({manifest_key(f) for f in findings})
    out = run_helper(repo, keys)
    errors = out.get("parse_errors", [])
    complete = not errors
    return {
        f.dep.name: _level_for(out["packages"][manifest_key(f)], f, symbols, complete, errors,
                               _script_uses(repo, manifest_key(f)))
        for f in findings
    }


def reachability_to_json(r: Reachability) -> dict:
    return {
        "level": r.level,
        "has_symbol_data": r.has_symbol_data,
        "complete": r.complete,
        "imports": r.imports,
        "vulnerable_calls": r.vulnerable_calls,
        "call_sites": r.call_sites,
        "distinct_members": r.distinct_members,
        "parse_errors": r.parse_errors,
        "unresolved": r.unresolved,
    }


def describe_reachability(r: Reachability) -> str:
    if r.level == "vulnerable_call":
        detail = ", ".join(f"{c['file']}:{c['line']} {c['member']}" for c in r.vulnerable_calls)
    elif r.level == "imported":
        detail = ", ".join(f"{i['file']}:{i['line']}" for i in r.imports)
    else:
        detail = ""
    text = f"reachability: {r.level}" + (f" ({detail})" if detail else "")
    if r.level == "imported" and not r.has_symbol_data:
        text += " [import-level only: no curated function list for every advisory]"
    if r.unresolved:
        text += " [some uses could not be tied to a named function]"
    if not r.complete:
        text += f" [incomplete: {len(r.parse_errors)} files failed to parse]"
    return text
