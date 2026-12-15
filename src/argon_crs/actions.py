"""Candidate remediation actions for one vulnerable direct dependency, and how to apply them."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from pathlib import Path

from .reachability import Reachability
from .scanner import Finding
from .semver import Version, semver_distance

ACTIONS = ("bump_min_same_major", "bump_min_fix", "bump_latest", "remove_unused", "suppress")
BUMPS = ACTIONS[:3]
_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")


@dataclass(frozen=True)
class Candidate:
    action: str
    package: str
    from_version: str
    to_version: str | None
    distance: str  # "none" | "patch" | "minor" | "major"
    merged: tuple[str, ...] = ()
    manifest_key: str = ""  # the key in package.json; differs from `package` for npm aliases

    @property
    def changes_manifest(self) -> bool:
        return self.action != "suppress"


def _key_from_lock_path(lock_path: str) -> str:
    return lock_path.rsplit("node_modules/", 1)[-1]


def candidates(f: Finding, r: Reachability) -> list[Candidate]:
    """Valid actions in ACTIONS order. Bumps landing on the same version are merged into the first."""
    current = f.dep.version
    key = _key_from_lock_path(f.dep.lock_path)
    targets = {
        "bump_min_same_major": f.fix_same_major,
        "bump_min_fix": f.fix_any,
        "bump_latest": f.info.latest if (f.info and f.latest_is_fix) else None,
    }
    out: list[Candidate] = []
    for action in BUMPS:
        to = targets[action]
        if to is None or Version.parse(to) <= Version.parse(current):
            continue  # never "upgrade" to the installed version or below
        same = next((i for i, c in enumerate(out) if c.to_version == to), None)
        if same is not None:
            out[same] = replace(out[same], merged=out[same].merged + (action,))
            continue
        out.append(Candidate(action, f.dep.name, current, to, semver_distance(current, to), manifest_key=key))
    if r.complete and r.level == "not_imported":
        out.append(Candidate("remove_unused", f.dep.name, current, None, "none", manifest_key=key))
    if r.complete and not r.unresolved and (r.level == "not_imported" or (r.level == "imported" and r.has_symbol_data)):
        out.append(Candidate("suppress", f.dep.name, current, None, "none", manifest_key=key))
    return out


def _detect_indent(text: str) -> int | str:
    match = re.search(r"^([ \t]+)\"", text, flags=re.MULTILINE)
    if not match:
        return 2
    whitespace = match.group(1)
    return whitespace if "\t" in whitespace else len(whitespace)


def apply(c: Candidate, workdir: Path) -> None:
    """Edit package.json in `workdir` for this candidate. `suppress` changes nothing."""
    if not c.changes_manifest:
        return
    path = Path(workdir) / "package.json"
    text = path.read_bytes().decode("utf-8")
    eol = "\r\n" if "\r\n" in text else "\n"
    data = json.loads(text)
    key = c.manifest_key or c.package
    section = next((s for s in _SECTIONS if key in (data.get(s) or {})), None)
    if section is None:
        raise KeyError(f"{key} is not declared in {path}")
    if c.action == "remove_unused":
        del data[section][key]
    else:
        old = data[section][key]
        data[section][key] = f"npm:{c.package}@{c.to_version}" if old.startswith("npm:") else c.to_version
    out = json.dumps(data, indent=_detect_indent(text), ensure_ascii=False)
    if text.endswith("\n"):
        out += "\n"
    path.write_bytes(out.replace("\n", eol).encode("utf-8"))
