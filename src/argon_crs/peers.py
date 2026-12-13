"""Peer-dependency checks: will npm refuse to re-resolve the tree (ERESOLVE) after a change?

npm 7 and later stop an install when a package's peer dependency is present at a version outside
the range the package asks for. This module approximates that from the lockfile and each
installed version's `peerDependencies`, without running npm's resolver:

- `existing_conflicts`: peer ranges of the root's direct dependencies already broken in the
  committed tree. npm installs such a tree as-is with `npm ci`, but when `package.json` changes it
  re-checks the root's dependencies and stops, so any change fails. Old conflicts deeper in the
  tree are left alone by npm and are not counted by default.
- `candidate_conflicts`: peer ranges a candidate version would break.

Missing peers are not counted (npm installs them), and neither are packages whose data is unknown.
"""

from __future__ import annotations

import json
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .http import Transport
from .models import Dependency
from .semver import satisfies

REGISTRY_URL = "https://registry.npmjs.org/"


@dataclass(frozen=True)
class PeerConflict:
    dependent: str  # "name@version" of the package whose peer range is broken
    peer: str
    range: str
    found: str  # the version of `peer` it would see


class PeerData:
    """peerDependencies per "name@version". None means unknown (could not be fetched)."""

    def __init__(self, table: dict[str, dict | None]) -> None:
        self.table = table

    def __call__(self, name: str, version: str) -> dict | None:
        return self.table.get(f"{name}@{version}")

    def save(self, path: Path) -> None:
        doc = {"created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "versions": self.table}
        Path(path).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "PeerData":
        return cls(json.loads(Path(path).read_text(encoding="utf-8"))["versions"])


def _key_parts(key: str) -> tuple[str, str]:
    name, _, version = key.rpartition("@")
    return name, version


def _fetch_one(key: str, transport: Transport, cache_dir: Path | None) -> dict | None:
    name, version = _key_parts(key)
    cached = cache_dir / "peers" / (key.replace("/", "%2f") + ".json") if cache_dir else None
    if cached and cached.exists():
        return json.loads(cached.read_text(encoding="utf-8"))
    try:
        doc = transport.get_json(f"{REGISTRY_URL}{name.replace('/', '%2f')}/{version}")
    except (KeyError, urllib.error.URLError, OSError, ValueError):
        return None  # not cached, so a later run can try again
    out = {"peerDependencies": doc.get("peerDependencies") or {},
           "peerDependenciesMeta": doc.get("peerDependenciesMeta") or {}}
    if cached:
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_text(json.dumps(out), encoding="utf-8")
    return out


def fetch_peer_data(keys: list[str], transport: Transport, cache_dir: Path | None = None,
                    workers: int = 16) -> dict[str, dict | None]:
    """Fetch peerDependencies for each "name@version" from the npm registry (one small request each)."""
    keys = sorted(set(keys))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        values = list(pool.map(lambda k: _fetch_one(k, transport, cache_dir), keys))
    return dict(zip(keys, values))


def _folder(lock_path: str) -> str:
    return lock_path.rsplit("node_modules/", 1)[-1]


def _parent_dir(lock_path: str) -> str:
    return lock_path[: lock_path.rfind("node_modules/")].rstrip("/")


def _lookup_paths(start_dir: str, name: str):
    current = start_dir
    while True:
        yield f"{current}/node_modules/{name}" if current else f"node_modules/{name}"
        if not current:
            return
        current = _parent_dir(current)


def visible(tree: dict[str, Dependency], start_dir: str, name: str) -> Dependency | None:
    """The copy of `name` that code in folder `start_dir` ("" for the root) would load."""
    for path in _lookup_paths(start_dir, name):
        if path in tree:
            return tree[path]
    return None


def _in_range(version: str, range_text: str) -> bool:
    range_text = (range_text or "").strip()
    if range_text in ("", "*", "x", "latest"):
        return True
    try:
        return satisfies(version, range_text)
    except ValueError:
        return True  # unparsable: do not claim a conflict


def _peer_items(meta: dict | None):
    if not meta:
        return []
    return list((meta.get("peerDependencies") or {}).items())


def existing_conflicts(tree: dict[str, Dependency], data: PeerData, direct_only: bool = True) -> list[PeerConflict]:
    out = []
    for path, d in sorted(tree.items()):
        if direct_only and not d.direct:
            continue
        for peer, wanted in _peer_items(data(d.name, d.version)):
            found = visible(tree, _parent_dir(path), peer)
            if found is not None and not _in_range(found.version, wanted):
                out.append(PeerConflict(f"{d.name}@{d.version}", peer, wanted, found.version))
    return out


def candidate_conflicts(tree: dict[str, Dependency], data: PeerData, lock_path: str, name: str,
                        target: str) -> list[PeerConflict]:
    """Peer ranges broken by putting `name@target` at `lock_path` (its subtree is replaced)."""
    folder = _folder(lock_path)
    out = []
    for path, d in sorted(tree.items()):
        if path == lock_path or path.startswith(lock_path + "/"):
            continue
        for peer, wanted in _peer_items(data(d.name, d.version)):
            if peer != folder:
                continue
            seen = visible(tree, _parent_dir(path), peer)
            if seen is not None and seen.lock_path == lock_path and not _in_range(target, wanted):
                out.append(PeerConflict(f"{d.name}@{d.version}", peer, wanted, target))
    for peer, wanted in _peer_items(data(name, target)):
        found = visible(tree, _parent_dir(lock_path), peer)
        if found is not None and not _in_range(found.version, wanted):
            out.append(PeerConflict(f"{name}@{target}", peer, wanted, found.version))
    return out


@dataclass(frozen=True)
class PeerCheck:
    """Predicted peer conflicts for one decision: already in the tree, and per candidate action."""

    existing: tuple[PeerConflict, ...] = ()
    by_action: tuple[tuple[str, tuple[PeerConflict, ...]], ...] = ()

    def for_action(self, action: str) -> tuple[PeerConflict, ...]:
        return dict(self.by_action).get(action, ())

    def blocked(self, candidate) -> bool:
        """npm is expected to refuse this candidate (only actions that change package.json can be)."""
        return bool(candidate.changes_manifest and (self.existing or self.for_action(candidate.action)))


def peer_check(tree: dict[str, Dependency], data: PeerData, dep: Dependency, candidates) -> PeerCheck:
    by_action = []
    for c in candidates:
        if c.to_version:
            found = candidate_conflicts(tree, data, dep.lock_path, c.package, c.to_version)
            if found:
                by_action.append((c.action, tuple(found)))
    return PeerCheck(tuple(existing_conflicts(tree, data)), tuple(by_action))


def describe_conflict(c: PeerConflict) -> str:
    return f"{c.dependent} needs {c.peer} {c.range}, would get {c.found}"


def peer_keys(repo: Path, findings) -> list[str]:
    """Every installed "name@version" in the repository, plus every version a fix could move to."""
    from .lockfile import parse_lockfile

    keys = {f"{d.name}@{d.version}" for d in parse_lockfile(repo)}
    for f in findings:
        for version in (f.fix_same_major, f.fix_any, f.info.latest if f.info else None):
            if version:
                keys.add(f"{f.dep.name}@{version}")
    return sorted(keys)
