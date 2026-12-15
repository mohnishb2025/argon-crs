"""Published versions of npm packages, from the registry or from a dated snapshot file."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from .http import Transport
from .models import PackageInfo

REGISTRY_URL = "https://registry.npmjs.org/"
_KEEP = ("version", "deprecated", "type", "exports", "main", "engines")


class RegistryMiss(KeyError):
    pass


class PackageRegistry(Protocol):
    def package_info(self, name: str) -> PackageInfo: ...


def _has_require_condition(exports) -> bool:
    if isinstance(exports, dict):
        return any(key == "require" or _has_require_condition(value) for key, value in exports.items())
    if isinstance(exports, list):
        return any(_has_require_condition(item) for item in exports)
    return False


def _is_esm_only(manifest: dict) -> bool:
    """`type: module` with no `require` condition in `exports`: `require()` of it may fail."""
    return manifest.get("type") == "module" and not _has_require_condition(manifest.get("exports"))


def trim_packument(doc: dict) -> dict:
    """Keep only the fields this tool reads, so snapshots stay small."""
    return {
        "name": doc["name"],
        "dist-tags": doc.get("dist-tags", {}),
        "versions": {v: {k: m[k] for k in _KEEP if k in m} for v, m in doc.get("versions", {}).items()},
    }


def info_from_packument(doc: dict) -> PackageInfo:
    versions = doc.get("versions", {})
    engines = {}
    for version, manifest in versions.items():
        node = (manifest.get("engines") or {}).get("node") if isinstance(manifest.get("engines"), dict) else None
        if node:
            engines[version] = node
    return PackageInfo(
        name=doc["name"],
        versions=tuple(versions),
        latest=doc.get("dist-tags", {}).get("latest", ""),
        deprecated=frozenset(v for v, m in versions.items() if m.get("deprecated")),
        esm_only=frozenset(v for v, m in versions.items() if _is_esm_only(m)),
        engines_node=engines,
    )


class RegistryClient:
    def __init__(self, transport: Transport, cache_dir: Path | None = None) -> None:
        self.transport = transport
        self.cache_dir = cache_dir

    def packument(self, name: str) -> dict:
        safe = name.replace("/", "%2f")
        cached = self.cache_dir / "npm" / f"{safe}.json" if self.cache_dir else None
        if cached and cached.exists():
            return json.loads(cached.read_text(encoding="utf-8"))
        doc = trim_packument(self.transport.get_json(REGISTRY_URL + safe))
        if cached:
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_text(json.dumps(doc), encoding="utf-8")
        return doc

    def package_info(self, name: str) -> PackageInfo:
        return info_from_packument(self.packument(name))


class SnapshotRegistry:
    def __init__(self, path: Path) -> None:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.created: str = data["created"]
        self.packages: dict[str, dict] = data["packages"]

    def package_info(self, name: str) -> PackageInfo:
        if name not in self.packages:
            raise RegistryMiss(f"{name} is not in the registry snapshot (created {self.created})")
        return info_from_packument(self.packages[name])


def write_registry_snapshot(path: Path, names: list[str], client: RegistryClient) -> None:
    payload = {
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": REGISTRY_URL,
        "packages": {name: client.packument(name) for name in sorted(set(names))},
    }
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
