"""Read installed package versions from package-lock.json (lockfile versions 1, 2 and 3)."""

from __future__ import annotations

import json
from pathlib import Path

from .models import Dependency

_DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
_NON_REGISTRY_PREFIXES = ("file:", "link:", "git+", "git:", "github:", "http:", "https:")


class LockfileError(Exception):
    pass


def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise LockfileError(f"{path.name} not found in {path.parent}") from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise LockfileError(f"{path.name} in {path.parent} is not valid JSON: {exc}") from exc


def _root_dependency_names(manifest: dict) -> set[str]:
    names: set[str] = set()
    for section in _DEP_SECTIONS:
        names.update((manifest.get(section) or {}).keys())
    return names


def _split_alias(version: str) -> tuple[str | None, str]:
    """`npm:bar@1.2.3` -> ("bar", "1.2.3"); anything else -> (None, version)."""
    if not version.startswith("npm:"):
        return None, version
    spec = version[len("npm:"):]
    at = spec.rfind("@")
    if at <= 0:
        return None, version
    return spec[:at], spec[at + 1:]


def _is_registry(version: str | None, resolved: str | None) -> bool:
    if not version or version.startswith(_NON_REGISTRY_PREFIXES):
        return False
    if resolved is None:
        return True
    if resolved.startswith("https://") or resolved.startswith("http://"):
        return True
    return False  # file:, git+..., or a relative path for links


def _name_from_key(key: str) -> str:
    return key.rsplit("node_modules/", 1)[-1]


def parse_lockfile(repo: Path) -> list[Dependency]:
    """Return every registry package version installed by the lockfile in `repo`.

    Links, local folders, git and tarball-URL dependencies are skipped: OSV and the npm
    registry know nothing about them. npm aliases (`"foo": "npm:bar@1.2.3"`) are returned
    under the real package name (`bar`).
    """
    lock = _read_json(Path(repo) / "package-lock.json")
    if "packages" in lock:
        return _parse_v2(lock)
    manifest_path = Path(repo) / "package.json"
    manifest = _read_json(manifest_path) if manifest_path.exists() else {}
    return _parse_v1(lock.get("dependencies") or {}, _root_dependency_names(manifest))


def _parse_v2(lock: dict) -> list[Dependency]:
    packages: dict = lock["packages"]
    root_names = _root_dependency_names(packages.get("", {}))
    out: list[Dependency] = []
    for key, entry in packages.items():
        if not key.startswith("node_modules/") and "/node_modules/" not in key:
            continue  # the root entry or a workspace folder
        if entry.get("link"):
            continue
        version = entry.get("version")
        if not _is_registry(version, entry.get("resolved")):
            continue
        key_name = _name_from_key(key)
        name = entry.get("name") or key_name
        direct = key == f"node_modules/{key_name}" and key_name in root_names
        out.append(Dependency(name, version, direct=direct, dev=bool(entry.get("dev")), lock_path=key))
    return out


def _parse_v1(deps: dict, root_names: set[str], prefix: str = "") -> list[Dependency]:
    out: list[Dependency] = []
    for key_name, entry in deps.items():
        lock_path = f"{prefix}node_modules/{key_name}"
        alias_name, version = _split_alias(entry.get("version") or "")
        if _is_registry(version, entry.get("resolved")):
            out.append(
                Dependency(
                    alias_name or key_name,
                    version,
                    direct=prefix == "" and key_name in root_names,
                    dev=bool(entry.get("dev")),
                    lock_path=lock_path,
                )
            )
        nested = entry.get("dependencies") or {}
        if nested:
            out.extend(_parse_v1(nested, root_names, prefix=f"{lock_path}/"))
    return out
