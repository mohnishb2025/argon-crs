"""Advisory data from OSV.dev, live or from a dated snapshot file.

Severity is the GitHub Advisory level in `database_specific.severity` when present,
otherwise "UNKNOWN". CVSS vectors are not scored in this version.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from .http import Transport
from .models import SEVERITY_RANK, Advisory, Dependency

QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
QUERY_URL = "https://api.osv.dev/v1/query"
VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
BATCH_SIZE = 1000

Key = tuple[str, str]


class SnapshotMiss(KeyError):
    pass


class AdvisorySource(Protocol):
    def advisories_for(self, deps: list[Dependency]) -> dict[Key, list[Advisory]]: ...

    def package_advisories(self, names: list[str]) -> dict[str, list[Advisory]]:
        """Every advisory on each package, whatever versions it affects (for choosing a clean fix version)."""
        ...


def advisory_from_osv(raw: dict, package: str) -> Advisory | None:
    """Reduce a raw OSV record to one npm package. None if withdrawn or not about it."""
    if raw.get("withdrawn"):
        return None
    affected = [
        a
        for a in raw.get("affected", [])
        if a.get("package", {}).get("ecosystem") == "npm" and a.get("package", {}).get("name") == package
    ]
    if not affected:
        return None
    severity = str((raw.get("database_specific") or {}).get("severity") or "UNKNOWN").upper()
    if severity not in SEVERITY_RANK:
        severity = "UNKNOWN"
    return Advisory(
        id=raw["id"],
        aliases=tuple(raw.get("aliases") or ()),
        summary=raw.get("summary") or "",
        severity=severity,
        ranges=tuple(r for a in affected for r in a.get("ranges", [])),
        versions=tuple(v for a in affected for v in a.get("versions", [])),
    )


def _unique_keys(deps: list[Dependency]) -> list[Key]:
    return list(dict.fromkeys((d.name, d.version) for d in deps))


def _assemble(keys: list[Key], ids: dict[Key, list[str]], raw_by_id: dict[str, dict]) -> dict[Key, list[Advisory]]:
    out: dict[Key, list[Advisory]] = {}
    for key in keys:
        advisories = [advisory_from_osv(raw_by_id[i], key[0]) for i in ids.get(key, [])]
        out[key] = [a for a in advisories if a is not None]
    return out


class OsvClient:
    def __init__(self, transport: Transport, cache_dir: Path | None = None) -> None:
        self.transport = transport
        self.cache_dir = cache_dir

    def query_ids(self, deps: list[Dependency]) -> dict[Key, list[str]]:
        keys = _unique_keys(deps)
        ids: dict[Key, list[str]] = {k: [] for k in keys}
        for start in range(0, len(keys), BATCH_SIZE):
            pending = [(k, None) for k in keys[start:start + BATCH_SIZE]]
            while pending:
                queries = []
                for (name, version), token in pending:
                    q = {"package": {"name": name, "ecosystem": "npm"}, "version": version}
                    if token:
                        q["page_token"] = token
                    queries.append(q)
                results = self.transport.post_json(QUERYBATCH_URL, {"queries": queries})["results"]
                next_pending = []
                for (key, _), result in zip(pending, results, strict=True):
                    ids[key].extend(v["id"] for v in result.get("vulns", []))
                    if result.get("next_page_token"):
                        next_pending.append((key, result["next_page_token"]))
                pending = next_pending
        return ids

    def fetch_raw(self, vuln_id: str) -> dict:
        cached = self.cache_dir / "osv" / f"{vuln_id}.json" if self.cache_dir else None
        if cached and cached.exists():
            return json.loads(cached.read_text(encoding="utf-8"))
        raw = self.transport.get_json(VULN_URL.format(id=vuln_id))
        if cached:
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_text(json.dumps(raw), encoding="utf-8")
        return raw

    def advisories_for(self, deps: list[Dependency]) -> dict[Key, list[Advisory]]:
        keys = _unique_keys(deps)
        ids = self.query_ids(deps)
        raw_by_id = {i: self.fetch_raw(i) for i in dict.fromkeys(i for k in keys for i in ids[k])}
        return _assemble(keys, ids, raw_by_id)

    def package_raw(self, name: str) -> list[dict]:
        """Full OSV records for every advisory on `name` (POST /v1/query without a version)."""
        records: list[dict] = []
        token = None
        while True:
            body = {"package": {"name": name, "ecosystem": "npm"}}
            if token:
                body["page_token"] = token
            page = self.transport.post_json(QUERY_URL, body)
            records.extend(page.get("vulns", []))
            token = page.get("next_page_token")
            if not token:
                return records

    def package_advisories(self, names: list[str]) -> dict[str, list[Advisory]]:
        out = {}
        for name in dict.fromkeys(names):
            advisories = [advisory_from_osv(raw, name) for raw in self.package_raw(name)]
            out[name] = [a for a in advisories if a is not None]
        return out


class SnapshotSource:
    """Reads a snapshot written by `write_snapshot`. Never touches the network."""

    def __init__(self, path: Path) -> None:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.created: str = data["created"]
        self.queries: dict[str, list[str]] = data["queries"]
        self.raw: dict[str, dict] = data["advisories"]
        self.packages: dict[str, list[str]] | None = data.get("packages")

    def advisories_for(self, deps: list[Dependency]) -> dict[Key, list[Advisory]]:
        keys = _unique_keys(deps)
        ids: dict[Key, list[str]] = {}
        for name, version in keys:
            label = f"{name}@{version}"
            if label not in self.queries:
                raise SnapshotMiss(f"{label} is not in the advisory snapshot (created {self.created})")
            ids[(name, version)] = self.queries[label]
        return _assemble(keys, ids, self.raw)

    def package_advisories(self, names: list[str]) -> dict[str, list[Advisory]]:
        out = {}
        for name in dict.fromkeys(names):
            if self.packages is None or name not in self.packages:
                raise SnapshotMiss(f"package-wide advisories for {name} are not in the snapshot (created {self.created})")
            advisories = [advisory_from_osv(self.raw[i], name) for i in self.packages[name]]
            out[name] = [a for a in advisories if a is not None]
        return out


def write_snapshot(path: Path, deps: list[Dependency], client: OsvClient, package_names: list[str] | None = None) -> None:
    """Freeze OSV answers: per installed version for `deps`, and package-wide for `package_names`."""
    ids = client.query_ids(deps)
    raw = {i: client.fetch_raw(i) for i in sorted({i for found in ids.values() for i in found})}
    packages = {}
    for name in sorted(set(package_names or [])):
        records = client.package_raw(name)
        packages[name] = sorted(r["id"] for r in records)
        raw.update({r["id"]: r for r in records})
    payload = {
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "https://api.osv.dev",
        "queries": {f"{name}@{version}": found for (name, version), found in sorted(ids.items())},
        "packages": packages,
        "advisories": dict(sorted(raw.items())),
    }
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")
