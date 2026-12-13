"""Freeze the advisory, registry and KEV data the corpus evaluation reads, so results can be reproduced."""

from __future__ import annotations

import json
from pathlib import Path

from ..advisories import OsvClient, write_snapshot
from ..http import Transport
from ..kev import KEV_URL
from ..lockfile import parse_lockfile
from ..registry import RegistryClient, write_registry_snapshot


def build_snapshot(corpus_dir: Path, out_dir: Path, transport: Transport, cache_dir: Path | None = None) -> None:
    """Write out_dir/osv.json (every package in every lockfile), npm.json (direct dependencies), kev.json (CVE IDs)."""
    from .outcomes import corpus_repos

    deps = []
    for repo in corpus_repos(corpus_dir):
        deps.extend(parse_lockfile(repo))
    out_dir = Path(out_dir)
    write_snapshot(out_dir / "osv.json", deps, OsvClient(transport, cache_dir),
                   package_names=sorted({d.name for d in deps if d.direct}))
    write_registry_snapshot(out_dir / "npm.json", sorted({d.name for d in deps if d.direct}), RegistryClient(transport, cache_dir))
    kev = transport.get_json(KEV_URL)
    trimmed = {
        "source": KEV_URL,
        "catalogVersion": kev.get("catalogVersion"),
        "dateReleased": kev.get("dateReleased"),
        "vulnerabilities": [{"cveID": v["cveID"]} for v in kev.get("vulnerabilities", []) if v.get("cveID")],
    }
    (out_dir / "kev.json").write_text(json.dumps(trimmed, indent=1), encoding="utf-8")
    build_peer_snapshot(corpus_dir, out_dir, transport, cache_dir)


def build_peer_snapshot(corpus_dir: Path, snapshot_dir: Path, transport: Transport, cache_dir: Path | None = None) -> int:
    """Write snapshot_dir/peers.json: peerDependencies of every installed version and every fix target.

    Reads osv.json, npm.json and kev.json from the same folder. Returns how many versions are unknown.
    """
    from ..advisories import SnapshotSource
    from ..kev import load_kev
    from ..peers import PeerData, fetch_peer_data, peer_keys
    from ..registry import SnapshotRegistry
    from ..scanner import scan
    from .outcomes import corpus_repos

    snapshot_dir = Path(snapshot_dir)
    advisories, registry = SnapshotSource(snapshot_dir / "osv.json"), SnapshotRegistry(snapshot_dir / "npm.json")
    kev = load_kev(snapshot_dir / "kev.json") if (snapshot_dir / "kev.json").exists() else frozenset()
    keys: set[str] = set()
    for repo in corpus_repos(corpus_dir):
        keys.update(peer_keys(repo, scan(repo, advisories, registry, kev).findings))
    table = fetch_peer_data(sorted(keys), transport, cache_dir)
    PeerData(table).save(snapshot_dir / "peers.json")
    return sum(1 for v in table.values() if v is None)
