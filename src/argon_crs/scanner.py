"""Scan a repository: lockfile -> advisories -> fix versions, with no hardcoded findings."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .advisories import AdvisorySource
from .fixes import latest_is_fix, lowest_fix
from .kev import kev_ids_for
from .lockfile import parse_lockfile
from .models import SEVERITY_RANK, Advisory, Dependency, PackageInfo
from .registry import PackageRegistry


@dataclass(frozen=True)
class Finding:
    dep: Dependency
    advisories: list[Advisory]
    info: PackageInfo | None
    kev_ids: list[str]
    fix_same_major: str | None
    fix_any: str | None
    latest_is_fix: bool
    package_advisories: tuple[Advisory, ...] = ()  # every known advisory on the package, any version

    @property
    def all_advisories(self) -> list[Advisory]:
        """Advisories a fix version must avoid: the package-wide list, or the installed version's if unknown."""
        known = {a.id: a for a in self.package_advisories}
        for a in self.advisories:
            known.setdefault(a.id, a)
        return list(known.values())

    @property
    def max_severity(self) -> str:
        return max((a.severity for a in self.advisories), key=SEVERITY_RANK.__getitem__, default="UNKNOWN")


@dataclass(frozen=True)
class ScanResult:
    repo: str
    dependencies_checked: int
    findings: list[Finding]  # vulnerable direct dependencies
    transitive: list[Finding]  # vulnerable transitive dependencies (reported, not fixed in v1)


def scan(repo: Path, advisories: AdvisorySource, registry: PackageRegistry, kev: frozenset[str]) -> ScanResult:
    deps = parse_lockfile(repo)
    found = advisories.advisories_for(deps)
    vulnerable_direct = sorted({d.name for d in deps if d.direct and found.get((d.name, d.version))})
    package_wide = advisories.package_advisories(vulnerable_direct) if vulnerable_direct else {}
    direct: list[Finding] = []
    transitive: list[Finding] = []
    for dep in deps:
        advs = found.get((dep.name, dep.version), [])
        if not advs:
            continue
        if not dep.direct:
            transitive.append(Finding(dep, advs, None, kev_ids_for(advs, kev), None, None, False))
            continue
        info = registry.package_info(dep.name)
        partial = Finding(dep, advs, info, kev_ids_for(advs, kev), None, None, False,
                          tuple(package_wide.get(dep.name, ())))
        avoid = partial.all_advisories  # a fix must be outside every advisory on the package
        direct.append(
            Finding(
                dep=dep,
                advisories=advs,
                info=info,
                kev_ids=partial.kev_ids,
                fix_same_major=lowest_fix(dep.version, info, avoid, same_major=True),
                fix_any=lowest_fix(dep.version, info, avoid, same_major=False),
                latest_is_fix=latest_is_fix(info, avoid),
                package_advisories=partial.package_advisories,
            )
        )
    return ScanResult(str(repo), len(deps), direct, transitive)


def advisory_to_json(a: Advisory, kev: list[str]) -> dict:
    return {
        "id": a.id,
        "aliases": list(a.aliases),
        "summary": a.summary,
        "severity": a.severity,
        "url": a.url,
        "kev": [c for c in a.cve_ids if c in kev],
    }


def finding_to_json(f: Finding) -> dict:
    return {
        "package": f.dep.name,
        "version": f.dep.version,
        "direct": f.dep.direct,
        "dev": f.dep.dev,
        "lock_path": f.dep.lock_path,
        "max_severity": f.max_severity,
        "advisories": [advisory_to_json(a, f.kev_ids) for a in f.advisories],
        "kev_ids": f.kev_ids,
        "fix_same_major": f.fix_same_major,
        "fix_any": f.fix_any,
        "latest": f.info.latest if f.info else None,
        "latest_is_fix": f.latest_is_fix,
    }


def scan_to_json(result: ScanResult) -> dict:
    return {
        "repo": result.repo,
        "dependencies_checked": result.dependencies_checked,
        "findings": [finding_to_json(f) for f in result.findings],
        "transitive": [finding_to_json(f) for f in result.transitive],
    }
