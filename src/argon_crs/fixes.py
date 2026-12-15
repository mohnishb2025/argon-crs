"""Which published versions fix a package's advisories. Fixed versions come only from OSV ranges."""

from __future__ import annotations

from .models import Advisory, PackageInfo
from .semver import Version, is_affected, semver_distance


def _parse_or_none(version: str) -> Version | None:
    try:
        return Version.parse(version)
    except ValueError:
        return None


def fixing_versions(info: PackageInfo, advs: list[Advisory]) -> list[str]:
    """Published, non-prerelease, non-deprecated versions affected by none of `advs`, ascending."""
    candidates = []
    for version in info.versions:
        parsed = _parse_or_none(version)
        if parsed is None or parsed.is_prerelease or version in info.deprecated:
            continue
        if any(is_affected(version, a) for a in advs):
            continue
        candidates.append((parsed, version))
    return [version for _, version in sorted(candidates)]


def lowest_fix(current: str, info: PackageInfo, advs: list[Advisory], same_major: bool) -> str | None:
    """Lowest fixing version above `current`; with `same_major`, only non-breaking moves (npm caret rules)."""
    floor = Version.parse(current)
    for version in fixing_versions(info, advs):
        if Version.parse(version) <= floor:
            continue  # never propose a downgrade
        if same_major and semver_distance(current, version) == "major":
            continue
        return version
    return None


def latest_is_fix(info: PackageInfo, advs: list[Advisory]) -> bool:
    return bool(info.latest) and info.latest in fixing_versions(info, advs)
