"""Plain data types shared across the scanner, the pipeline and the learner."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_RANK: dict[str, int] = {"UNKNOWN": 0, "LOW": 1, "MODERATE": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass(frozen=True)
class Dependency:
    """One installed package version from package-lock.json."""

    name: str
    version: str
    direct: bool
    dev: bool
    lock_path: str


@dataclass(frozen=True)
class Advisory:
    """An OSV advisory, reduced to the parts that matter for one npm package.

    `ranges` and `versions` hold only the `affected` entries for that package.
    """

    id: str
    aliases: tuple[str, ...]
    summary: str
    severity: str
    ranges: tuple[dict, ...]
    versions: tuple[str, ...]

    @property
    def url(self) -> str:
        return f"https://osv.dev/vulnerability/{self.id}"

    @property
    def cve_ids(self) -> tuple[str, ...]:
        return tuple(a for a in self.aliases if a.startswith("CVE-"))


@dataclass(frozen=True)
class PackageInfo:
    """What the npm registry says about a package's published versions."""

    name: str
    versions: tuple[str, ...]
    latest: str
    deprecated: frozenset[str] = field(default_factory=frozenset)
    esm_only: frozenset[str] = field(default_factory=frozenset)
    engines_node: dict[str, str] = field(default_factory=dict)
