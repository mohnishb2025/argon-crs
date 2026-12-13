"""Semantic versions (npm flavour) and OSV affected-range evaluation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering
from typing import Literal

from .models import Advisory

_VERSION_RE = re.compile(
    r"^[v=]?(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)

Distance = Literal["none", "patch", "minor", "major"]


def _pre_key(part: str) -> tuple[int, int | str]:
    # Numeric identifiers sort before alphanumeric ones (semver 2.0, rule 11).
    return (0, int(part)) if part.isdigit() else (1, part)


@total_ordering
@dataclass(frozen=True)
class Version:
    major: int
    minor: int
    patch: int
    pre: tuple[str, ...] = ()

    @classmethod
    def parse(cls, text: str) -> "Version":
        m = _VERSION_RE.match(text.strip())
        if not m:
            raise ValueError(f"not a semantic version: {text!r}")
        pre = tuple(m.group("pre").split(".")) if m.group("pre") else ()
        return cls(int(m.group("major")), int(m.group("minor")), int(m.group("patch")), pre)

    @property
    def is_prerelease(self) -> bool:
        return bool(self.pre)

    def _key(self) -> tuple:
        # A release sorts above any of its prereleases.
        pre_key = (1,) if not self.pre else (0, tuple(_pre_key(p) for p in self.pre))
        return (self.major, self.minor, self.patch, pre_key)

    def __lt__(self, other: "Version") -> bool:
        return self._key() < other._key()

    def __str__(self) -> str:
        core = f"{self.major}.{self.minor}.{self.patch}"
        return f"{core}-{'.'.join(self.pre)}" if self.pre else core


def _at_or_below(bound: str, v: Version) -> bool:
    """True when the event version `bound` is <= v. OSV's "0" is below every version."""
    return bound == "0" or Version.parse(bound) <= v


def _event_sort_key(event: dict) -> tuple:
    for kind in ("introduced", "fixed", "last_affected", "limit"):
        if kind in event:
            value = event[kind]
            return (0,) if value == "0" else (1, Version.parse(value))
    raise ValueError(f"unknown OSV event: {event}")


def _in_range(v: Version, range_: dict) -> bool:
    """OSV range evaluation (https://ossf.github.io/osv-schema/#evaluation)."""
    events = sorted(range_.get("events", []), key=_event_sort_key)
    if any("limit" in e and _at_or_below(e["limit"], v) for e in events):
        return False
    vulnerable = False
    for event in events:
        if "introduced" in event and _at_or_below(event["introduced"], v):
            vulnerable = True
        elif "fixed" in event and _at_or_below(event["fixed"], v):
            vulnerable = False
        elif "last_affected" in event and Version.parse(event["last_affected"]) < v:
            vulnerable = False
    return vulnerable


def is_affected(version: str, adv: Advisory) -> bool:
    v = Version.parse(version)
    if any(Version.parse(listed) == v for listed in adv.versions if _VERSION_RE.match(listed)):
        return True
    return any(_in_range(v, r) for r in adv.ranges if r.get("type") in ("SEMVER", "ECOSYSTEM"))


def semver_distance(a: str, b: str) -> Distance:
    """How big a move from `a` to `b` is under npm caret rules (0.x minors are breaking)."""
    va, vb = Version.parse(a), Version.parse(b)
    if va == vb:
        return "none"
    if va.major != vb.major:
        return "major"
    if va.major == 0 and va.minor != vb.minor:
        return "major"
    if va.major == 0 and va.minor == 0 and va.patch != vb.patch:
        return "major"
    if va.minor != vb.minor:
        return "minor"
    return "patch"


_PARTIAL_RE = re.compile(r"^[v=]?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_OP_SPACE_RE = re.compile(r"(>=|<=|>|<|=|\^|~)\s+")


def _partial(text: str) -> tuple[int | None, int | None, int | None]:
    m = _PARTIAL_RE.match(text)
    if not m:
        raise ValueError(f"not a version or partial version: {text!r}")
    parts = [None if (p is None or p in "xX*") else int(p) for p in m.groups()]
    # once a part is a wildcard, the rest are too
    for i in range(1, 3):
        if parts[i - 1] is None:
            parts[i] = None
    return parts[0], parts[1], parts[2]


def _bounds_for_xrange(major, minor, patch) -> list[tuple[str, Version]]:
    if major is None:
        return []
    if minor is None:
        return [(">=", Version(major, 0, 0)), ("<", Version(major + 1, 0, 0))]
    if patch is None:
        return [(">=", Version(major, minor, 0)), ("<", Version(major, minor + 1, 0))]
    return [("=", Version(major, minor, patch))]


def _comparators(token: str) -> list[tuple[str, Version]]:
    if token in ("", "*", "x", "X"):
        return []
    for op in (">=", "<=", ">", "<", "=", "^", "~"):
        if token.startswith(op):
            rest = token[len(op):]
            break
    else:
        op, rest = "", token
    major, minor, patch = _partial(rest)
    exact = _prerelease_version(rest)
    if exact is not None:  # a full version with a prerelease: keep it in the bound
        if op in ("", "="):
            return [("=", exact)]
        if op in (">=", ">", "<", "<="):
            return [(op, exact)]
        upper = _comparators(op + f"{major}.{minor}.{patch}")[1:]
        return [(">=", exact), *upper]
    if op in ("", "="):
        return _bounds_for_xrange(major, minor, patch)
    if major is None:
        return [] if op in (">=", "<=", "^", "~") else [("<", Version(0, 0, 0))]
    lo = Version(major, minor or 0, patch or 0)
    if op == ">=":
        return [(">=", lo)]
    if op == "<":
        return [("<", lo)]
    if op == ">":
        if minor is None:
            return [(">=", Version(major + 1, 0, 0))]
        if patch is None:
            return [(">=", Version(major, minor + 1, 0))]
        return [(">", lo)]
    if op == "<=":
        if minor is None:
            return [("<", Version(major + 1, 0, 0))]
        if patch is None:
            return [("<", Version(major, minor + 1, 0))]
        return [("<=", lo)]
    if op == "~":
        if minor is None:
            return [(">=", lo), ("<", Version(major + 1, 0, 0))]
        return [(">=", lo), ("<", Version(major, minor + 1, 0))]
    # caret: keep the left-most non-zero part fixed
    if major > 0 or minor is None:
        return [(">=", lo), ("<", Version(major + 1, 0, 0))]
    if minor > 0 or patch is None:
        return [(">=", lo), ("<", Version(0, minor + 1, 0))]
    return [(">=", lo), ("<", Version(0, 0, patch + 1))]


def _prerelease_version(text: str) -> Version | None:
    try:
        v = Version.parse(text.lstrip("v=").split("+", 1)[0])
    except ValueError:
        return None
    return v if v.pre else None


def _set_versions(part: str) -> list[str]:
    """The version texts named in one comparator set."""
    if " - " in part:
        return [s.strip() for s in part.split(" - ", 1)]
    return [token.lstrip("<>=^~") for token in part.split()]


def _check(v: Version, op: str, bound: Version) -> bool:
    return {">=": v >= bound, ">": v > bound, "<": v < bound, "<=": v <= bound, "=": v == bound}[op]


def satisfies(version: str, range_text: str, include_prerelease: bool = False) -> bool:
    """npm range check (||, space-joined comparators, hyphen ranges, ^, ~, x-ranges). Raises ValueError if unparsable.

    Like npm, a prerelease version matches only a comparator set that names the same
    major.minor.patch with a prerelease, unless `include_prerelease`.
    """
    v = Version.parse(version)
    for part in range_text.split("||"):
        part = _OP_SPACE_RE.sub(lambda m: m.group(1), part.strip())
        if " - " in part:
            low, high = (s.strip() for s in part.split(" - ", 1))
            lo_parts = _partial(low)
            comps = [(">=", Version(lo_parts[0] or 0, lo_parts[1] or 0, lo_parts[2] or 0))]
            hi = _partial(high)
            if hi[0] is not None:
                comps += [c for c in _bounds_for_xrange(*hi) if c[0] != ">="] if None in hi else [("<=", Version(*hi))]
        else:
            comps = [c for token in part.split() for c in _comparators(token)]
        if not all(_check(v, op, bound) for op, bound in comps):
            continue
        if v.pre and not include_prerelease:
            named = [_prerelease_version(t) for t in _set_versions(part)]
            if not any(n and (n.major, n.minor, n.patch) == (v.major, v.minor, v.patch) for n in named):
                continue
        return True
    return False
