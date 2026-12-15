"""Context features for one decision and one candidate action. All are known before any test runs."""

from __future__ import annotations

import math

import numpy as np

from .models import SEVERITY_RANK
from .policy.base import DecisionContext
from .semver import satisfies

# Node.js version inside the pinned sandbox image (node:22-slim@sha256:bb1bfa8e..., NODE_VERSION in its config).
SANDBOX_NODE = "22.24.0"

FEATURE_NAMES = (
    "bias",
    "severity",
    "log_n_adv",
    "reach_not_imported",
    "reach_imported",
    "reach_vuln_call",
    "has_symbol_data",
    "log_call_sites",
    "log_members",
    "is_dev",
    "dist_patch",
    "dist_minor",
    "dist_major",
    "target_esm_only",
    "target_engines_mismatch",
    "target_peer_conflict",
    "tree_peer_conflict",
)
DIM = len(FEATURE_NAMES)


def _engines_mismatch(range_text: str | None) -> bool:
    if not range_text:
        return False
    try:
        return not satisfies(SANDBOX_NODE, range_text)
    except ValueError:
        return False  # unparsable engines field: no signal


def features(ctx: DecisionContext, action: str) -> np.ndarray:
    f, r = ctx.finding, ctx.reach
    c = ctx.candidate(action)
    info = f.info
    target = c.to_version
    x = [
        1.0,
        SEVERITY_RANK[f.max_severity] / 4,
        math.log1p(len(f.advisories)),
        float(r.level == "not_imported"),
        float(r.level == "imported"),
        float(r.level == "vulnerable_call"),
        float(r.has_symbol_data),
        math.log1p(r.call_sites),
        math.log1p(r.distinct_members),
        float(f.dep.dev),
        float(c.distance == "patch"),
        float(c.distance == "minor"),
        float(c.distance == "major"),
        float(bool(target and info and target in info.esm_only)),
        float(bool(target and info and _engines_mismatch(info.engines_node.get(target)))),
        float(bool(ctx.peers and ctx.peers.for_action(action))),
        float(bool(ctx.peers and ctx.peers.existing and c.changes_manifest)),
    ]
    return np.asarray(x, dtype=np.float64)
