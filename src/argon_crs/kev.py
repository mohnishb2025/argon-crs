"""CISA Known Exploited Vulnerabilities catalog: which CVE IDs are known to be exploited."""

from __future__ import annotations

import json
from pathlib import Path

from .http import Transport
from .models import Advisory

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def load_kev(source: Transport | Path) -> frozenset[str]:
    """Load CVE IDs from the live feed (a Transport) or from a saved copy of it (a Path)."""
    if isinstance(source, Path):
        doc = json.loads(source.read_text(encoding="utf-8"))
    else:
        doc = source.get_json(KEV_URL)
    return frozenset(v["cveID"] for v in doc.get("vulnerabilities", []) if v.get("cveID"))


def kev_ids_for(advs: list[Advisory], kev: frozenset[str]) -> list[str]:
    return sorted({cve for a in advs for cve in a.cve_ids if cve in kev})
