"""Pure scoring logic (no network), so it is easy to test and tune."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Dict, Iterable, List, Optional, Set

# Tunable weights. EPSS is weighted highest because exploit likelihood is the
# best single predictor of what attackers actually go after.
W_CVSS, W_EPSS, W_KEV = 0.35, 0.45, 0.20
KEV_FLOOR = 80.0  # anything in CISA KEV is at least CRITICAL


@dataclass
class CveRisk:
    cve: str
    cvss: Optional[float]
    epss: Optional[float]
    in_kev: bool
    score: float
    priority: str

    def to_dict(self) -> dict:
        return asdict(self)


def risk_score(cvss: Optional[float], epss: Optional[float], in_kev: bool) -> float:
    """Return a 0-100 risk score."""
    c = max(0.0, min(10.0, cvss or 0.0)) / 10.0
    e = max(0.0, min(1.0, epss or 0.0))
    score = 100.0 * (W_CVSS * c + W_EPSS * e + W_KEV * (1.0 if in_kev else 0.0))
    if in_kev:
        score = max(score, KEV_FLOOR)
    return round(score, 1)


def priority_label(score: float) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def prioritize(
    cves: Iterable[str],
    cvss_map: Dict[str, float],
    epss_map: Dict[str, float],
    kev_set: Set[str],
) -> List[CveRisk]:
    """Combine the three data sources and return CVEs sorted by risk (highest first)."""
    out: List[CveRisk] = []
    for raw in cves:
        cve = raw.strip().upper()
        if not cve:
            continue
        cvss, epss, kev = cvss_map.get(cve), epss_map.get(cve), cve in kev_set
        s = risk_score(cvss, epss, kev)
        out.append(CveRisk(cve, cvss, epss, kev, s, priority_label(s)))
    return sorted(out, key=lambda r: r.score, reverse=True)
