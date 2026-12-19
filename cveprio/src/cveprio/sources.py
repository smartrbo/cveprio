"""Fetchers + parsers for NVD (CVSS), FIRST (EPSS) and CISA (KEV). Stdlib only."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, Iterable, Optional, Set

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={cves}"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = {"User-Agent": "cveprio/0.1 (+https://github.com/smartrbo)"}


def _get_json(url: str, headers: Optional[dict] = None, timeout: int = 20) -> dict:
    req = urllib.request.Request(url, headers={**UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


# ---- parsers (pure, unit-tested) -------------------------------------------
def parse_nvd_cvss(data: dict) -> Optional[float]:
    """Best available CVSS base score: v4.0, then v3.1, v3.0, v2."""
    try:
        metrics = data["vulnerabilities"][0]["cve"]["metrics"]
    except (KeyError, IndexError):
        return None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            return float(entries[0]["cvssData"]["baseScore"])
    return None


def parse_epss(data: dict) -> Dict[str, float]:
    return {row["cve"].upper(): float(row["epss"]) for row in data.get("data", [])}


def parse_kev(data: dict) -> Set[str]:
    return {v["cveID"].upper() for v in data.get("vulnerabilities", [])}


# ---- network ---------------------------------------------------------------
def fetch_kev() -> Set[str]:
    return parse_kev(_get_json(KEV_URL))


def fetch_epss(cves: Iterable[str], batch: int = 50) -> Dict[str, float]:
    cves = list(cves)
    out: Dict[str, float] = {}
    for i in range(0, len(cves), batch):
        chunk = ",".join(cves[i : i + batch])
        out.update(parse_epss(_get_json(EPSS_URL.format(cves=urllib.parse.quote(chunk, safe=",")))))
    return out


def fetch_cvss(cves: Iterable[str], api_key: Optional[str] = None) -> Dict[str, float]:
    """NVD rate limit: 5 req/30s without a key, 50 req/30s with one."""
    delay = 0.7 if api_key else 6.5
    headers = {"apiKey": api_key} if api_key else {}
    out: Dict[str, float] = {}
    for n, cve in enumerate(cves):
        if n:
            time.sleep(delay)
        try:
            score = parse_nvd_cvss(_get_json(NVD_URL.format(cve=cve), headers))
        except urllib.error.URLError:
            score = None
        if score is not None:
            out[cve] = score
    return out
