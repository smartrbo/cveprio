from cveprio.core import prioritize, risk_score, priority_label
from cveprio.sources import parse_epss, parse_kev, parse_nvd_cvss


def test_kev_is_always_critical():
    assert priority_label(risk_score(2.0, 0.0, True)) == "CRITICAL"


def test_high_cvss_but_unexploited_ranks_below_exploited_medium():
    unexploited = risk_score(9.8, 0.001, False)
    exploited = risk_score(6.5, 0.9, False)
    assert exploited > unexploited


def test_missing_data_is_safe():
    assert risk_score(None, None, False) == 0.0


def test_prioritize_sorts_descending():
    res = prioritize(["cve-1", "CVE-2"], {"CVE-1": 9.0, "CVE-2": 4.0}, {"CVE-2": 0.95}, set())
    assert [r.cve for r in res] == ["CVE-2", "CVE-1"]


def test_parsers():
    nvd = {"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}}]}
    assert parse_nvd_cvss(nvd) == 9.8
    assert parse_nvd_cvss({}) is None
    assert parse_epss({"data": [{"cve": "cve-1", "epss": "0.5"}]}) == {"CVE-1": 0.5}
    assert parse_kev({"vulnerabilities": [{"cveID": "CVE-9"}]}) == {"CVE-9"}
