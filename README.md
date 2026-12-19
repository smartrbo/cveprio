# cveprio

**Which CVEs should you fix first?** `cveprio` ranks CVEs by real-world risk instead of CVSS alone,
combining three free data sources:

| Signal | Source | Meaning |
|---|---|---|
| CVSS | NVD | How severe the bug is in theory |
| EPSS | FIRST.org | Probability it will be exploited in the next 30 days |
| KEV | CISA | Confirmed exploited in the wild |

## Install
```bash
pip install -e .
```

## Usage
```bash
![CI](https://github.com/smartrbo/cveprio/actions/workflows/ci.yml/badge.svg)
cveprio -f cves.txt --json
```

## How the score works
`score = 100 * (0.35*CVSS/10 + 0.45*EPSS + 0.20*in_KEV)`; anything in KEV is floored at 80 (CRITICAL).
Tiers: CRITICAL >= 80, HIGH >= 50, MEDIUM >= 25, LOW below. Weights live in `core.py` and are meant to be debated; open an issue.

## Roadmap / good first issues
- [ ] Read CVEs from `pip-audit` / `npm audit` JSON output
- [ ] Cache API responses on disk
- [ ] CSV and Markdown output
- [ ] Configurable weights via CLI flags
- [ ] Use EPSS percentile as well as probability

## Development
```bash
pip install -e ".[dev]" && pytest
```
Licensed under MIT.
# cveprio
