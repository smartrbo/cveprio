from __future__ import annotations

import argparse
import json
import os
import sys

from . import sources
from .core import prioritize


def _read_ids(args) -> list:
    ids = list(args.cves)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            ids += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    return [i.upper() for i in ids]


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="cveprio", description="Rank CVEs by real-world risk.")
    p.add_argument("cves", nargs="*", help="CVE IDs, e.g. CVE-2021-44228")
    p.add_argument("-f", "--file", help="text file with one CVE ID per line")
    p.add_argument("--json", action="store_true", help="output JSON")
    p.add_argument("--nvd-api-key", default=os.environ.get("NVD_API_KEY"),
                   help="NVD API key (or set NVD_API_KEY) for faster lookups")
    args = p.parse_args(argv)

    ids = _read_ids(args)
    if not ids:
        p.error("provide at least one CVE ID or --file")

    try:
        kev = sources.fetch_kev()
        epss = sources.fetch_epss(ids)
        cvss = sources.fetch_cvss(ids, args.nvd_api_key)
    except Exception as exc:  # network problems
        print(f"error: could not fetch data ({exc})", file=sys.stderr)
        return 2

    results = prioritize(ids, cvss, epss, kev)
    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        print(f"{'CVE':<18}{'PRIORITY':<10}{'SCORE':>6}{'CVSS':>6}{'EPSS':>8}  KEV")
        for r in results:
            cv = "-" if r.cvss is None else f"{r.cvss:.1f}"
            ep = "-" if r.epss is None else f"{r.epss:.3f}"
            print(f"{r.cve:<18}{r.priority:<10}{r.score:>6.1f}{cv:>6}{ep:>8}  {'YES' if r.in_kev else 'no'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
