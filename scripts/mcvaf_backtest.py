"""Backtest of mCVAF level 1 ordering against later KEV additions.

The script freezes public facts at a snapshot date T0 and checks how well
several orderings of the CVEs known at T0 put the CVEs that CISA added to KEV
after T0 near the top. Facts at T0 are the EPSS scores of that day, KEV entries
added before T0 and Vulnrichment SSVC records with a timestamp before T0.

It uses only the Python standard library. Data are downloaded into DATA_DIR
with --download and are not part of the repository:

    python3 -I scripts/mcvaf_backtest.py --download DATA_DIR 2025-06-01
    python3 -I scripts/mcvaf_backtest.py DATA_DIR 2024-06-01 2025-06-01 2025-12-01

See docs/validation/mcvaf-level1-backtest.md for the method and results.
"""

import argparse
import csv
import gzip
import json
import lzma
import random
import urllib.request
from collections import Counter
from pathlib import Path

KEV_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
    "known_exploited_vulnerabilities.json"
)
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{date}.csv.gz"
NVD_URL = (
    "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/"
    "CVE-{year}.json.xz"
)
FIRST_YEAR = 2021
DEPTHS = (100, 500, 1000, 2500, 5000, 10000, 25000)
BANDS = (0, 0.001, 0.003, 0.01, 0.03, 0.05, 0.1, 0.3, 1.01)

# Fix priority table of the formal framework, section 4.4.
TABLE = {
    "Critical": (1, 1, 2, 3),
    "High": (1, 2, 3, 4),
    "Medium": (1, 3, 4, 5),
    "Low": (2, 4, 5, 5),
}
THREATS = ("Exploited", "Likely", "Possible", "Unlikely")
RATINGS = ("None", "Low", "Medium", "High", "Critical")

# Rule sets: the lower EPSS bound of Possible and whether SSVC Automatable yes
# or Exploitation poc raise Unlikely to Possible. Likely starts at EPSS 0.10 in both.
RULES = {
    "v0.4": {"possible_from": 0.01, "automatable_raises": True, "poc_raises": True},
    "v0.5 with PoC": {
        "possible_from": 0.05,
        "automatable_raises": False,
        "poc_raises": True,
    },
    "v0.5": {"possible_from": 0.05, "automatable_raises": False, "poc_raises": False},
}


def download(url, target):
    if target.exists():
        return
    print(f"downloading {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "mcvaf-backtest"})
    with urllib.request.urlopen(request, timeout=300) as response:
        target.write_bytes(response.read())


def fetch(data, dates):
    data.mkdir(parents=True, exist_ok=True)
    download(KEV_URL, data / "known_exploited_vulnerabilities.json")
    for date in dates:
        download(EPSS_URL.format(date=date), data / f"epss_scores-{date}.csv.gz")
    last = max(int(date[:4]) for date in dates)
    for year in range(FIRST_YEAR, last + 1):
        download(NVD_URL.format(year=year), data / f"CVE-{year}.json.xz")


def load_epss(path):
    with gzip.open(path, "rt") as handle:
        header = handle.readline().strip()
        scores = {row["cve"]: float(row["epss"]) for row in csv.DictReader(handle)}
    return header, scores


def base_score(metrics):
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            entries = sorted(entries, key=lambda entry: entry.get("type") != "Primary")
            return float(entries[0]["cvssData"]["baseScore"])
    return None


def ssvc_before(metrics, t0):
    """Automatable and Exploitation from the first SSVC record dated before T0."""
    for record in metrics.get("ssvcV203") or []:
        data = record["ssvcData"]
        if data.get("timestamp", "9999")[:10] >= t0:
            continue
        options = {k: v for option in data["options"] for k, v in option.items()}
        return options.get("automatable"), options.get("exploitation")
    return None, None


def load_population(data, t0, kev_added, epss):
    findings = []
    for path in sorted(data.glob("CVE-*.json.xz")):
        if int(path.name[4:8]) > int(t0[:4]):
            continue
        for item in json.load(lzma.open(path))["cve_items"]:
            if item["published"][:10] >= t0 or item.get("vulnStatus") == "Rejected":
                continue
            metrics = item.get("metrics", {})
            automatable, exploitation = ssvc_before(metrics, t0)
            added = kev_added.get(item["id"])
            findings.append(
                {
                    "id": item["id"],
                    "cvss": base_score(metrics),
                    "epss": epss.get(item["id"]),
                    "automatable": automatable,
                    "exploitation": exploitation,
                    "kev_before": added is not None and added < t0,
                    "kev_after": added is not None and added >= t0,
                }
            )
    return findings


def rating(score):
    if score is None:
        return "High"  # unrated is treated as High
    if score == 0:
        return "None"
    if score < 4:
        return "Low"
    if score < 7:
        return "Medium"
    return "High" if score < 9 else "Critical"


def threat(finding, rules):
    if finding["kev_before"] or finding["exploitation"] == "active":
        return "Exploited"
    epss = finding["epss"]
    if epss is None:
        return "Possible"
    if epss >= 0.10:
        return "Likely"
    if epss >= rules["possible_from"]:
        return "Possible"
    if rules["poc_raises"] and finding["exploitation"] == "poc":
        return "Possible"
    if rules["automatable_raises"] and finding["automatable"] == "yes":
        return "Possible"
    return "Unlikely"


def priority(finding, rules):
    severity = rating(finding["cvss"])
    if severity == "None":
        return 5
    return TABLE[severity][THREATS.index(threat(finding, rules))]


def recall_row(name, ranked, positives):
    hits = [finding["kev_after"] for finding in ranked]
    cells = "".join(f"{sum(hits[:depth]) / positives:8.1%}" for depth in DEPTHS)
    print(f"  {name:44}{cells}")


def report(data, t0, kev_added, seed):
    header, epss = load_epss(data / f"epss_scores-{t0}.csv.gz")
    findings = load_population(data, t0, kev_added, epss)
    rng = random.Random(seed)
    for finding in findings:
        finding["tie"] = rng.random()
    population = [finding for finding in findings if not finding["kev_before"]]
    positives = sum(finding["kev_after"] for finding in population)
    known = len(findings) - len(population)
    print(f"\n## T0 {t0} ({header.lstrip('#')})")
    print(
        f"CVEs published {FIRST_YEAR} to T0: {len(findings)}; in KEV before T0: {known}; "
        f"evaluated: {len(population)}; added to KEV after T0: {positives}"
    )

    def epss_or(finding, default):
        return finding["epss"] if finding["epss"] is not None else default

    def cvss_or_unrated(finding):
        return finding["cvss"] if finding["cvss"] is not None else 7.5

    orders = {
        "CVSS score": lambda f: (-cvss_or_unrated(f), f["tie"]),
        "CVSS rating, random within": lambda f: (
            -RATINGS.index(rating(f["cvss"])),
            f["tie"],
        ),
        "EPSS": lambda f: (-epss_or(f, 0.0), f["tie"]),
    }
    for name, rules in RULES.items():
        missing = rules["possible_from"]
        orders[f"mCVAF {name} class, random within"] = lambda f, r=rules: (
            priority(f, r),
            f["tie"],
        )
        orders[f"mCVAF {name} full order (DEC-04)"] = lambda f, r=rules, m=missing: (
            priority(f, r),
            -epss_or(f, m),
            f["exploitation"] != "poc",
            f["automatable"] != "yes",
            -cvss_or_unrated(f),
            f["tie"],
        )
    print("\nShare of later-KEV CVEs in the top k (recall):")
    print(f"  {'ordering':44}" + "".join(f"{depth:>8}" for depth in DEPTHS))
    for name, key in orders.items():
        recall_row(name, sorted(population, key=key), positives)

    for name, rules in RULES.items():
        print(f"\nmCVAF {name} priority classes:")
        sizes = Counter(priority(f, rules) for f in population)
        hits = Counter(priority(f, rules) for f in population if f["kev_after"])
        for level in sorted(sizes):
            share = sizes[level] / len(population)
            rate = hits[level] / sizes[level]
            print(
                f"  P{level}: {sizes[level]:7d} ({share:5.1%}), later KEV {hits[level]:3d} "
                f"({hits[level] / positives:5.1%} of all), rate {rate:.3%}"
            )
        sizes = Counter(threat(f, rules) for f in population)
        hits = Counter(threat(f, rules) for f in population if f["kev_after"])
        cells = ", ".join(f"{t} {hits[t]}/{sizes[t]}" for t in THREATS)
        print(f"  threat classes (later KEV / CVEs): {cells}")

    print("\nCVSS rating classes:")
    sizes = Counter(rating(f["cvss"]) for f in population)
    hits = Counter(rating(f["cvss"]) for f in population if f["kev_after"])
    for name in reversed(RATINGS):
        if sizes[name]:
            print(
                f"  {name:8}: {sizes[name]:7d}, later KEV {hits[name]:3d}, "
                f"rate {hits[name] / sizes[name]:.3%}"
            )

    print("\nLater-KEV rate by EPSS band at T0:")
    for low, high in zip(BANDS, BANDS[1:]):
        band = [
            f for f in population if f["epss"] is not None and low <= f["epss"] < high
        ]
        hit = sum(f["kev_after"] for f in band)
        print(
            f"  [{low}, {high}): {len(band):7d} CVEs, {hit:3d} later KEV, rate {hit / max(len(band), 1):.3%}"
        )

    added = [cve for cve, date in kev_added.items() if date >= t0]
    recent = sum(int(cve.split("-")[1]) >= int(t0[:4]) for cve in added)
    print(
        f"\nKEV additions since T0: {len(added)}; CVE year {t0[:4]} or later: {recent} "
        f"({recent / max(len(added), 1):.0%}); from the evaluated backlog: {positives}"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("data", type=Path, help="directory for the downloaded data")
    parser.add_argument("dates", nargs="+", help="snapshot dates T0, YYYY-MM-DD")
    parser.add_argument(
        "--download", action="store_true", help="fetch missing data first"
    )
    parser.add_argument(
        "--seed", type=int, default=1, help="seed for random tie-breaking"
    )
    args = parser.parse_args()
    if args.download:
        fetch(args.data, args.dates)
    catalog = json.load(open(args.data / "known_exploited_vulnerabilities.json"))
    print(
        f"KEV catalog {catalog.get('catalogVersion')}, {catalog.get('count')} entries"
    )
    kev_added = {
        entry["cveID"]: entry["dateAdded"] for entry in catalog["vulnerabilities"]
    }
    for date in args.dates:
        report(args.data, date, kev_added, args.seed)


if __name__ == "__main__":
    main()
