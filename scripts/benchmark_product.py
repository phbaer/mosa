"""Measure a product build and concurrent searches on synthetic, assessed findings."""

import argparse
import json
import os
import platform
import resource
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mosa.grouped_vuln_services import summarize_grouped_vulnerabilities
from mosa.logic import BOMAnalysisCache, group_vulnerabilities
from mosa.task_group_query_services import (
    build_task_group_query_index,
    query_task_groups,
)
from scripts.benchmark_assessment_store import STATES, synthetic_text
from scripts.benchmark_group_queries import _percentile, _query_options


def version_data(version, count, ids, groups, text_size):
    project = f"project-{version}"
    components = [
        {"name": f"lib{i}", "version": "1.0", "uuid": f"{project}-{i}",
         "purl": f"pkg:npm/lib{i}@1.0", "bom-ref": f"r{i}"}
        for i in range(count)
    ]
    edges = [{"ref": "root", "dependsOn": [c["bom-ref"] for c in components[:5]]}]
    for i, component in enumerate(components):
        children = components[5 * (i + 1):5 * (i + 2)]
        edges.append({"ref": component["bom-ref"], "dependsOn": [c["bom-ref"] for c in children]})
    bom = {"metadata": {"component": {"name": "Sample", "bom-ref": "root"}},
           "components": components, "dependencies": edges}
    findings = []
    for i, number in enumerate(ids):
        vuln = number % groups
        findings.append({
            "component": dict(components[(i % groups + i // groups) % count]),
            "vulnerability": {"vulnId": f"CVE-2025-{vuln:06}", "uuid": f"vuln{vuln}",
                              "severity": "HIGH", "title": f"Issue search-bucket-{vuln % 32}"},
            "analysis": {"analysisDetails": synthetic_text(number, text_size),
                         "analysisState": STATES[number % len(STATES)]},
        })
    return {"version": {"name": "Sample", "version": str(version), "uuid": project},
            "vulnerabilities": findings}, bom


def peak_mib():
    scale = 1024**2 if sys.platform == "darwin" else 1024
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / scale, 1)


def measure(args):
    def share(total, version):
        return total // args.versions + (version < total % args.versions)

    report = {"python": platform.python_version(), "gil_enabled": sys._is_gil_enabled(),
              **vars(args), "baseline_mib": peak_mib()}
    data, boms = [], {}
    start = 0
    for v in range(args.versions):
        end = start + share(args.findings, v)
        if end - start > share(args.components, v) * args.groups:
            raise ValueError("Too many findings per version for unique pairs")
        row, bom = version_data(v, share(args.components, v), range(start, end),
                                args.groups, args.text_size)
        data.append(row)
        boms[row["version"]["uuid"]] = bom
        start = end
    report["input_mib"] = peak_mib()
    started = time.perf_counter()
    cache = {key: BOMAnalysisCache(bom, {}, "Sample") for key, bom in boms.items()}
    prepared = time.perf_counter()
    groups = group_vulnerabilities(data, processed_boms=cache, include_dependency_paths=False,
                                   defer_compliance=True)
    grouped = time.perf_counter()
    summaries = summarize_grouped_vulnerabilities(groups, {}, refresh_restore=False)
    summarized = time.perf_counter()
    index = build_task_group_query_index(summaries)
    built = time.perf_counter()
    actual = sum(len(v["components"]) for group in groups for v in group["affected_versions"])
    if len(groups) != args.groups or actual != args.findings:
        raise RuntimeError("The build lost findings or groups")

    def search(i):
        options = _query_options(query_number=i, buckets=min(args.groups, 32),
                                 include_counts=True, context_prefix="product")
        then = time.perf_counter()
        if not query_task_groups(index, **options)["items"]:
            raise RuntimeError("Empty result for a known term")
        return (time.perf_counter() - then) * 1000

    with ThreadPoolExecutor(args.users) as pool:
        timings = list(pool.map(search, range(args.rounds * args.users)))
    # Isolate the search work after replacing a single group. The Docker
    # workload measures the save, event delivery and HTTP request separately.
    updated = summaries.copy()
    updated[0] = {**updated[0], "title": "Synthetic replacement"}
    rebuild_start = time.perf_counter()
    rebuilt = build_task_group_query_index(updated, previous_rows=index["rows"])
    rebuild_ms = (time.perf_counter() - rebuild_start) * 1000
    if rebuilt["rows"][0]["group"] is not updated[0] or rebuilt["counts"] != index["counts"]:
        raise RuntimeError("Incorrect index after replacement")
    report.update(bom_s=prepared-started, group_s=grouped-prepared, summary_s=summarized-grouped,
                  index_s=built-summarized, build_s=built-started, peak_mib=peak_mib(),
                  search_p95_ms=_percentile(timings, 0.95), reindex_ms=rebuild_ms)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name, default in [("versions", 30), ("components", 3000), ("findings", 5000),
                          ("groups", 5000), ("text-size", 2000), ("users", 1), ("rounds", 4)]:
        parser.add_argument("--" + name, type=int, default=default)
    args = parser.parse_args()
    if min(vars(args).values()) < 1 or args.components < args.versions or args.groups > args.findings:
        parser.error("Use positive counts, at least one component per version and one finding per group")
    if args.findings > args.components * args.groups:
        parser.error("More findings than component and vulnerability pairs")
    with tempfile.TemporaryDirectory(prefix="mosa-product-") as directory:
        mapping = Path(directory) / "mapping.json"
        mapping.write_text("{}")
        os.environ["TEAM_MAPPING_PATH"] = str(mapping)
        os.environ["MOSA_SSVC_CACHE_PATH"] = str(Path(directory) / "sources.sqlite3")
        os.environ["MOSA_FLAG_SELF_APPROVED_ASSESSMENTS"] = "true"
        os.environ["MOSA_NON_COMPLIANT_LIFECYCLE"] = "incomplete"
        print(json.dumps(measure(args), indent=2))
