"""Synthetic workload bundles for the mock Dependency-Track service.

A bundle is a directory with a ``workload.json`` manifest. The manifest sets the
size and shape of each project; the mock expands it into projects, components,
dependency graphs (depth, cycles, orphans), vulnerabilities, findings and
analysis states. Expansion is deterministic for a given manifest, so the same
bundle always serves the same data.

Analysis changes made while the mock runs are not written into the bundle's
manifest. They go to ``runtime-analysis.json`` inside the bundle directory, and
the mock's reset endpoint deletes that file.

Activate a bundle with the ``MOSA_MOCK_DT_WORKLOAD`` environment variable. To
print how a bundle expands, run:

    uv run python test_setup/mock_workload.py summarize test_setup/workloads/heavy
"""

from __future__ import annotations

import argparse
import gzip
import json
import logging
import os
import random
import re
import sqlite3
import time
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
ENV_VAR = "MOSA_MOCK_DT_WORKLOAD"
MANIFEST_NAME = "workload.json"
RUNTIME_ANALYSIS_NAME = "runtime-analysis.json"
DAY_MS = 86_400_000
DEFAULT_ANCHOR = "2026-01-01T00:00:00Z"
_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://mosa.invalid/mock-dt-workload")

log = logging.getLogger("mosa.mock_dt.workload")
if not log.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [mock-dt] %(message)s"))
    log.addHandler(_handler)
    log.setLevel(logging.INFO)
    log.propagate = False

ANALYSIS_STATES = (
    "NOT_SET",
    "IN_TRIAGE",
    "EXPLOITABLE",
    "FALSE_POSITIVE",
    "NOT_AFFECTED",
    "RESOLVED",
)
JUSTIFICATIONS = (
    "CODE_NOT_PRESENT",
    "CODE_NOT_REACHABLE",
    "REQUIRES_CONFIGURATION",
    "REQUIRES_DEPENDENCY",
    "REQUIRES_ENVIRONMENT",
    "PROTECTED_BY_COMPILER",
    "PROTECTED_AT_RUNTIME",
    "PROTECTED_AT_PERIMETER",
    "PROTECTED_BY_MITIGATING_CONTROL",
)
RESPONSES = ("CAN_NOT_FIX", "WILL_NOT_FIX", "UPDATE", "ROLLBACK", "WORKAROUND_AVAILABLE")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNASSIGNED")
SOURCES = ("NVD", "GITHUB", "OSV")
ECOSYSTEMS = ("maven", "npm", "pypi", "golang", "nuget", "cargo", "generic")
COMPONENT_TYPES = ("library", "framework", "application", "container", "file")
CVSS_VECTORS = (
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:N",
    "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:L/A:L",
)
CWES = (
    (20, "Improper Input Validation"),
    (79, "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"),
    (400, "Uncontrolled Resource Consumption"),
    (502, "Deserialization of Untrusted Data"),
)
_WORDS = (
    "input", "buffer", "parser", "token", "session", "header", "archive", "codec",
    "schema", "sandbox", "resolver", "cache", "thread", "socket", "template", "plugin",
    "fallback", "upgrade", "release", "monitor", "reviewed", "pending", "vendor", "patch",
)

_PROJECT_DEFAULTS: dict[str, Any] = {
    "uuid": None,
    "classifier": "APPLICATION",
    "components": 0,
    "direct_dependencies": 1,
    "max_depth": 1,
    "branching": 1,
    "cycles": 0,
    "orphan_ratio": 0.0,
    "purl_ratio": 0.9,
    "findings": 0,
    "analysis_states": {state: 1 for state in ANALYSIS_STATES},
    "suppressed_ratio": 0.1,
    "detail_ratio": 0.3,
    "detail_size": 160,
    "comment_ratio": 0.1,
    "attribution_ages_days": [7, 35, 400],
}
_CATALOGUE_DEFAULTS: dict[str, Any] = {
    "count": 0,
    "sources": {source: 1 for source in SOURCES},
    "severities": {severity: 1 for severity in SEVERITIES},
    "cvss_v3_ratio": 0.8,
    "description_ratio": 0.8,
    "recommendation_ratio": 0.5,
    "published_ratio": 0.95,
    "published_from": "2015-01-01",
    "published_to": "2026-06-30",
}
_MINIMUMS = {"branching": 1, "max_depth": 1}
_WEIGHTED_NAMES = {
    "sources": SOURCES,
    "severities": SEVERITIES,
    "analysis_states": ANALYSIS_STATES,
}


class WorkloadError(ValueError):
    """A workload bundle that cannot be loaded or expanded."""


@dataclass(frozen=True)
class ProjectStats:
    components: int
    findings: int
    max_depth: int
    cycles: int
    orphans: int


@dataclass
class Workload:
    directory: Path
    name: str
    projects: list[dict[str, str]]
    vulnerabilities: dict[str, dict[str, Any]]
    stats: dict[str, ProjectStats]
    _findings: dict[str, list[dict[str, Any]]] = field(repr=False)
    _analysis: dict[str, dict[str, Any]] = field(repr=False)
    _boms: dict[str, dict[str, Any]] = field(repr=False)

    @property
    def project_uuids(self) -> frozenset[str]:
        return frozenset(project["uuid"] for project in self.projects)

    @property
    def runtime_analysis_path(self) -> Path:
        return self.directory / RUNTIME_ANALYSIS_NAME

    def findings(self, project_uuid: str) -> list[dict[str, Any]]:
        """Findings with their generated default analysis; never mutate the result."""
        return self._findings[project_uuid]

    def analysis_default(self, key: str) -> dict[str, Any] | None:
        """Generated analysis for a finding matrix key; never mutate the result."""
        return self._analysis.get(key)

    def bom(self, project_uuid: str) -> dict[str, Any]:
        return self._boms[project_uuid]


def load_workload(directory: str | os.PathLike[str]) -> Workload:
    root = Path(directory).expanduser().resolve()
    manifest_path = root / MANIFEST_NAME
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise WorkloadError(f"no {MANIFEST_NAME} in {root}") from error
    except json.JSONDecodeError as error:
        raise WorkloadError(f"{manifest_path} is not valid JSON: {error}") from error
    return build_workload(root, manifest)


def workload_from_environment(environ: dict[str, str] | None = None) -> Workload | None:
    value = (os.environ if environ is None else environ).get(ENV_VAR, "").strip()
    return load_workload(value) if value else None


def build_workload(root: Path, manifest: Any) -> Workload:
    if not isinstance(manifest, dict):
        raise WorkloadError("the manifest must be a JSON object")
    if manifest.get("schema") != SCHEMA_VERSION:
        raise WorkloadError(f"the manifest schema must be {SCHEMA_VERSION}")
    name = _text_field(manifest, "name", "manifest")
    seed = _checked("manifest.seed", "seed", manifest.get("seed", 1), 0)
    anchor_ms = _anchor_ms(manifest.get("anchor", DEFAULT_ANCHOR))
    catalogue = _settings(manifest.get("vulnerabilities", {}), _CATALOGUE_DEFAULTS, "vulnerabilities")
    started = time.perf_counter()
    log.info("loading workload %r from %s (seed %d, %d vulnerabilities)", name, root, seed, catalogue["count"])
    vulnerabilities = _generate_vulnerabilities(name, seed, catalogue, load_vulnerability_pools())
    log.info("catalogue ready in %.2f s", time.perf_counter() - started)
    vulnerability_list = list(vulnerabilities.values())

    project_specs = manifest.get("projects")
    if not isinstance(project_specs, list) or not project_specs:
        raise WorkloadError("projects must be a non-empty list")

    projects: list[dict[str, str]] = []
    findings: dict[str, list[dict[str, Any]]] = {}
    analysis: dict[str, dict[str, Any]] = {}
    boms: dict[str, dict[str, Any]] = {}
    stats: dict[str, ProjectStats] = {}
    for index, spec in enumerate(project_specs):
        project_started = time.perf_counter()
        where = f"projects[{index}]"
        if not isinstance(spec, dict):
            raise WorkloadError(f"{where} must be a JSON object")
        project_name = _text_field(spec, "name", where)
        version = _text_field(spec, "version", where)
        cfg = _settings(
            {key: value for key, value in spec.items() if key not in ("name", "version")},
            _PROJECT_DEFAULTS,
            where,
        )
        project_uuid = cfg["uuid"] or str(_uuid(name, "project", str(index), project_name, version))
        if cfg["findings"] and (cfg["components"] == 0 or catalogue["count"] == 0):
            raise WorkloadError(f"{where} has findings but no components or vulnerabilities")
        if cfg["findings"] * 2 > cfg["components"] * catalogue["count"]:
            raise WorkloadError(
                f"{where} asks for more than half of its component x vulnerability pairs; "
                "add vulnerabilities or reduce findings"
            )

        project = {
            "name": project_name,
            "version": version,
            "uuid": project_uuid,
            "classifier": cfg["classifier"],
        }
        rng = random.Random(f"{seed}:{project_uuid}")
        components, depends_on, graph = _generate_graph(cfg, project_uuid, project_name, rng)
        project_findings, project_analysis = _generate_findings(
            cfg, project_uuid, components, vulnerability_list, rng, anchor_ms
        )
        projects.append(project)
        findings[project_uuid] = project_findings
        analysis.update(project_analysis)
        boms[project_uuid] = _bom(project, components, depends_on)
        stats[project_uuid] = ProjectStats(
            components=len(components),
            findings=len(project_findings),
            max_depth=graph["max_depth"],
            cycles=graph["cycles"],
            orphans=graph["orphans"],
        )
        log.info(
            "project %s %s: %d components (%d orphans, depth %d, %d cycles), %d findings, in %.2f s",
            project_name, version, len(components), graph["orphans"], graph["max_depth"],
            graph["cycles"], len(project_findings), time.perf_counter() - project_started,
        )

    log.info(
        "workload %r ready: %d projects, %d findings, %d vulnerabilities, in %.2f s",
        name, len(projects), sum(len(f) for f in findings.values()), len(vulnerabilities),
        time.perf_counter() - started,
    )
    return Workload(
        directory=root,
        name=name,
        projects=projects,
        vulnerabilities=vulnerabilities,
        stats=stats,
        _findings=findings,
        _analysis=analysis,
        _boms=boms,
    )


def summarize(workload: Workload) -> dict[str, Any]:
    """Report what the expanded bundle contains, so coverage can be checked."""
    analysis = list(workload._analysis.values())
    vulnerabilities = list(workload.vulnerabilities.values())
    return {
        "name": workload.name,
        "projects": [
            {**project, **asdict(workload.stats[project["uuid"]])}
            for project in workload.projects
        ],
        "vulnerabilities": {
            "count": len(vulnerabilities),
            "sources": dict(Counter(v["source"] for v in vulnerabilities)),
            "severities": dict(Counter(v["severity"] for v in vulnerabilities)),
            "with_cvss_v3": sum("cvssV3BaseScore" in v for v in vulnerabilities),
            "with_description": sum("description" in v for v in vulnerabilities),
            "with_cwes": sum("cwes" in v for v in vulnerabilities),
        },
        "findings": {
            "total": len(analysis),
            "analysis_states": dict(Counter(a["analysisState"] for a in analysis)),
            "suppressed": sum(a["isSuppressed"] for a in analysis),
            "with_justification": sum("analysisJustification" in a for a in analysis),
            "with_response": sum("analysisResponse" in a for a in analysis),
            "with_details": sum("analysisDetails" in a for a in analysis),
            "with_comments": sum("analysisComments" in a for a in analysis),
        },
    }


# --- Vulnerabilities -------------------------------------------------------


CVE_POOL = Path(__file__).with_name("cve_pool.txt")
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}\Z")


def load_cve_pool(path: Path = CVE_POOL) -> list[str]:
    """Real CVE identifiers for NVD entries: unique, well formed, and in a fixed order."""
    try:
        ids = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    except OSError as error:
        raise WorkloadError(f"cannot read the CVE pool {path}: {error}") from error
    if len(set(ids)) != len(ids) or not all(CVE_ID.fullmatch(cve) for cve in ids):
        raise WorkloadError(f"the CVE pool {path} must hold unique CVE identifiers, one per line")
    return ids


ADVISORY_POOL = Path(__file__).with_name("advisory_pool.txt")
GHSA_ID = re.compile(r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}\Z")
OSV_ID = re.compile(r"(?!GHSA-|MAL-|CVE-|EUVD-)[A-Z][A-Z0-9]*-[A-Za-z0-9._-]+\Z")
POOL_SEED = 20261213


def load_vulnerability_pools(
    cve_path: Path = CVE_POOL, advisory_path: Path = ADVISORY_POOL
) -> dict[str, list[str]]:
    """Real identifiers per source: CVEs for NVD, GHSA ids for GITHUB, OSV ids for OSV."""
    pools = {"NVD": load_cve_pool(cve_path)}
    try:
        ids = [line.strip() for line in advisory_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    except OSError as error:
        raise WorkloadError(f"cannot read the advisory pool {advisory_path}: {error}") from error
    if len(set(ids)) != len(ids):
        raise WorkloadError(f"the advisory pool {advisory_path} must hold unique identifiers")
    pools["GITHUB"] = [advisory for advisory in ids if GHSA_ID.fullmatch(advisory)]
    pools["OSV"] = [advisory for advisory in ids if not GHSA_ID.fullmatch(advisory) and OSV_ID.fullmatch(advisory)]
    return pools


def build_advisory_pool(index: Path, count: int) -> list[str]:
    """Sample of GHSA and OSV identifiers from the local advisory index, up to count of each kind.

    Only osv:* records are used; withdrawn and malware (MAL-) records are left out. The sample is seeded, so
    rebuilding from the same index gives the same file.
    """
    uri = f"file:{index}?mode=ro"
    try:
        with sqlite3.connect(uri, uri=True) as db:
            rows = db.execute(
                "SELECT DISTINCT advisory_id FROM advisories WHERE source LIKE 'osv:%' "
                "AND withdrawn IS NULL ORDER BY advisory_id"
            ).fetchall()
    except sqlite3.Error as error:
        raise WorkloadError(f"cannot read the advisory index {index}: {error}") from error
    ids = [row[0] for row in rows]
    ghsa = [advisory for advisory in ids if GHSA_ID.fullmatch(advisory)]
    osv = [advisory for advisory in ids if not GHSA_ID.fullmatch(advisory) and OSV_ID.fullmatch(advisory)]
    rng = random.Random(POOL_SEED)
    return sorted(rng.sample(ghsa, min(count, len(ghsa)))) + sorted(rng.sample(osv, min(count, len(osv))))


def build_cve_pool(epss_gz: Path, kev_json: Path, count: int) -> list[str]:
    """KEV-listed CVEs first, then the highest EPSS scores among the rest, up to count."""
    catalogue = json.loads(kev_json.read_text(encoding="utf-8"))
    kev = sorted({entry["cveID"] for entry in catalogue["vulnerabilities"]})
    kev_set = set(kev)
    scores: dict[str, float] = {}
    with gzip.open(epss_gz, "rt", encoding="utf-8") as lines:
        for line in lines:
            if line.startswith("CVE-"):
                cve, epss, _ = line.split(",", 2)
                scores[cve] = float(epss)
    rest = sorted((cve for cve in scores if cve not in kev_set), key=lambda cve: (-scores[cve], cve))
    return (kev + rest)[:count]


def _generate_vulnerabilities(
    name: str, seed: int, cfg: dict[str, Any], pools: dict[str, list[str]]
) -> dict[str, dict[str, Any]]:
    rng = random.Random(f"{seed}:vulnerabilities")
    sources = [_weighted(rng, cfg["sources"]) for _ in range(cfg["count"])]
    # Every entry carries a real identifier from its source's pool, so KEV, EPSS
    # and the advisory sources apply to it as they would in production.
    picked: dict[int, str] = {}
    for source in SOURCES:
        indices = [index for index, value in enumerate(sources) if value == source]
        if not indices:
            continue
        pool = pools.get(source, [])
        if len(indices) > len(pool):
            raise WorkloadError(
                f"the {source} pool has {len(pool)} identifiers but the catalogue needs {len(indices)} {source} entries; "
                f"lower the {source} share or rebuild the pool"
            )
        picked.update(zip(indices, random.Random(f"{seed}:{source}-pool").sample(pool, len(indices))))
    first = date.fromisoformat(cfg["published_from"])
    span = (date.fromisoformat(cfg["published_to"]) - first).days
    vulnerabilities: dict[str, dict[str, Any]] = {}
    for index in range(cfg["count"]):
        source = sources[index]
        published = first + timedelta(days=rng.randint(0, span))
        vulnerability: dict[str, Any] = {
            "uuid": str(_uuid(name, "vulnerability", str(index))),
            "vulnId": picked[index],
            "source": source,
            "severity": _weighted(rng, cfg["severities"]),
        }
        if rng.random() < cfg["published_ratio"]:
            vulnerability["published"] = f"{published.isoformat()}T00:00:00Z"
        if rng.random() < cfg["cvss_v3_ratio"]:
            vulnerability["cvssV3BaseScore"] = round(rng.uniform(0.0, 10.0), 1)
            vulnerability["cvssV3Vector"] = rng.choice(CVSS_VECTORS)
        if rng.random() < cfg["description_ratio"]:
            vulnerability["description"] = _text(rng, 240)
        if rng.random() < cfg["recommendation_ratio"]:
            vulnerability["recommendation"] = _text(rng, 120)
        cwe_count = rng.randint(0, 2)
        if cwe_count:
            vulnerability["cwes"] = [
                {"cweId": cwe_id, "name": cwe_name}
                for cwe_id, cwe_name in rng.sample(CWES, cwe_count)
            ]
        vulnerabilities[vulnerability["uuid"]] = vulnerability
    return vulnerabilities


# --- Components and dependency graph ---------------------------------------


def _generate_components(cfg: dict[str, Any], project_uuid: str, rng: random.Random) -> list[dict[str, Any]]:
    components = []
    for index in range(cfg["components"]):
        pair = index // 2  # Pairs share a name and differ in version.
        ecosystem = ECOSYSTEMS[pair % len(ECOSYSTEMS)]
        component_name = f"{ecosystem}-lib-{pair:06d}"
        version = f"{1 + index % 2}.{pair % 17}.{pair % 9}"
        component: dict[str, Any] = {
            "uuid": str(_uuid(project_uuid, "component", str(index))),
            "name": component_name,
            "version": version,
            "type": COMPONENT_TYPES[pair % len(COMPONENT_TYPES)],
        }
        if ecosystem != "generic" and rng.random() < cfg["purl_ratio"]:
            component["purl"] = f"pkg:{ecosystem}/{component_name}@{version}"
        components.append(component)
    return components


def _generate_graph(
    cfg: dict[str, Any], project_uuid: str, project_name: str, rng: random.Random
) -> tuple[list[dict[str, Any]], dict[str, list[str]], dict[str, int]]:
    components = _generate_components(cfg, project_uuid, rng)
    count = len(components)
    direct = min(cfg["direct_dependencies"], count)
    if count and direct == 0:
        raise WorkloadError(f"{project_name}: components need at least one direct dependency")

    depths = [0] * count
    dependents: list[list[int]] = [[] for _ in range(count)]
    layers: dict[int, list[int]] = {1: list(range(direct))}
    for index in range(direct):
        depths[index] = 1

    # Components with no dependent are orphans: listed, but unreachable from the root.
    sampled: list[tuple[int, int]] = []
    orphan = [False] * count
    for index in range(direct, count):
        if cfg["max_depth"] >= 2 and rng.random() >= cfg["orphan_ratio"]:
            sampled.append((rng.randint(2, cfg["max_depth"]), index))
        else:
            orphan[index] = True
    sampled.sort()  # Shallow first, so each layer exists before the next one is filled.
    for wanted, index in sampled:
        layer = wanted - 1
        while not layers.get(layer):
            layer -= 1  # Layer 1 is never empty when count > 0.
        pool = layers[layer]
        dependents[index] = rng.sample(pool, min(len(pool), rng.randint(1, cfg["branching"])))
        depths[index] = layer + 1
        layers.setdefault(layer + 1, []).append(index)

    # A back edge from a deep component to one of its ancestors closes a cycle.
    deep = [index for index in range(count) if depths[index] >= 2]
    back_edges: list[tuple[int, int]] = []
    for _ in range(cfg["cycles"] if deep else 0):
        node = rng.choice(deep)
        ancestor = node
        for _ in range(rng.randint(1, depths[node] - 1)):
            ancestor = rng.choice(dependents[ancestor])
        back_edges.append((node, ancestor))

    root = project_uuid
    uuids = [component["uuid"] for component in components]
    depends_on: dict[str, list[str]] = {root: [uuids[index] for index in range(direct)]}
    for uuid_ in uuids:
        depends_on[uuid_] = []
    for index in range(count):
        for dependent in dependents[index]:
            depends_on[uuids[dependent]].append(uuids[index])
    for node, ancestor in back_edges:
        depends_on[uuids[node]].append(uuids[ancestor])
    depends_on = {key: list(dict.fromkeys(value)) for key, value in depends_on.items()}

    graph = {
        "max_depth": max(depths, default=0),
        "cycles": len(back_edges),
        "orphans": sum(orphan),
    }
    return components, depends_on, graph


def _bom(project: dict[str, str], components: list[dict[str, Any]], depends_on: dict[str, list[str]]) -> dict[str, Any]:
    root = project["uuid"]
    bom_components = []
    for component in components:
        entry = {
            "type": component["type"],
            "name": component["name"],
            "version": component["version"],
            "bom-ref": component["uuid"],
            "uuid": component["uuid"],
        }
        if "purl" in component:
            entry["purl"] = component["purl"]
        bom_components.append(entry)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "metadata": {
            "component": {
                "bom-ref": root,
                "name": project["name"],
                "version": project["version"],
                "type": "application",
                "uuid": root,
            }
        },
        "components": bom_components,
        "dependencies": [
            {"ref": ref, "dependsOn": depends_on.get(ref, [])}
            for ref in [root, *(component["uuid"] for component in components)]
        ],
    }


# --- Findings and analysis -------------------------------------------------


def _generate_findings(
    cfg: dict[str, Any],
    project_uuid: str,
    components: list[dict[str, Any]],
    vulnerabilities: list[dict[str, Any]],
    rng: random.Random,
    anchor_ms: int,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    analysis: dict[str, dict[str, Any]] = {}
    seen: set[tuple[int, int]] = set()
    while len(findings) < cfg["findings"]:
        component_index = rng.randrange(len(components))
        vulnerability_index = rng.randrange(len(vulnerabilities))
        if (component_index, vulnerability_index) in seen:
            continue
        seen.add((component_index, vulnerability_index))
        component = components[component_index]
        vulnerability = vulnerabilities[vulnerability_index]
        key = f"{project_uuid}:{component['uuid']}:{vulnerability['uuid']}"
        record = _analysis_record(cfg, rng, anchor_ms)
        attributed = anchor_ms - rng.choice(cfg["attribution_ages_days"]) * DAY_MS
        findings.append(
            {
                "component": {k: component[k] for k in ("uuid", "name", "version", "purl") if k in component},
                "vulnerability": vulnerability,
                "analysis": record,
                "matrix": key,
                "attribution": {"attributedOn": attributed},
            }
        )
        analysis[key] = record
    return findings, analysis


def _analysis_record(cfg: dict[str, Any], rng: random.Random, anchor_ms: int) -> dict[str, Any]:
    state = _weighted(rng, cfg["analysis_states"])
    record: dict[str, Any] = {
        "analysisState": state,
        "isSuppressed": rng.random() < cfg["suppressed_ratio"],
    }
    if state in ("FALSE_POSITIVE", "NOT_AFFECTED") and rng.random() < 0.8:
        record["analysisJustification"] = rng.choice(JUSTIFICATIONS)
    if state != "NOT_SET" and rng.random() < 0.5:
        record["analysisResponse"] = rng.choice(RESPONSES)
    if rng.random() < cfg["detail_ratio"]:
        record["analysisDetails"] = _text(rng, cfg["detail_size"])
    if rng.random() < cfg["comment_ratio"]:
        record["analysisComments"] = [
            {
                "comment": _text(rng, 80),
                "timestamp": anchor_ms - rng.randint(0, 90) * DAY_MS,
            }
            for _ in range(rng.randint(1, 3))
        ]
    return record


# --- Validation helpers ----------------------------------------------------


def _settings(raw: Any, defaults: dict[str, Any], where: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise WorkloadError(f"{where} must be a JSON object")
    unknown = sorted(set(raw) - set(defaults))
    if unknown:
        raise WorkloadError(f"{where} has unknown keys: {', '.join(unknown)}")
    values = {**defaults, **raw}
    return {key: _checked(f"{where}.{key}", key, value, defaults[key]) for key, value in values.items()}


def _checked(label: str, key: str, value: Any, default: Any) -> Any:
    if key.endswith("_ratio"):
        if not _is_number(value) or not 0 <= value <= 1:
            raise WorkloadError(f"{label} must be a number from 0 to 1")
        return float(value)
    if key in _WEIGHTED_NAMES:
        return _weights(label, value, _WEIGHTED_NAMES[key])
    if key == "attribution_ages_days":
        if not isinstance(value, list) or not value or not all(_is_int(v, 0) for v in value):
            raise WorkloadError(f"{label} must be a non-empty list of whole days")
        return list(value)
    if key == "uuid":
        if value is None:
            return None
        try:
            return str(uuid.UUID(str(value)))
        except ValueError as error:
            raise WorkloadError(f"{label} must be a UUID") from error
    if key == "classifier" or isinstance(default, str):
        if key in ("published_from", "published_to"):
            try:
                date.fromisoformat(value)
            except (TypeError, ValueError) as error:
                raise WorkloadError(f"{label} must be an ISO date") from error
            return value
        if not isinstance(value, str) or not value.strip():
            raise WorkloadError(f"{label} must be a non-empty string")
        return value
    if isinstance(default, int):
        if not _is_int(value, _MINIMUMS.get(key, 0)):
            raise WorkloadError(f"{label} must be a whole number of at least {_MINIMUMS.get(key, 0)}")
        return value
    raise WorkloadError(f"{label} is not a supported setting")


def _weights(label: str, value: Any, allowed: tuple[str, ...]) -> dict[str, int | float]:
    if not isinstance(value, dict) or not value:
        raise WorkloadError(f"{label} must map names to weights")
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        raise WorkloadError(f"{label} has unknown names: {', '.join(unknown)}")
    if not all(_is_number(weight) and weight >= 0 for weight in value.values()):
        raise WorkloadError(f"{label} weights must be non-negative numbers")
    if sum(value.values()) <= 0:
        raise WorkloadError(f"{label} needs at least one positive weight")
    return dict(value)


def _text_field(raw: dict[str, Any], key: str, where: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise WorkloadError(f"{where}.{key} must be a non-empty string")
    return value


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_int(value: Any, minimum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def _anchor_ms(value: Any) -> int:
    try:
        moment = datetime.fromisoformat(str(value))
    except ValueError as error:
        raise WorkloadError("anchor must be an ISO timestamp with a time zone") from error
    if moment.tzinfo is None:
        raise WorkloadError("anchor must be an ISO timestamp with a time zone")
    return int(moment.timestamp() * 1000)


def _weighted(rng: random.Random, weights: dict[str, Any]) -> str:
    names = list(weights)
    return rng.choices(names, weights=[weights[name] for name in names])[0]


def _text(rng: random.Random, size: int) -> str:
    # Keep this word-by-word loop exactly as it was: it draws from the same random
    # stream as the vulnerability catalogue, so changing it changes the sources and
    # IDs of every later vulnerability and breaks data already synced from a bundle.
    parts: list[str] = []
    length = 0
    while length < size:
        word = rng.choice(_WORDS)
        parts.append(word)
        length += len(word) + 1
    return " ".join(parts)[:size]


def _uuid(*parts: str) -> uuid.UUID:
    return uuid.uuid5(_NAMESPACE, "/".join(parts))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect mock Dependency-Track workload bundles.")
    commands = parser.add_subparsers(dest="command", required=True)
    summary = commands.add_parser("summarize", help="print what a bundle expands to, as JSON")
    summary.add_argument("directory", help="bundle directory containing workload.json")
    pool = commands.add_parser("cve-pool", help="rebuild test_setup/cve_pool.txt from the public feeds")
    pool.add_argument("--epss", type=Path, required=True, help="FIRST EPSS bulk file, epss_scores-current.csv.gz")
    pool.add_argument("--kev", type=Path, required=True, help="CISA KEV catalogue, known_exploited_vulnerabilities.json")
    pool.add_argument("--count", type=int, default=25000, help="identifiers to keep (default 25000)")
    pool.add_argument("--out", type=Path, default=CVE_POOL, help="output file (default test_setup/cve_pool.txt)")
    advisories = commands.add_parser("advisory-pool", help="rebuild test_setup/advisory_pool.txt from the local advisory index")
    advisories.add_argument("--index", type=Path, required=True, help="advisory index, e.g. data/dt_cache/advisory_index.sqlite3")
    advisories.add_argument("--count", type=int, default=12000, help="GHSA and OSV identifiers to keep, each (default 12000)")
    advisories.add_argument("--out", type=Path, default=ADVISORY_POOL, help="output file (default test_setup/advisory_pool.txt)")
    args = parser.parse_args(argv)
    if args.command == "advisory-pool":
        try:
            ids = build_advisory_pool(args.index, args.count)
        except WorkloadError as error:
            parser.exit(1, f"error: {error}\n")
        args.out.write_text("".join(f"{advisory}\n" for advisory in ids), encoding="utf-8")
        print(f"wrote {len(ids)} identifiers to {args.out}")
        return 0
    if args.command == "cve-pool":
        ids = build_cve_pool(args.epss, args.kev, args.count)
        args.out.write_text("".join(f"{cve}\n" for cve in ids), encoding="utf-8")
        print(f"wrote {len(ids)} identifiers to {args.out}")
        return 0
    try:
        workload = load_workload(args.directory)
    except WorkloadError as error:
        parser.exit(1, f"error: {error}\n")
    print(json.dumps(summarize(workload), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
