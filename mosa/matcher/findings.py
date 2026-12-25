"""Match a BOM's components against the advisory mirror (ADR 0009, decision 1).

Only components with a package URL in a T1 ecosystem can be compared. Of the
verdicts, AFFECTED is a finding and NOT_AFFECTED is not reported. UNKNOWN is
reported as unknown, and a component that cannot be compared at all is counted
with the reason: what the matcher cannot judge is never shown as clean.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from ..ports import bom_describes
from .advisory import Advisory
from .evaluate import (
    UNCOMPARABLE_REASONS,
    Component,
    MatchResult,
    Verdict,
    cpe_verdict,
    match_component,
    read_purl,
)
from .mirror import MirrorStore
from .product_map import cpe_vendor_product
from .source_nvd import NVD_STORE

# The most pairs of a component and an advisory that are compared for one
# version. Each pair can become a finding of several kilobytes, and an SBOM may
# list thousands of versions of one package that has hundreds of advisories.
# A large product has a few thousand pairs.
MAX_PAIRS = 100_000


@dataclass(frozen=True)
class BomComponent:
    ref: str
    name: str  # as the BOM writes it
    version: str  # as the BOM writes it; the version compared is ``component.version``
    purl: str
    component: Component  # the comparison form


@dataclass(frozen=True)
class Finding:
    """The verdict of one advisory for one component of the BOM."""

    bom_component: BomComponent
    advisory: Advisory
    result: MatchResult


@dataclass(frozen=True)
class BomReading:
    """The components of a BOM the matcher can compare, and how many it cannot."""

    components: list[BomComponent]  # one entry per bom-ref
    uncomparable: dict[str, int]  # per reason of ``UNCOMPARABLE_REASONS``


@dataclass(frozen=True)
class Evaluation:
    """What the advisories say about a set of components. Both lists are sorted
    by component and advisory."""

    affected: list[Finding]
    unknown: list[Finding]  # the matcher could not judge these; they are not clean
    skipped: int = 0  # components left out by MAX_PAIRS; they are not clean either


def _walk(components: Any) -> Iterator[dict[str, Any]]:
    if not isinstance(components, list):
        return
    for component in components:
        if not isinstance(component, dict):
            continue
        yield component
        yield from _walk(component.get("components"))


def _root(bom: dict[str, Any]) -> dict[str, Any] | None:
    metadata = bom.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    return root if isinstance(root, dict) else None


def read_bom(bom: dict[str, Any] | None) -> BomReading:
    """Read the BOM once: the comparable components, and the other entries counted by reason.

    An entry is known by its bom-ref, else by its package URL; the first
    comparable entry of a ref is the component. The root
    (``metadata.component``) is compared when it names a package, but never
    counted as uncomparable: a root that names no package is not a package the
    matcher could have checked. The same holds for the root of each document
    an assembled BOM was made from (``ports.bom_describes``).
    """
    uncomparable = dict.fromkeys(UNCOMPARABLE_REASONS, 0)
    if not isinstance(bom, dict):
        return BomReading([], uncomparable)
    root = _root(bom)
    components: dict[str, BomComponent] = {}
    reasons: dict[str, str] = {}  # ref -> why the entry cannot be compared
    root_inventory = [root, *_walk(root.get("components"))] if root else []
    for entry in [*root_inventory, *_walk(bom.get("components"))]:
        purl = entry.get("purl") if isinstance(entry.get("purl"), str) else None
        ref = str(entry.get("bom-ref") or purl or "")
        comparable, reason = read_purl(purl)
        if comparable is not None:
            components.setdefault(ref, BomComponent(
                ref=ref,
                name=str(entry.get("name") or comparable.name),
                version=str(entry.get("version") or comparable.version),
                purl=purl,
                component=comparable,
            ))
        elif entry is root or bom_describes(entry):
            continue
        elif ref:
            reasons.setdefault(ref, reason)
        else:
            # Neither a bom-ref nor a package URL: nothing tells two such entries apart.
            uncomparable[reason] += 1
    for ref, reason in reasons.items():
        if ref not in components:
            uncomparable[reason] += 1
    return BomReading(list(components.values()), uncomparable)


def bom_components(bom: dict[str, Any] | None) -> list[BomComponent]:
    """Every component of the BOM that the matcher can compare, one entry per bom-ref."""
    return read_bom(bom).components


# The reason of a range given as commits only (evaluate.py ``git_range_only``).
GIT_ONLY = "git_range_only"


def _identifiers(advisory: Advisory) -> set[str]:
    return {advisory.advisory_id.upper(), *(alias.upper() for alias in advisory.aliases)}


def _resolve_git_only(
    store: MirrorStore, hits: list[Finding], mapped: Mapping[tuple[str, str], Mapping[tuple[str, str], tuple[int, int]]],
) -> list[Finding]:
    """Replace the UNKNOWN verdicts of commit-only ranges where the mirror can say more (ADR 0028).

    A commit-only range is dropped when another record of the same vulnerability
    gives an affected verdict for the same component: that finding stands. Only
    then does an NVD record's CPE criteria for the product decide, and only
    towards affected; a CPE that does not cover the version leaves the verdict
    unknown, never not affected.
    """
    covered = {
        (finding.bom_component.ref, identifier)
        for finding in hits if finding.result.verdict is Verdict.AFFECTED
        for identifier in _identifiers(finding.advisory)
    }
    kept: list[Finding] = []
    pending: list[Finding] = []
    for finding in hits:
        if finding.result.verdict is not Verdict.UNKNOWN or finding.result.reason != GIT_ONLY:
            kept.append(finding)
        elif not {(finding.bom_component.ref, identifier) for identifier in _identifiers(finding.advisory)} & covered:
            pending.append(finding)
    if not pending:
        return kept
    identifiers = {identifier for finding in pending for identifier in _identifiers(finding.advisory)}
    cpe_records: dict[str, list[Advisory]] = {}
    for record in store.named(identifiers):
        if record.source == NVD_STORE and record.cpes:
            for identifier in _identifiers(record):
                cpe_records.setdefault(identifier, []).append(record)
    added: set[tuple[str, str]] = set()
    for finding in pending:
        from_cpe: list[Finding] = []
        component = finding.bom_component.component
        allowed = mapped.get((component.ecosystem, component.name), {})
        for identifier in _identifiers(finding.advisory):
            for record in cpe_records.get(identifier, ()):
                result = cpe_verdict(record, component, allowed) if allowed else None
                key = (finding.bom_component.ref, record.advisory_id)
                if result is not None and key not in added:
                    added.add(key)
                    from_cpe.append(Finding(bom_component=finding.bom_component, advisory=record, result=result))
        # The CPE verdicts stand for the commit-only one; without them it stays unknown.
        kept.extend(from_cpe or [finding])
    return kept


def _record_products(record: Advisory) -> set[tuple[str, str]]:
    return {pair for pair in (cpe_vendor_product(cpe.criteria) for cpe in record.cpes) if pair}


def _nvd_findings(
    records: list[Advisory],
    by_package: Mapping[tuple[str, str], list[BomComponent]],
    mapped: Mapping[tuple[str, str], Mapping[tuple[str, str], tuple[int, int]]],
    covered: set[tuple[str, str]],
) -> list[Finding]:
    """Affected findings from NVD records of a package's mapped products, for CVEs that no
    advisory of the package names (ADR 0030). ``covered`` holds the (component, identifier)
    pairs that an OSV or GHSA record already answers, whatever its verdict."""
    found: list[Finding] = []
    for record in records:
        record_pairs = _record_products(record)
        identifiers = _identifiers(record)
        for package, allowed in mapped.items():
            if not record_pairs & set(allowed):
                continue
            for item in by_package.get(package, ()):
                if any((item.ref, identifier) in covered for identifier in identifiers):
                    continue
                result = cpe_verdict(record, item.component, allowed)
                if result is not None:
                    found.append(Finding(bom_component=item, advisory=record, result=result))
    return found


def _within_limit(
    by_package: Mapping[tuple[str, str], list[BomComponent]],
    advisories: list[Advisory],
    mapped: Mapping[tuple[str, str], Mapping[tuple[str, str], tuple[int, int]]],
    nvd_records: list[Advisory],
) -> set[tuple[str, str]]:
    """The packages to compare: those with the fewest pairs first, up to ``MAX_PAIRS`` in all."""
    pairs = Counter(
        package
        for advisory in advisories
        for package in {(entry.package.ecosystem, entry.package.name) for entry in advisory.affected}
        if package in by_package
    )
    for record in nvd_records:
        products = _record_products(record)
        pairs.update(package for package, allowed in mapped.items() if not products.isdisjoint(allowed))
    for package in pairs:
        pairs[package] *= len(by_package[package])
    compared = set(by_package) - set(pairs)
    total = 0
    for package, count in sorted(pairs.items(), key=lambda item: (item[1], item[0])):
        total += count
        if total > MAX_PAIRS:
            break
        compared.add(package)
    return compared


def evaluate_components(store: MirrorStore, components: list[BomComponent]) -> Evaluation:
    """The verdicts of the mirror's advisories for ``components``: the AFFECTED and the UNKNOWN ones.

    When there are more than ``MAX_PAIRS`` pairs to compare, the packages with
    the most pairs are left out and their components counted in ``skipped``.
    """
    by_package: dict[tuple[str, str], list[BomComponent]] = {}
    for item in components:
        by_package.setdefault((item.component.ecosystem, item.component.name), []).append(item)
    advisories = store.advisories_for(by_package) if by_package else []
    mapped = store.mapped_products(by_package) if by_package else {}
    products = {pair for allowed in mapped.values() for pair in allowed}
    nvd_records = store.nvd_records_for(products) if products else []
    compared = _within_limit(by_package, advisories, mapped, nvd_records)
    skipped = sum(len(items) for package, items in by_package.items() if package not in compared)
    by_package = {package: items for package, items in by_package.items() if package in compared}
    mapped = {package: allowed for package, allowed in mapped.items() if package in compared}
    hits: list[Finding] = []
    for advisory in advisories:
        packages = {(entry.package.ecosystem, entry.package.name) for entry in advisory.affected}
        for package in packages:
            for item in by_package.get(package, ()):
                result = match_component(advisory, item.component)
                if result is not None:
                    hits.append(Finding(bom_component=item, advisory=advisory, result=result))
    covered = {(hit.bom_component.ref, identifier) for hit in hits for identifier in _identifiers(hit.advisory)}
    hits.extend(_nvd_findings(nvd_records, by_package, mapped, covered))
    found: dict[Verdict, list[Finding]] = {Verdict.AFFECTED: [], Verdict.UNKNOWN: []}
    for finding in _resolve_git_only(store, hits, mapped):
        if finding.result.verdict in found:
            found[finding.result.verdict].append(finding)
    for findings in found.values():
        findings.sort(key=lambda f: (f.bom_component.ref, f.advisory.source, f.advisory.advisory_id))
    return Evaluation(affected=found[Verdict.AFFECTED], unknown=found[Verdict.UNKNOWN], skipped=skipped)


def match_components(store: MirrorStore, components: list[BomComponent]) -> list[Finding]:
    """The AFFECTED findings of ``components`` against the mirror, sorted by component and advisory.

    ``evaluate_components`` gives the UNKNOWN verdicts as well.
    """
    return evaluate_components(store, components).affected


def unmatched_count(bom: dict[str, Any] | None, components: list[BomComponent]) -> int:
    """Package entries of the BOM that the matcher cannot compare.

    Only entries with a package URL count: a root that names no package is not
    a package the matcher could have checked. ``read_bom`` counts the entries
    without a package URL too, and gives the reasons.
    """
    if not isinstance(bom, dict):
        return 0
    matched = {item.ref for item in components}
    refs = {
        str(entry.get("bom-ref") or entry["purl"])
        for entry in _walk(bom.get("components"))
        if isinstance(entry.get("purl"), str) and entry["purl"]
    }
    return len(refs - matched)
