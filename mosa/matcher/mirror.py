"""The local advisory mirror and its sync (ADR 0009, decision 5).

A unit is one feed that can be read on its own: an OSV ecosystem, an NVD
year, the NVD modified feed or the BSI WID feed. A sync reads the changes
since the unit's cursor when the unit can give them (delta), and the whole
feed otherwise (bulk). Each unit's records and its new cursor are written in
one transaction, so a failed sync leaves the earlier cursor in place and the
next sync starts from it.

The mirror holds public feed data only. It never receives a component: no
sync reads anything but the feed (ADR 0009, drivers).
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from collections.abc import Callable, Iterable
from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import batched
from pathlib import Path
from typing import Any

from ..outbound_tls import certificate_hint
from ..sqlite_migration_services import run_sqlite_migrations
from .advisory import (
    Advisory,
    Affected,
    CpeMatch,
    Event,
    Link,
    Mitigation,
    Package,
    ProductSpec,
    Rejection,
    Severity,
    SourceDescription,
    VersionRange,
)
from .feeds import DeltaUnavailable
from .product_map import (
    MIN_SHARE,
    MIN_SUPPORT,
    PACKAGE_PRODUCT_MAP_SQL,
    cpe_vendor_product,
)
from .source_csaf import CsafFeedSource
from .source_euvd import EuvdSource
from .source_local import LocalOsvSource
from .source_nvd import NVD_STORE, NvdModifiedSource, NvdYearSource
from .source_osv import OsvBulkSource

logger = logging.getLogger(__name__)

MIGRATION_NAMESPACE = "advisory_index"
MIGRATIONS_PATH = Path(__file__).resolve().parent.parent / "migrations" / MIGRATION_NAMESPACE
INDEX_FILENAME = "advisory_index.sqlite3"
# Ecosystems the OSV bulk feed is read for: the ones the matcher can compare (ADR 0009).
OSV_ECOSYSTEMS = ("PyPI", "npm", "crates.io", "Go", "Maven", "NuGet", "Packagist")
NVD_FIRST_YEAR = 2002
# NVD's modified feed covers the last eight days; a delta is only taken within seven.
NVD_MODIFIED_WINDOW = timedelta(days=7)
MAX_ERROR_LENGTH = 500
# Package pairs per index query: keeps each statement under SQLite's parameter limit.
PACKAGE_QUERY_BATCH = 400
RELATED_HOPS = 3

Records = Iterable[Advisory | Rejection]
# A sync step: the cursor to store next and the records it yields.
Step = Callable[[str | None], tuple[str | None, Records]]


class MirrorBusy(RuntimeError):
    """A sync is already running."""


DEFAULT_SYNC_HOURS = 24.0


def sync_interval_from_env() -> timedelta:
    """MOSA_ADVISORY_SYNC_HOURS: how often the background sync runs. 0 turns it off."""
    raw = os.getenv("MOSA_ADVISORY_SYNC_HOURS", "").strip()
    try:
        hours = float(raw) if raw else DEFAULT_SYNC_HOURS
    except ValueError:
        hours = DEFAULT_SYNC_HOURS
    return timedelta(hours=max(hours, 0.0))


def utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class Unit:
    key: str
    description: SourceDescription
    bulk: Step
    # Reads the changes after a cursor, or raises DeltaUnavailable.
    delta: Callable[[str], tuple[str | None, Records]] | None = None
    # A delta is only taken when the last success is this recent. None: no limit.
    delta_window: timedelta | None = None


@dataclass(frozen=True)
class SyncState:
    unit: str
    cursor: str | None
    mode: str | None
    status: str
    last_attempt: str | None
    last_success: str | None
    last_error: str | None
    note: str | None
    stored: int
    rejected: int


def _reason(exc: BaseException) -> str:
    """What the feed status shows for a failed sync. A certificate failure
    also says which authorities were trusted: the hint comes first, so the
    length limit cannot cut it off."""
    reason = f"{type(exc).__name__}: {exc}"
    hint = certificate_hint(exc)
    return (f"{hint} {reason}" if hint else reason)[:MAX_ERROR_LENGTH]


def _osv_bulk(source: OsvBulkSource) -> Step:
    def run(cursor: str | None) -> tuple[str | None, Records]:
        # The cursor is the newest modification in the index, read before the
        # archive: records changed while it downloads are picked up by the next delta.
        head = source.head()
        _validator, records = source.sync(None)
        return head, records

    return run


def default_units(
    *, fetch: Any = None, current_year: int | None = None, test_data: str | None = None,
) -> list[Unit]:
    """The feeds mosa mirrors, in the order a pass reads them. ``test_data``
    names a directory of test advisories (``source_local``); they are read
    first, because they need no download."""
    units: list[Unit] = []
    if test_data:
        local = LocalOsvSource(test_data)
        units.append(Unit(key=local.description.name, description=local.description, bulk=local.sync))
    for ecosystem in OSV_ECOSYSTEMS:
        source = OsvBulkSource(ecosystem, fetch=fetch)
        units.append(Unit(key=source.description.name, description=source.description,
                          bulk=_osv_bulk(source), delta=_list_delta(source.delta)))
    last_year = current_year or utcnow().year
    for year in range(NVD_FIRST_YEAR, last_year + 1):
        source = NvdYearSource(year, fetch=fetch)
        units.append(Unit(key=source.description.name, description=source.description, bulk=source.sync))
    modified = NvdModifiedSource(fetch=fetch)
    units.append(Unit(key=modified.description.name, description=modified.description,
                      bulk=modified.sync, delta=_list_delta(modified.sync),
                      delta_window=NVD_MODIFIED_WINDOW))
    euvd = EuvdSource(fetch=fetch)
    units.append(Unit(key=euvd.description.name, description=euvd.description,
                      bulk=euvd.sync, delta=_list_delta(euvd.sync)))
    csaf = CsafFeedSource(fetch=fetch)
    units.append(Unit(key=csaf.description.name, description=csaf.description, bulk=csaf.sync))
    return units


def _list_delta(step: Callable[[str], tuple[str | None, Records]]) -> Callable[[str], tuple[str | None, list]]:
    """A delta is read in full before anything is written, so a failure while
    reading falls back to bulk and never leaves a half-applied delta."""

    def run(cursor: str) -> tuple[str | None, list]:
        new_cursor, records = step(cursor)
        return new_cursor, list(records)

    return run


# -- storage -----------------------------------------------------------------

def _advisory_to_body(advisory: Advisory) -> str:
    return json.dumps({
        "aliases": list(advisory.aliases),
        "links": [[link.kind, link.target] for link in advisory.links],
        "published": advisory.published,
        "severities": [
            {"vector": item.vector, "score": item.score, "text": item.text, "designated": item.designated}
            for item in advisory.severities
        ],
        "description": advisory.description,
        "weaknesses": list(advisory.weaknesses),
        "cpes": [
            [cpe.criteria, cpe.start, cpe.start_inclusive, cpe.end, cpe.end_inclusive, list(cpe.conditions)]
            for cpe in advisory.cpes
        ],
        "references": list(advisory.references),
        "products": list(advisory.products),
        "mitigations": [[m.kind, m.text, m.url] for m in advisory.mitigations],
        "product_specs": [[p.vendor, p.name, p.cpe, p.version, p.status] for p in advisory.product_specs],
        "affected": [
            {
                "package": [item.package.ecosystem, item.package.name],
                "purl": item.purl,
                "ranges": [
                    {"kind": version_range.kind, "events": [[e.kind, e.version] for e in version_range.events],
                     "repo": version_range.repo}
                    for version_range in item.ranges
                ],
                "versions": list(item.versions),
            }
            for item in advisory.affected
        ],
    }, separators=(",", ":"))


def advisory_from_row(row: sqlite3.Row) -> Advisory:
    body = json.loads(row["body"])
    return Advisory(
        source=row["source"],
        advisory_id=row["advisory_id"],
        aliases=tuple(body.get("aliases") or ()),
        links=tuple(Link(kind=kind, target=target) for kind, target in body.get("links") or ()),
        published=body.get("published"),
        severities=tuple(
            Severity(vector=item.get("vector"), score=item.get("score"), text=item.get("text"),
                     designated=bool(item.get("designated")))
            for item in body.get("severities") or ()
        ),
        description=body.get("description"),
        weaknesses=tuple(body.get("weaknesses") or ()),
        cpes=tuple(
            CpeMatch(
                criteria=c[0], start=c[1], start_inclusive=bool(c[2]), end=c[3],
                end_inclusive=bool(c[4]),
                conditions=tuple(c[5]) if len(c) > 5 else ("Stored NVD configuration needs refreshing",),
            )
            for c in body.get("cpes") or ()
        ),
        references=tuple(body.get("references") or ()),
        products=tuple(body.get("products") or ()),
        mitigations=tuple(Mitigation(kind=k, text=t, url=u) for k, t, u in body.get("mitigations") or ()),
        product_specs=tuple(
            ProductSpec(vendor=v, name=n, cpe=c, version=ver, status=s)
            for v, n, c, ver, s in body.get("product_specs") or ()
        ),
        modified=row["modified"],
        withdrawn=row["withdrawn"],
        affected=tuple(
            Affected(
                package=Package(ecosystem=item["package"][0], name=item["package"][1]),
                purl=item.get("purl"),
                ranges=tuple(
                    VersionRange(kind=r["kind"], events=tuple(Event(kind=k, version=v) for k, v in r["events"]),
                                 repo=r.get("repo"))
                    for r in item.get("ranges") or ()
                ),
                versions=tuple(item.get("versions") or ()),
            )
            for item in body.get("affected") or ()
        ),
    )


_inputs: ContextVar[set[tuple[str, str, str]] | None] = ContextVar("match_inputs", default=None)


def _track(kind: str, keys: Iterable[tuple[str, str]]) -> None:
    inputs = _inputs.get()
    if inputs is not None:
        inputs.update((kind, a, b) for a, b in keys)


class MirrorStore:
    """The advisory index in its own SQLite file. Rebuildable: a bulk sync refills it."""

    def __init__(self, path: str | None = None) -> None:
        self._configured_path = path
        self._lock = threading.Lock()
        self._initialized_path: str | None = None

    @property
    def path(self) -> str:
        if self._configured_path:
            return self._configured_path
        configured = os.getenv("MOSA_ADVISORY_INDEX_PATH", "").strip()
        if configured:
            return configured
        return os.path.join(os.getenv("MOSA_DT_CACHE_PATH", "data/dt_cache"), INDEX_FILENAME)

    def _connect(self) -> sqlite3.Connection:
        """A new connection to the index. Each call gets its own, so a reader
        never waits for a sync: in WAL mode it sees the index as it was before
        the sync's transaction. The lock only guards the one-time schema setup;
        ``AdvisoryMirror`` allows one sync, and so one writer, at a time."""
        path = self.path
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        connection = sqlite3.connect(path, timeout=10)
        connection.row_factory = sqlite3.Row
        with self._lock:
            if self._initialized_path != path:
                connection.execute("PRAGMA journal_mode=WAL")
                run_sqlite_migrations(connection, namespace=MIGRATION_NAMESPACE, migrations_path=MIGRATIONS_PATH)
                self._initialized_path = path
        return connection

    def states(self) -> dict[str, SyncState]:
        with closing(self._connect()) as connection:
            rows = connection.execute("SELECT * FROM sync_state").fetchall()
        return {row["unit"]: _state(row) for row in rows}

    def state(self, unit: str) -> SyncState | None:
        return self.states().get(unit)

    def counts(self) -> dict[str, int]:
        """How many advisories each source has stored. A source without any is absent."""
        with closing(self._connect()) as connection:
            rows = connection.execute("SELECT source, COUNT(*) AS records FROM advisories GROUP BY source").fetchall()
        return {row["source"]: row["records"] for row in rows}

    def count(self, source: str) -> int:
        return self.counts().get(source, 0)

    @contextmanager
    def track_inputs(self):
        """Record actual lookups, including misses, for this scan only."""
        inputs = set()
        token = _inputs.set(inputs)
        try:
            yield inputs
        finally:
            _inputs.reset(token)

    def inputs_changed(self, inputs: Iterable[tuple[str, str, str]], since: int) -> bool:
        with closing(self._connect()) as connection:
            for batch in batched(inputs, 250, strict=False):
                values = ",".join("(?,?,?)" for _ in batch)
                if connection.execute(
                    f"""WITH wanted(k,a,b) AS (VALUES {values})
                        SELECT 1 FROM wanted JOIN input_changes
                        ON (kind, first_key, second_key)=(k,a,b) WHERE revision>? LIMIT 1""",
                    [part for item in batch for part in item] + [since],
                ).fetchone():
                    return True
        return False

    def match_marker(self) -> tuple[int, tuple[tuple[str, str], ...], str]:
        """Read the advisory revision and feed coverage in one SQLite snapshot."""
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """SELECT COALESCE(revision, 0), unit, status, token
                   FROM (SELECT (SELECT revision FROM mirror_revision WHERE id = 1) AS revision)
                   CROSS JOIN index_identity LEFT JOIN sync_state ON 1 ORDER BY unit"""
            ).fetchall()
        return int(rows[0][0]), tuple((r[1], r[2]) for r in rows if r[1] is not None), rows[0][3]

    def revision(self) -> int:
        """A number that grows with every ``write`` that stored an advisory.
        Equal revisions mean the same advisories, so a match made at one
        revision need not be made again at the same one. One small query."""
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT revision FROM mirror_revision WHERE id = 1").fetchone()
        return int(row["revision"]) if row else 0

    def write(self, source: str, records: Records) -> tuple[int, int]:
        """Write one unit's records in one transaction. Returns (written, rejected).

        An advisory replaces the stored one only when it is not older, so a
        full read never rolls back a newer change from a delta. A write that
        stored at least one advisory moves ``revision`` in the same transaction.
        """
        written = rejected = 0
        with closing(self._connect()) as connection, connection:
            for item in records:
                if isinstance(item, Rejection):
                    rejected += 1
                    continue
                if item.source != source:
                    raise ValueError(f"record of {item.source!r} written to {source!r}")
                cursor = connection.execute(
                    """
                    INSERT INTO advisories (source, advisory_id, modified, withdrawn, body)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT (source, advisory_id) DO UPDATE SET
                        modified = excluded.modified,
                        withdrawn = excluded.withdrawn,
                        body = excluded.body
                    WHERE COALESCE(advisories.modified, '') <= COALESCE(excluded.modified, '')
                    """,
                    (item.source, item.advisory_id, item.modified, item.withdrawn, _advisory_to_body(item)),
                )
                if cursor.rowcount:
                    connection.execute(
                        "DELETE FROM affected_packages WHERE source = ? AND advisory_id = ?",
                        (item.source, item.advisory_id),
                    )
                    connection.execute(
                        "DELETE FROM advisory_identifiers WHERE source = ? AND advisory_id = ?",
                        (item.source, item.advisory_id),
                    )
                    identifiers = {item.advisory_id.upper(), *(alias.upper() for alias in item.aliases)}
                    connection.executemany(
                        "INSERT OR IGNORE INTO advisory_identifiers (source, advisory_id, identifier) VALUES (?, ?, ?)",
                        [(item.source, item.advisory_id, identifier) for identifier in sorted(identifiers)],
                    )
                    packages = {(entry.package.ecosystem, entry.package.name) for entry in item.affected}
                    connection.executemany(
                        "INSERT INTO affected_packages (source, advisory_id, ecosystem, name) VALUES (?, ?, ?, ?)",
                        [(item.source, item.advisory_id, ecosystem, name) for ecosystem, name in sorted(packages)],
                    )
                    # The vendor and product pairs of an NVD record, as the migration indexes them.
                    connection.execute(
                        "DELETE FROM cpe_products WHERE source = ? AND advisory_id = ?",
                        (item.source, item.advisory_id),
                    )
                    if item.source == NVD_STORE and item.withdrawn is None:
                        pairs = set()
                        for cpe in item.cpes:
                            pair = cpe_vendor_product(cpe.criteria)
                            if pair is not None:
                                pairs.add(pair)
                        connection.executemany(
                            "INSERT OR IGNORE INTO cpe_products (source, advisory_id, vendor, product) "
                            "VALUES (?, ?, ?, ?)",
                            [(item.source, item.advisory_id, vendor, product) for vendor, product in sorted(pairs)],
                        )
                written += cursor.rowcount
            if written:
                connection.execute(
                    """
                    INSERT INTO mirror_revision (id, revision) VALUES (1, 1)
                    ON CONFLICT (id) DO UPDATE SET revision = revision + 1
                    """
                )
        return written, rejected

    def related(self, advisories: Iterable[Advisory]) -> list[Advisory]:
        """Records that share an identifier with ``advisories``, followed through shared
        identifiers up to ``RELATED_HOPS`` links. The given advisories are not returned.

        Enrichment records (NVD, EUVD, WID) are found here although they name no
        package: they carry severities and aliases of the same vulnerability.
        """
        seeds = {(advisory.source, advisory.advisory_id) for advisory in advisories}
        frontier = {identifier.upper() for advisory in advisories
                    for identifier in (advisory.advisory_id, *advisory.aliases)}
        seen_identifiers = set(frontier)
        found: dict[tuple[str, str], Advisory] = {}
        with closing(self._connect()) as connection:
            for _ in range(RELATED_HOPS):
                if not frontier:
                    break
                next_frontier: set[str] = set()
                _track("identifier", ((name, "") for name in frontier))
                ordered = sorted(frontier)
                for start in range(0, len(ordered), PACKAGE_QUERY_BATCH):
                    batch = ordered[start:start + PACKAGE_QUERY_BATCH]
                    placeholders = ", ".join("?" for _ in batch)
                    rows = connection.execute(
                        f"""
                        SELECT DISTINCT a.* FROM advisory_identifiers i
                        JOIN advisories a ON a.source = i.source AND a.advisory_id = i.advisory_id
                        WHERE i.identifier IN ({placeholders})
                        """,
                        batch,
                    ).fetchall()
                    for row in rows:
                        key = (row["source"], row["advisory_id"])
                        if key in seeds or key in found:
                            continue
                        advisory = advisory_from_row(row)
                        found[key] = advisory
                        for identifier in (advisory.advisory_id, *advisory.aliases):
                            if identifier.upper() not in seen_identifiers:
                                seen_identifiers.add(identifier.upper())
                                next_frontier.add(identifier.upper())
                frontier = next_frontier
        return list(found.values())

    def named(self, identifiers: Iterable[str]) -> list[Advisory]:
        """Every record that carries one of ``identifiers`` as its id or as an alias,
        compared without case. Withdrawn records and records without affected data
        are returned too: the caller asks what the mirror knows of a vulnerability,
        not what matches a component.
        """
        wanted = sorted({identifier.upper() for identifier in identifiers if identifier})
        _track("identifier", ((name, "") for name in wanted))
        found: dict[tuple[str, str], Advisory] = {}
        with closing(self._connect()) as connection:
            for start in range(0, len(wanted), PACKAGE_QUERY_BATCH):
                batch = wanted[start:start + PACKAGE_QUERY_BATCH]
                placeholders = ", ".join("?" for _ in batch)
                rows = connection.execute(
                    f"""
                    SELECT DISTINCT a.* FROM advisory_identifiers i
                    JOIN advisories a ON a.source = i.source AND a.advisory_id = i.advisory_id
                    WHERE i.identifier IN ({placeholders})
                    """,
                    batch,
                ).fetchall()
                for row in rows:
                    found[(row["source"], row["advisory_id"])] = advisory_from_row(row)
        return list(found.values())

    def advisories_for(self, packages: Iterable[tuple[str, str]]) -> list[Advisory]:
        """Advisories that name any of the (ecosystem, normalised name) pairs and are not withdrawn.

        Advisories without affected data are never returned: they cannot match
        a component, so they are not evidence that a component is clean.
        """
        pairs = sorted(set(packages))
        _track("package", pairs)
        found: dict[tuple[str, str], Advisory] = {}
        with closing(self._connect()) as connection:
            for start in range(0, len(pairs), PACKAGE_QUERY_BATCH):
                batch = pairs[start:start + PACKAGE_QUERY_BATCH]
                values = ", ".join("(?, ?)" for _ in batch)
                parameters = [part for pair in batch for part in pair]
                rows = connection.execute(
                    f"""
                    SELECT DISTINCT a.* FROM affected_packages p
                    JOIN advisories a ON a.source = p.source AND a.advisory_id = p.advisory_id
                    WHERE a.withdrawn IS NULL AND (p.ecosystem, p.name) IN (VALUES {values})
                    """,
                    parameters,
                ).fetchall()
                for row in rows:
                    advisory = advisory_from_row(row)
                    found[(advisory.source, advisory.advisory_id)] = advisory
        return list(found.values())

    def rebuild_product_map(self) -> int:
        """Derive the package-to-product map again from the stored records (ADR 0030).
        Returns the number of pairs. The map is replaced in one transaction."""
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("CREATE TEMP TABLE updated_map AS " + PACKAGE_PRODUCT_MAP_SQL)
            # Map replacement must invalidate only changed package memberships or scores.
            for new, old in (("updated_map", "package_product_map"), ("package_product_map", "updated_map")):
                connection.execute(
                    f"""INSERT OR REPLACE INTO input_changes
                        SELECT 'package', ecosystem, name,
                               COALESCE((SELECT revision FROM mirror_revision WHERE id=1),0)+1
                        FROM (SELECT * FROM {new} EXCEPT SELECT * FROM {old})"""
                )
            if connection.total_changes:
                connection.execute("DELETE FROM package_product_map")
                connection.execute("INSERT INTO package_product_map SELECT * FROM updated_map")
                connection.execute(
                    """INSERT INTO mirror_revision VALUES (1,1)
                       ON CONFLICT(id) DO UPDATE SET revision=revision+1"""
                )
            return connection.execute("SELECT COUNT(*) FROM package_product_map").fetchone()[0]

    def mapped_products(
        self, packages: Iterable[tuple[str, str]],
    ) -> dict[tuple[str, str], dict[tuple[str, str], tuple[int, int]]]:
        """The NVD vendor and product of each (ecosystem, name) package that the map supports: at least
        ``MIN_SUPPORT`` CVEs and a ``MIN_SHARE`` of the package's CVEs. Each pair maps to (support, total)."""
        pairs = sorted(set(packages))
        _track("package", pairs)
        found: dict[tuple[str, str], dict[tuple[str, str], tuple[int, int]]] = {}
        with closing(self._connect()) as connection:
            for start in range(0, len(pairs), PACKAGE_QUERY_BATCH):
                batch = pairs[start:start + PACKAGE_QUERY_BATCH]
                values = ", ".join("(?, ?)" for _ in batch)
                parameters = [part for pair in batch for part in pair]
                rows = connection.execute(
                    f"""
                    SELECT ecosystem, name, vendor, product, support, total FROM package_product_map
                    WHERE (ecosystem, name) IN (VALUES {values})
                      AND support >= ? AND CAST(support AS REAL) >= ? * total
                    """,
                    [*parameters, MIN_SUPPORT, MIN_SHARE],
                ).fetchall()
                for row in rows:
                    found.setdefault((row["ecosystem"], row["name"]), {})[(row["vendor"], row["product"])] = (
                        row["support"], row["total"],
                    )
        return found

    def nvd_records_for(self, products: Iterable[tuple[str, str]]) -> list[Advisory]:
        """The NVD records that name any of the (vendor, product) pairs and are not withdrawn."""
        pairs = sorted(set(products))
        _track("product", pairs)
        found: dict[str, Advisory] = {}
        with closing(self._connect()) as connection:
            for start in range(0, len(pairs), PACKAGE_QUERY_BATCH):
                batch = pairs[start:start + PACKAGE_QUERY_BATCH]
                values = ", ".join("(?, ?)" for _ in batch)
                parameters = [part for pair in batch for part in pair]
                rows = connection.execute(
                    f"""
                    SELECT DISTINCT a.* FROM cpe_products c
                    JOIN advisories a ON a.source = c.source AND a.advisory_id = c.advisory_id
                    WHERE a.withdrawn IS NULL AND (c.vendor, c.product) IN (VALUES {values})
                    """,
                    parameters,
                ).fetchall()
                for row in rows:
                    advisory = advisory_from_row(row)
                    found[advisory.advisory_id] = advisory
        return list(found.values())

    def record_success(self, unit: str, *, mode: str, cursor: str | None, written: int,
                       rejected: int, note: str, now: datetime) -> None:
        stamp = now.isoformat()
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """
                INSERT INTO sync_state (unit, cursor, mode, status, last_attempt, last_success,
                                        last_error, note, stored, rejected)
                VALUES (?, ?, ?, 'ok', ?, ?, NULL, ?, ?, ?)
                ON CONFLICT (unit) DO UPDATE SET
                    cursor = excluded.cursor, mode = excluded.mode, status = 'ok',
                    last_attempt = excluded.last_attempt, last_success = excluded.last_success,
                    last_error = NULL, note = excluded.note,
                    stored = excluded.stored, rejected = excluded.rejected
                """,
                (unit, cursor, mode, stamp, stamp, note, written, rejected),
            )

    def record_failure(self, unit: str, error: str, now: datetime) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute(
                """
                INSERT INTO sync_state (unit, status, last_attempt, last_error)
                VALUES (?, 'failed', ?, ?)
                ON CONFLICT (unit) DO UPDATE SET
                    status = 'failed', last_attempt = excluded.last_attempt, last_error = excluded.last_error
                """,
                (unit, now.isoformat(), error[:MAX_ERROR_LENGTH]),
            )


def _state(row: sqlite3.Row) -> SyncState:
    return SyncState(
        unit=row["unit"], cursor=row["cursor"], mode=row["mode"], status=row["status"],
        last_attempt=row["last_attempt"], last_success=row["last_success"],
        last_error=row["last_error"], note=row["note"], stored=row["stored"], rejected=row["rejected"],
    )


# -- sync --------------------------------------------------------------------

def sync_unit(unit: Unit, store: MirrorStore, now: datetime) -> None:
    """Bring one unit up to date: a delta when it can be taken, else a bulk read.
    The outcome is recorded either way; a failure keeps the earlier cursor."""
    state = store.state(unit.key)
    cursor = state.cursor if state else None
    last = datetime.fromisoformat(state.last_success) if state and state.last_success else None
    fresh = last is not None and (unit.delta_window is None or now - last <= unit.delta_window)
    try:
        if unit.delta is not None and cursor and fresh:
            try:
                new_cursor, records = unit.delta(cursor)
            except Exception as exc:  # any failure of the delta: read the whole feed instead
                note = f"full read: {_reason(exc)}" if isinstance(exc, DeltaUnavailable) else \
                    f"full read after a failed delta: {_reason(exc)}"
            else:
                written, rejected = store.write(unit.description.stored_as, records)
                store.record_success(unit.key, mode="delta", cursor=new_cursor, written=written,
                                     rejected=rejected, note="", now=now)
                return
        else:
            note = ("full read: the last sync is outside the delta window"
                    if unit.delta is not None and cursor else "")
        new_cursor, records = unit.bulk(cursor)
        written, rejected = store.write(unit.description.stored_as, records)
        store.record_success(unit.key, mode="bulk", cursor=new_cursor, written=written,
                            rejected=rejected, note=note, now=now)
    except Exception as exc:
        logger.warning("Advisory sync of %s failed: %s", unit.key, _reason(exc))
        store.record_failure(unit.key, _reason(exc), now)


class AdvisoryMirror:
    """The units and their store. One pass or one unit runs at a time.

    ``on_finished`` is called after every sync, in the thread that ran it.
    The application uses it to have the findings of direct projects matched
    again (``SourceSync.local_versions_changed``).
    """

    def __init__(self, store: MirrorStore, units: list[Unit]) -> None:
        self.store = store
        self.units = {unit.key: unit for unit in units}
        self._running = threading.Lock()
        self.on_finished: Callable[[], None] | None = None

    @property
    def running(self) -> bool:
        return self._running.locked()

    def status(self) -> list[dict[str, Any]]:
        states = self.store.states()
        counts = self.store.counts()
        rows = []
        for unit in self.units.values():
            state = states.get(unit.key)
            description = unit.description
            rows.append({
                "key": unit.key,
                "name": description.name,
                "role": description.role,
                "licence": description.licence,
                "attribution": description.attribution,
                "enabled": description.enabled,
                "delta": unit.delta is not None,
                # Units that share a store (NVD's year feeds) show the same count:
                # the panel counts each store once.
                "store": description.stored_as,
                "records": counts.get(description.stored_as, 0),
                "status": state.status if state else "never",
                "mode": state.mode if state else None,
                "last_attempt": state.last_attempt if state else None,
                "last_success": state.last_success if state else None,
                "last_error": state.last_error if state else None,
                "note": state.note if state else None,
                "stored": state.stored if state else 0,
                "rejected": state.rejected if state else 0,
            })
        return rows

    def _select(self, keys: list[str] | None) -> list[Unit]:
        if keys is None:
            return [unit for unit in self.units.values() if unit.description.enabled]
        selected = []
        for key in keys:
            if key not in self.units:
                raise KeyError(key)
            if not self.units[key].description.enabled:
                raise ValueError(f"{key} is disabled")
            selected.append(self.units[key])
        return selected

    def _run(self, selected: list[Unit]) -> None:
        try:
            for unit in selected:
                sync_unit(unit, self.store, utcnow())
            try:
                self.store.rebuild_product_map()
            except sqlite3.Error:
                # The map is read only through the lookups; a failed rebuild keeps the previous one.
                logger.exception("The package-to-product map could not be rebuilt")
        finally:
            self._running.release()
            self._notify_finished()

    def _notify_finished(self) -> None:
        if self.on_finished is None:
            return
        try:
            self.on_finished()
        except Exception:
            # The sync itself is done and recorded; a listener must not fail it.
            logger.exception("The listener of the advisory sync failed")

    def start(self, keys: list[str] | None = None) -> threading.Thread:
        """Start a sync in a background thread. Raises KeyError or ValueError for
        an unknown or disabled unit, and MirrorBusy while another sync runs."""
        selected = self._select(keys)
        if not self._running.acquire(blocking=False):
            raise MirrorBusy("an advisory sync is already running")
        thread = threading.Thread(target=self._run, args=(selected,), name="advisory-sync", daemon=True)
        try:
            thread.start()
        except BaseException:
            self._running.release()
            raise
        return thread

    def sync(self, keys: list[str] | None = None) -> None:
        """Run a sync in the calling thread. Raises MirrorBusy while another sync runs."""
        selected = self._select(keys)
        if not self._running.acquire(blocking=False):
            raise MirrorBusy("an advisory sync is already running")
        self._run(selected)


class AdvisoryScheduler:
    """Runs a full sync every ``interval``, in the background. The first pass
    waits ``first_delay`` so start-up is not slowed by the downloads."""

    def __init__(self, mirror: AdvisoryMirror, interval: timedelta, *, first_delay: float = 60.0) -> None:
        self.mirror = mirror
        self.interval = interval
        self.first_delay = first_delay
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self.interval <= timedelta(0) or self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, name="advisory-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def _loop(self) -> None:
        if self._stop.wait(self.first_delay):
            return
        while not self._stop.is_set():
            try:
                self.mirror.sync()
            except MirrorBusy:
                pass  # a manual sync is running; the next pass covers it
            except Exception:
                # A unit records its own failure. This is an error outside a unit (the
                # index cannot be read or written): keep the schedule and try again.
                logger.exception("The advisory sync pass failed; the next pass runs as scheduled")
            if self._stop.wait(self.interval.total_seconds()):
                return
