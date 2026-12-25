import asyncio
import copy
import inspect
import json
import logging
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Iterable
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

from . import system_timers
from .assessment_export import (
    AssessmentExportService,
    ExportRun,
    export_retry_delay_seconds,
)
from .assessment_model import (
    canonical_assessment_text,
    parse_assessment,
)
from .assessment_outbox_services import (
    AssessmentKey,
    AssessmentOutboxConflictError,
    AssessmentOutboxStore,
    AssessmentRecordChangedError,
    AssessmentRevisionConflictError,
    assessment_key,
    get_assessment_outbox_path,
    get_legacy_assessment_outbox_path,
)
from .assessment_reader import AssessmentReader, finding_analysis_key
from .assessment_routing import AssessmentRoutingService, Destination
from .assessment_scopes import Version, decisive_details
from .cyclonedx_export import (
    VARIANT_INVENTORY,
    build_inventory,
    build_vdr,
    complete_findings,
)
from .dt_client import DTClient, DTSettings
from .feed_findings import MatchPending
from .finding_composition import compose
from .finding_composition import is_direct as _is_direct_finding
from .finding_import import FindingImportService
from .finding_lifecycle_services import (
    FindingLifecycleStore,
    FindingsImport,
    index_bom,
    read_summary,
)
from .finding_lifecycle_services import component_identity as _component_cache_identity
from .fixed_versions import slim_affected_components
from .instance_stores import claim_instance, get_dt_cache_path, release_instance
from .local_store import (
    KIND_ANALYSIS,
    KIND_BOM,
    KIND_FINDINGS,
    KIND_METADATA,
    KIND_PROJECT_VULNERABILITIES,
    KIND_PROJECTS,
    MISSING,
    DocumentRef,
    LocalStore,
    get_database_path,
)
from .logic import without_active_approval
from .ports import (
    AffectedVersionSource,
    AssessmentSink,
    ProjectBackend,
    VulnerabilitySource,
    change_hint,
)
from .project_exchange import ExchangeGate
from .request_diagnostics import trace_operation
from .same_issue import confirmed_pairs
from .source_assessments import (
    _get_analysis_details,
    _get_analysis_state,
    _get_analysis_suppressed,
    _has_meaningful_assessment,
    _is_incomplete_source_assessment,
    _mark_assessment_for_review,
    _mark_assessment_for_review_with_threadmodel_change,
    _source_assessment_value,
    _threadmodel_score_changed,
)
from .source_sync_state import (
    FULL_ANALYSIS_DETAILS,
    KIND_VULNS,
    ORIGIN_EXPORT_ECHO,
    SyncStateStore,
    bom_digest,
    classify_analysis_changes,
    findings_digests,
    portfolio_digest,
    vulns_digest,
)
from .source_write_policy import (
    EXPORT_MODE_AUTO,
    get_export_mode,
    require_source_writes,
)

logger = logging.getLogger(__name__)
CACHE_STATUS_TTL_SECONDS = 5.0


class PendingUpdateExistsError(Exception):
    pass


class AssessmentInventoryChangedError(Exception):
    """The direct project inventory changed since the findings were read."""


def _positive_int_env(name: str, default: int, *, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except (TypeError, ValueError):
        return default


def _read_json(path: str, default: Any = None) -> Any:
    if not path or not os.path.exists(path):
        return default
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        logger.warning("Failed to read cache file %s: %s", path, type(exc).__name__)
        return default


def refresh_seconds_from_env() -> int:
    """The background refresh interval; an unusable value falls back to the
    default instead of stopping the start."""
    try:
        return max(1, int(os.getenv("MOSA_DT_CACHE_REFRESH_SECONDS", "60").strip()))
    except ValueError:
        logger.warning("MOSA_DT_CACHE_REFRESH_SECONDS is not a whole number; using 60")
        return 60


def _whole_number_from_env(name: str, default: int) -> int:
    """A positive whole number from the environment; an unusable value falls
    back to the default instead of stopping the start."""
    try:
        return max(1, int(os.getenv(name, str(default)).strip()))
    except ValueError:
        logger.warning("%s is not a whole number; using %s", name, default)
        return default


def _fixed_versions_refresh_days_from_env() -> int:
    """After how many days the version ranges of a vulnerability are read
    again; a changed record is read again at once."""
    return _whole_number_from_env("MOSA_FIXED_VERSIONS_REFRESH_DAYS", 7)


def _fixed_versions_reads_per_cycle_from_env() -> int:
    """How many vulnerabilities' version ranges one refresh cycle reads."""
    return _whole_number_from_env("MOSA_FIXED_VERSIONS_READS_PER_CYCLE", 200)


FIXED_VERSIONS_CONCURRENCY = 4


class ReadBudget:
    """How many reads one refresh cycle may still make."""

    def __init__(self, reads: int) -> None:
        self.remaining = max(0, reads)

    def take(self, wanted: int) -> int:
        granted = min(self.remaining, max(0, wanted))
        self.remaining -= granted
        return granted


def _updated_text(value: Any) -> str:
    return "" if value is None else str(value)


# Values the source moves on its own, without a change in what the findings
# say (every export changes the risk scores; ADR 0004).
VOLATILE_FINDING_KEYS = frozenset({"lastRiskScore", "lastInheritedRiskScore"})


def _without_volatile(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _without_volatile(child)
            for key, child in value.items()
            if key not in VOLATILE_FINDING_KEYS
        }
    if isinstance(value, list):
        return [_without_volatile(child) for child in value]
    return value


def same_findings(stored: Any, fresh: Any) -> bool:
    """Whether a findings read says what the stored findings say: the same
    findings, in any order, apart from the volatile values. A read that only
    reorders or moves a risk score must not rewrite the findings or bump the
    revisions a grouped snapshot is built from (the snapshot would then be
    built again, and its instances come out in another order)."""
    if not isinstance(stored, list) or not isinstance(fresh, list):
        return stored == fresh

    def signature(findings: list[Any]) -> list[str]:
        return sorted(
            json.dumps(_without_volatile(finding), sort_keys=True, default=str)
            for finding in findings
        )

    return len(stored) == len(fresh) and signature(stored) == signature(fresh)


def _parse_time(value: Any) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def fixed_versions_retry_delay(failures: int) -> timedelta:
    """How long a vulnerability waits after its n-th failed range read in a
    row: one minute, doubling up to a day."""
    return timedelta(seconds=min(86400, 60 * 2 ** min(max(failures, 1) - 1, 11)))


def fixed_versions_due(
    row: dict[str, Any] | None,
    updated: str,
    now: datetime,
    ttl: timedelta,
) -> bool:
    """Whether the version ranges of one vulnerability are to be read.

    Never read, a record changed since the read, or a read (or a not-found
    answer) older than the TTL. After a failed read only once the retry
    delay since that attempt has passed.
    """
    if row is None:
        return True
    if row.get("status") == "failed":
        attempted = _parse_time(row.get("attempted_at"))
        delay = fixed_versions_retry_delay(int(row.get("failures") or 0))
        return attempted is None or now - attempted >= delay
    if (row.get("vuln_updated") or "") != updated:
        return True
    read_at = _parse_time(row.get("read_at"))
    return read_at is None or now - read_at >= ttl


def fixed_versions_order(
    key: tuple[str, str], row: dict[str, Any] | None
) -> tuple[int, str, tuple[str, str]]:
    """Never read first, then changed or stale ones, then failed ones, the
    longest waiting first: reads that keep failing cannot use up a cycle's
    budget ahead of the others."""
    if row is None:
        return (0, "", key)
    if row.get("status") == "failed":
        return (2, str(row.get("attempted_at") or ""), key)
    return (1, "", key)


def _vulnerability_cache_identity(vulnerability: dict[str, Any]) -> tuple[str, ...] | None:
    identifiers: list[str] = []

    vuln_id = (vulnerability.get("vulnId") or "").strip().upper()
    if vuln_id:
        identifiers.append(vuln_id)

    name = (vulnerability.get("name") or "").strip().upper()
    if name and name not in identifiers:
        identifiers.append(name)

    for alias_obj in vulnerability.get("aliases", []) or []:
        if not isinstance(alias_obj, dict):
            continue
        for value in alias_obj.values():
            if not isinstance(value, str):
                continue
            normalized = value.strip().upper()
            if normalized and normalized not in identifiers:
                identifiers.append(normalized)

    if not identifiers:
        return None

    return tuple(sorted(identifiers))


def _entry_project(entry: dict[str, Any]) -> str:
    """The project version a queued assessment belongs to."""
    return str((entry.get("payload") or {}).get("project_uuid") or "")


class ProjectRepository:
    @property
    def refresh_interval_seconds(self) -> int:
        """The background refresh interval; the system settings can change it while the process runs."""
        if self._refresh_interval_override is not None:
            return self._refresh_interval_override
        return system_timers.seconds("dt_cache_refresh")

    @refresh_interval_seconds.setter
    def refresh_interval_seconds(self, value: int | None) -> None:
        self._refresh_interval_override = value

    def __init__(
        self,
        base_path: str = None,
        refresh_interval_seconds: int = None,
        project_query_cache_max_entries: int = None,
        fixed_versions_refresh_days: int = None,
        fixed_versions_reads_per_cycle: int = None,
        *,
        finding_origins: Callable[[str, list[dict]], list[dict]] | None = None,
        finding_origins_revision: Callable[[], Any] | None = None,
        feed_findings_on: Callable[[], bool] = lambda: False,
    ):
        self.base_path = base_path or get_dt_cache_path()
        # Per project: analyses read one by one at its last findings read.
        self.last_analysis_reads: dict[str, int] = {}
        self._refresh_interval_override = refresh_interval_seconds
        self.project_query_cache_max_entries = (
            _positive_int_env("MOSA_DT_PROJECT_QUERY_CACHE_MAX_ENTRIES", 128)
            if project_query_cache_max_entries is None
            else max(1, project_query_cache_max_entries)
        )
        self.fixed_versions_refresh_days = (
            _fixed_versions_refresh_days_from_env()
            if fixed_versions_refresh_days is None
            else max(1, fixed_versions_refresh_days)
        )
        self.fixed_versions_reads_per_cycle = (
            _fixed_versions_reads_per_cycle_from_env()
            if fixed_versions_reads_per_cycle is None
            else max(0, fixed_versions_reads_per_cycle)
        )
        self.lock = asyncio.Lock()
        # The versions of watched products; the scheduler keeps it current.
        self.active_project_uuids: set[str] = set()
        # Set by the app (``attach_scheduler``); without one the background
        # loop runs a scheduler of its own.
        self.scheduler: Any = None
        self.project_query_cache: OrderedDict[str, list[dict[str, Any]]] = (
            OrderedDict()
        )
        self._cache_meta_lock = threading.RLock()
        self.cache_meta: dict[str, Any] = self._empty_cache_meta()
        self._inflight_fetches: dict[tuple[str, ...], asyncio.Task[Any]] = {}
        self._cache_status_lock = threading.RLock()
        self._cache_status_snapshot: dict[str, Any] | None = None
        self._cache_status_expires_at = 0.0
        self._assessment_sync_lock = asyncio.Lock()
        self._assessment_sync_wakeup = asyncio.Event()
        # Per project version, why carried assessments kept their review
        # marker at the last read (see ``plan_recreated_reviews``).
        self.recreated_review_kept: dict[str, dict[str, int]] = {}
        self._assessment_change_listeners: list[
            Callable[..., None]
        ] = []
        # Local assessment writes not yet confirmed in the live snapshots;
        # see ``_note_assessment_writes_locked``. In memory, like the snapshots.
        # Their own short lock, taken inside ``_cache_meta_lock``: that one is
        # held while a commit waits for the database.
        self._write_tracker_lock = threading.RLock()
        self._assessment_write_seq = 0
        self._unapplied_writes_floor = 0
        self._unapplied_assessment_writes: dict[str, dict[AssessmentKey, int]] = {}
        self._project_list_listeners: list[
            Callable[[list[dict[str, Any]], list[dict[str, Any]]], None]
        ] = []
        self._source_state_listeners: list[
            Callable[[bool, BaseException | None], None]
        ] = []
        self._cache_status_listeners: list[Callable[[], None]] = []
        # Told (on a worker thread) with the UUID of a version whose BOM was
        # stored, and of a version forgotten; see feed_findings.
        self._bom_listeners: list[Callable[[str], None]] = []
        self._forget_listeners: list[Callable[[str], None]] = []
        self.finding_origins = finding_origins
        self.finding_origins_revision = finding_origins_revision
        self.feed_findings_on = feed_findings_on
        self._instance_claim: str | None = None
        # The backends whose data mosa holds itself (``ProjectBackend.local``;
        # direct projects, ADR 0038). The application sets them. Their
        # versions are recorded in the sync state beside Dependency-Track's
        # (``record_local_versions``). Native assessments commit locally
        # (``local_owners``).
        self.local_backends: tuple[ProjectBackend, ...] = ()
        self._open_stores()

    def _open_stores(self) -> None:
        self._ensure_directories()
        # Before any database is opened or migrated: one process per data
        # directory, and none while a restore is unfinished.
        self._instance_claim = claim_instance(self.base_path)
        self.store = LocalStore(get_database_path(self.base_path), logger=logger)
        imported = self.store.import_legacy_json_cache(self.base_path)
        # This runs at import time, before logging is configured; the result
        # is reported when the application initialises the cache.
        self._legacy_import_report = (
            imported if imported is not None and any(imported.values()) else None
        )
        self.assessment_outbox = AssessmentOutboxStore(
            get_assessment_outbox_path(self.base_path),
            logger=logger,
            legacy_path=get_legacy_assessment_outbox_path(self.base_path),
        )
        self._import_legacy_pending_updates()
        # What happened to findings: mosa's record, next to the assessments.
        self.finding_lifecycle = FindingLifecycleStore(
            get_assessment_outbox_path(self.base_path), logger=logger
        )
        self.routing = AssessmentRoutingService(self._routing_findings, self.store.matches.matched_keys)
        self.exporter = AssessmentExportService(
            self.assessment_outbox, self.finding_lifecycle, routing=self.routing,
            gate=self._project_exchange, record_delivery=self._record_delivery,
        )
        self.finding_lifecycle.backfill_once(self.store.stored_findings)
        # Records whose findings went before findings were tracked get a
        # gone row once, so every record is followed.
        self.finding_lifecycle.backfill_untracked_records_once(
            self.assessment_outbox.all_states,
            self._stored_bom_component,
            at=datetime.now(UTC).isoformat(),
        )
        self.__dict__.pop("_startup_bom_indexes", None)
        # "Component removed" told without the identity is unfounded: such
        # rows become undetermined, once (idempotent); a read may tell them.
        repaired = self.finding_lifecycle.repair_unfounded_removals()
        if repaired:
            logger.info(
                "Gone findings: %d row(s) told 'component removed' without the "
                "component's identity are undetermined now", repaired,
            )
        # Per-version sync state (ADR 0004), in the local store's database.
        self.sync_state = SyncStateStore(self.store._connection)

        self.assessments = AssessmentReader(
            self.store, self.assessment_outbox, self.finding_lifecycle, self.stored_findings,
        )
        self.finding_import = FindingImportService(
            self.finding_lifecycle, self.assessment_outbox, self.stored_bom,
            self.stored_findings, self.stored_sources,
            self._store_bom,
            lambda *args, **kwargs: self.persist_assessment_updates(*args, **kwargs),
            self.recreated_review_kept,
        )

    def _ensure_directories(self) -> None:
        os.makedirs(self.base_path, exist_ok=True)

    def _read_document(self, ref: DocumentRef, default: Any = None) -> Any:
        value = self.store.read(ref)
        return default if value is MISSING else value

    def _persist_document(self, ref: DocumentRef, data: Any) -> None:
        self.store.write(ref, data)

    def _projects_ref(self) -> DocumentRef:
        return DocumentRef(KIND_PROJECTS)

    def _pending_path(self) -> str:
        return os.path.join(self.base_path, "pending_updates.json")

    def _findings_ref(self, project_uuid: str) -> DocumentRef:
        return DocumentRef(KIND_FINDINGS, project_uuid)

    def _projects_meta_ref(self) -> DocumentRef:
        return DocumentRef(KIND_METADATA, name="projects_meta")

    @staticmethod
    def _empty_cache_meta() -> dict[str, Any]:
        return {
            "fully_cached": False,
            "last_refreshed_at": None,
            "projects_refreshed_at": None,
            "revision": 0,
            "project_revisions": {},
            "source_revisions": {},
        }

    def _read_startup_cache_state(self) -> dict[str, Any]:
        default = self._empty_cache_meta()
        return self._read_document(self._projects_meta_ref(), default) or default

    def _install_startup_cache_state(self, meta: dict[str, Any]) -> None:
        self.cache_meta = meta
        self._invalidate_cache_status()

    def _save_projects_meta(self, meta: dict[str, Any]) -> None:
        self._persist_document(self._projects_meta_ref(), meta)

    def get_cache_status(self) -> dict[str, Any]:
        with self._cache_status_lock:
            now = time.monotonic()
            if (
                self._cache_status_snapshot is not None
                and now < self._cache_status_expires_at
            ):
                return copy.deepcopy(self._cache_status_snapshot)

            projects = self._load_project_cache(self._projects_ref(), []) or []
            active_count = len(self.active_project_uuids)

            stored = self.store.counts()
            cached_findings = stored["findings"]
            cached_boms = stored["boms"]
            cached_analyses = stored["analyses"]

            snapshot = {
                "fully_cached": self.cache_meta.get("fully_cached", False),
                "last_refreshed_at": self.cache_meta.get("last_refreshed_at"),
                "projects": len(projects),
                "active_projects": active_count,
                "cached_findings": cached_findings,
                "cached_boms": cached_boms,
                "cached_analyses": cached_analyses,
                **self.assessment_outbox.pending_summary(),
            }
            self._cache_status_snapshot = snapshot
            self._cache_status_expires_at = now + CACHE_STATUS_TTL_SECONDS
            return copy.deepcopy(snapshot)

    def get_runtime_stats(self) -> dict[str, Any]:
        """Return cheap in-process cache pressure counters for diagnostics."""
        return {
            # Retired document LRU. Keep numeric fields for older clients.
            "memory_entries": 0,
            "memory_entry_limit": 0,
            "dirty_entries": 0,
            "write_pending": False,
            "write_errors": 0,
            "named_project_queries": len(self.project_query_cache),
            "named_project_query_limit": self.project_query_cache_max_entries,
            "active_projects": len(self.active_project_uuids),
        }

    def get_cached_project_versions(self) -> list[dict[str, Any]]:
        """The stored Dependency-Track project list, plus the versions mosa
        holds data of that the list no longer names (known by their UUID
        only). The versions of local backends are not among them; see
        ``local_project_versions``."""
        projects = self._load_project_cache(self._projects_ref(), []) or []
        versions_by_uuid: dict[str, dict[str, Any]] = {
            project.get("uuid"): project
            for project in projects
            if project.get("uuid")
        }
        local = {row["project_uuid"] for row in self.sync_state.local_versions()}

        for project_uuid in self.active_project_uuids:
            if project_uuid and project_uuid not in versions_by_uuid and project_uuid not in local:
                versions_by_uuid[project_uuid] = {
                    "uuid": project_uuid,
                    "name": project_uuid,
                    "version": "",
                }

        for project_uuid in self.store.project_uuids_with_findings():
            if project_uuid and project_uuid not in versions_by_uuid and project_uuid not in local:
                versions_by_uuid[project_uuid] = {
                    "uuid": project_uuid,
                    "name": project_uuid,
                    "version": "",
                }

        return list(versions_by_uuid.values())

    def local_project_versions(self) -> list[dict[str, Any]]:
        """The versions the local backends listed last, from the sync state,
        so no backend is asked. Each names its backend under ``mosaSource``."""
        return [
            {
                "uuid": row["project_uuid"],
                "name": row["product_name"],
                "version": row["version"] or "",
                "mosaSource": row["backend"],
            }
            for row in self.sync_state.local_versions()
            if not row["gone"]
        ]

    def get_followed_project_versions(self) -> list[dict[str, Any]]:
        """Every project version mosa follows, whichever backend holds it:
        for code that only needs a version's product name (events)."""
        return [*self.get_cached_project_versions(), *self.local_project_versions()]

    def get_cached_project_snapshot(
        self,
        project_uuid: str,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]] | None:
        findings = self._load_project_cache(self._findings_ref(project_uuid), None)
        if findings is None:
            return None

        # Overlay locally stored assessments so callers see the same analysis
        # state as the live project
        # view. Without this, a vulnerability assessed in mosa but whose cached
        # findings file predates that assessment still looks NOT_SET here and
        # would be incorrectly treated as "open" and re-queued for analysis.
        if self.feed_findings_on():
            findings = self._with_origins(project_uuid, findings)
        findings = self._overlay_local_analysis(project_uuid, findings)

        project_vulnerabilities = self._load_project_cache(
            self._project_vulns_ref(project_uuid),
            [],
        ) or []
        bom = self._load_project_cache(self._bom_ref(project_uuid), {}) or {}
        return findings, project_vulnerabilities, bom

    def _touch_cache_meta(
        self,
        *,
        project_uuids: set[str] | None = None,
        assessment_keys: Iterable[AssessmentKey] | None = None,
    ) -> None:
        """Note that stored data changed.

        ``assessment_keys`` says the change is a local assessment write of
        these findings, which the caller also patches into the live grouped
        snapshots. It then counts in ``project_revisions`` only. An empty
        ``assessment_keys`` is a change no snapshot shows a difference for
        (an export of a value already shown). Every other change also counts
        in ``source_revisions``, which decides whether a grouped snapshot has
        to be built again.
        """
        self._invalidate_cache_status()
        with self._cache_meta_lock:
            meta = self.cache_meta.copy()
            meta["last_refreshed_at"] = datetime.now(
                UTC
            ).isoformat()
            meta["revision"] = int(
                meta.get("revision") or 0
            ) + 1
            names = ["project_revisions"]
            if assessment_keys is None:
                names.append("source_revisions")
            for name in names:
                previous = meta.get(name)
                revisions = previous.copy() if isinstance(previous, dict) else {}
                meta[name] = revisions
                for project_uuid in project_uuids or set():
                    normalized_uuid = str(project_uuid or "").strip()
                    if normalized_uuid:
                        revisions[normalized_uuid] = (
                            int(revisions.get(normalized_uuid) or 0) + 1
                        )
            self._save_projects_meta(meta)
            self.cache_meta = meta
            keys = list(assessment_keys or ())
            if keys:
                with self._write_tracker_lock:
                    self._note_assessment_writes_locked(keys)

    # -- assessment writes that live snapshots still have to show ------------
    #
    # A local assessment write does not make a grouped snapshot outdated when
    # the snapshot is patched with it. Until that patch is confirmed, the
    # write is "unapplied": a snapshot built before it may not be reused.

    _UNAPPLIED_WRITES_LIMIT = 20000

    def _note_assessment_writes_locked(self, keys: Iterable[AssessmentKey]) -> None:
        self._assessment_write_seq += 1
        seq = self._assessment_write_seq
        for key in keys:
            if not (isinstance(key, tuple) and len(key) == 3 and all(key)):
                continue
            self._unapplied_assessment_writes.setdefault(str(key[0]), {})[
                (str(key[0]), str(key[1]), str(key[2]))
            ] = seq
        total = sum(len(v) for v in self._unapplied_assessment_writes.values())
        if total > self._UNAPPLIED_WRITES_LIMIT:
            # Forget them, and with them every snapshot built before now.
            self._unapplied_assessment_writes.clear()
            self._unapplied_writes_floor = seq

    def assessment_write_seq(self) -> int:
        """A number that grows with every local assessment write. A snapshot
        whose build started at this number contains every write up to it, so
        this waits for a write that is not committed yet: call it in a thread."""
        with self._cache_meta_lock:
            return self._assessment_write_seq

    def has_unapplied_assessment_writes(
        self, project_uuids: Iterable[str], *, after_seq: int
    ) -> bool:
        """Whether a snapshot of these project versions whose build started at
        ``after_seq`` lacks a local assessment write. Asked on the event loop."""
        with self._write_tracker_lock:
            if after_seq < self._unapplied_writes_floor:
                return True
            for project_uuid in project_uuids:
                pending = self._unapplied_assessment_writes.get(str(project_uuid))
                if pending and max(pending.values()) > after_seq:
                    return True
        return False

    def confirm_assessment_writes_applied(
        self, applied: Iterable[tuple[AssessmentKey, dict[str, Any]]]
    ) -> None:
        """The live snapshots now show these values (state, details,
        suppressed per finding). A write counts as applied only when the
        value shown is the one on record: an older value patched late does
        not hide a newer write."""
        for key, shown in applied:
            if not (isinstance(key, tuple) and len(key) == 3):
                continue
            key = (str(key[0]), str(key[1]), str(key[2]))
            with self._write_tracker_lock:
                seq = self._unapplied_assessment_writes.get(key[0], {}).get(key)
            if seq is None:
                continue
            overlay = self.assessment_outbox.get_overlay(key)
            if overlay is None:
                continue
            recorded = self.assessment_outbox._local_value(overlay)
            if (
                str(shown.get("state") or "NOT_SET") != str(recorded.get("state") or "NOT_SET")
                or str(shown.get("details") or "").strip()
                != str(recorded.get("details") or "").strip()
                or bool(shown.get("suppressed")) != bool(recorded.get("suppressed"))
            ):
                continue
            with self._write_tracker_lock:
                pending = self._unapplied_assessment_writes.get(key[0])
                # Written again meanwhile: that write is still unapplied.
                if pending is not None and pending.get(key) == seq:
                    del pending[key]
                    if not pending:
                        del self._unapplied_assessment_writes[key[0]]

    def get_cache_revision(self) -> int:
        with self._cache_meta_lock:
            return int(self.cache_meta.get("revision") or 0)

    def get_grouped_cache_revision(
        self,
        *,
        name: str = "",
        versions: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Return a stable revision limited to the grouped project's inputs."""
        selected_versions = versions
        if selected_versions is None:
            cached_versions = self._load_project_cache(self._projects_ref(), []) or []
            normalized_name = str(name or "").strip().lower()
            selected_versions = [
                project
                for project in cached_versions
                if not normalized_name
                or str(project.get("name") or "").strip().lower()
                == normalized_name
            ]

        version_fingerprint = sorted(
            (
                str(project.get("uuid") or ""),
                str(project.get("name") or ""),
                str(project.get("version") or ""),
                # The source's change hint for its components (ports.ChangeHints).
                str(change_hint(project, "bom") or ""),
                # Not lastRiskScore: every export changes it (ADR 0004).
                bool(project.get("active", True)),
            )
            for project in selected_versions
        )
        with self._cache_meta_lock:
            raw_project_revisions = self.cache_meta.get("project_revisions") or {}
            project_revisions = (
                raw_project_revisions
                if isinstance(raw_project_revisions, dict)
                else {}
            )
            revisions = [
                (project_uuid, int(project_revisions.get(project_uuid) or 0))
                for project_uuid, *_rest in version_fingerprint
                if project_uuid
            ]
        feeds = self.finding_origins_revision() if self.finding_origins_revision else None
        return {
            "feeds": repr(feeds),
            "versions": version_fingerprint,
            "project_revisions": revisions,
        }

    def get_grouped_source_revision(
        self,
        *,
        name: str = "",
        versions: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Like ``get_grouped_cache_revision``, without the local assessment
        writes that live snapshots are patched with. A change here means a
        grouped snapshot has to be built again."""
        revision = self.get_grouped_cache_revision(name=name, versions=versions)
        with self._cache_meta_lock:
            raw = self.cache_meta.get("source_revisions") or {}
            source = raw if isinstance(raw, dict) else {}
            revision["project_revisions"] = [
                (project_uuid, int(source.get(project_uuid) or 0))
                for project_uuid, _count in revision["project_revisions"]
            ]
        return revision

    def _project_list_is_stored(self) -> bool:
        """Whether a complete project list was read once. From then on the
        scheduler keeps it current and requests are served from the store."""
        return bool(
            self.cache_meta.get("fully_cached")
            and self.cache_meta.get("projects_refreshed_at")
        )

    def _save_project_list(self, projects: list[dict[str, Any]]) -> None:
        """Store a complete project list and that it is complete, or neither."""
        with self._document_transaction():
            self.cache_meta = {
                **self.cache_meta,
                "fully_cached": True,
                "projects_refreshed_at": datetime.now(UTC).isoformat(),
            }
            self._save_project_cache(self._projects_ref(), projects)

    def _invalidate_cache_status(self) -> None:
        with self._cache_status_lock:
            self._cache_status_snapshot = None
            self._cache_status_expires_at = 0.0
        self._notify_sync(self._cache_status_listeners)

    def add_project_list_listener(
        self,
        listener: Callable[[list[dict[str, Any]], list[dict[str, Any]]], None],
    ) -> None:
        """Be told ``(previous, current)`` after the stored project list was
        saved. Called synchronously; the listener must be quick."""
        self._project_list_listeners.append(listener)

    def add_source_state_listener(
        self,
        listener: Callable[[bool, BaseException | None], None],
    ) -> None:
        """Be told whether a project-list read from the source succeeded."""
        self._source_state_listeners.append(listener)

    def add_bom_listener(self, listener: Callable[[str], None]) -> None:
        """Be told the UUID of a version whose BOM was stored from the source."""
        self._bom_listeners.append(listener)

    def add_forget_listener(self, listener: Callable[[str], None]) -> None:
        """Be told the UUID of a version that was forgotten (its backend deleted it)."""
        self._forget_listeners.append(listener)

    def matches_changed(self, project_uuid: str) -> None:
        self._touch_cache_meta(project_uuids={project_uuid})

    def finding_ids(self, project_uuid: str) -> dict[str, str]:
        return self.store.finding_ids(project_uuid)

    def stored_findings(self, project_uuid: str) -> list[dict] | None:
        return self._load_project_cache(self._findings_ref(project_uuid), None)

    def stored_sources(self, project_uuid: str) -> tuple[list[dict], list[dict]]:
        """The imported findings and vulnerability records for a single review."""
        return (
            self.stored_findings(project_uuid) or [],
            self._load_project_cache(self._project_vulns_ref(project_uuid), []) or [],
        )

    def stored_bom(self, project_uuid: str) -> dict[str, Any] | None:
        """The BOM stored for a version, as last read; None when none is stored.
        It reads the store only, never the source."""
        bom = self._load_project_cache(self._bom_ref(project_uuid), None)
        return bom

    def add_cache_status_listener(self, listener: Callable[[], None]) -> None:
        """Be told that the cache status changed. Called on any thread, at
        times with the cache lock held; the listener must only set a flag."""
        self._cache_status_listeners.append(listener)

    @staticmethod
    def _notify_sync(listeners: list[Callable[..., None]], *args: Any) -> None:
        for listener in list(listeners):
            try:
                listener(*args)
            except Exception:
                logger.exception("Cache listener failed")

    def _project_vulns_ref(self, project_uuid: str) -> DocumentRef:
        return DocumentRef(KIND_PROJECT_VULNERABILITIES, project_uuid)

    def _bom_ref(self, project_uuid: str) -> DocumentRef:
        return DocumentRef(KIND_BOM, project_uuid)

    def _analysis_ref(
        self, project_uuid: str, component_uuid: str, vulnerability_uuid: str,
    ) -> DocumentRef:
        return DocumentRef(KIND_ANALYSIS, project_uuid, component_uuid, vulnerability_uuid)

    def _import_legacy_pending_updates(self) -> None:
        legacy_pending = _read_json(self._pending_path(), []) or []
        imported = self.assessment_outbox.import_legacy(legacy_pending)
        if imported:
            logger.info(
                "Imported %d legacy pending assessment update(s) into SQLite",
                imported,
            )

    def _release_instance(self) -> None:
        claim, self._instance_claim = self._instance_claim, None
        release_instance(claim)

    def reset(self, base_path: str = None) -> None:
        self.store.close()
        self._release_instance()
        if base_path:
            self.base_path = base_path
        self.lock = asyncio.Lock()
        self.active_project_uuids = set()
        self.project_query_cache = OrderedDict()
        self._cache_meta_lock = threading.RLock()
        self.cache_meta = {
            "fully_cached": False,
            "last_refreshed_at": None,
            "projects_refreshed_at": None,
            "revision": 0,
            "project_revisions": {},
            "source_revisions": {},
        }
        self._assessment_write_seq = 0
        self._unapplied_writes_floor = 0
        self._unapplied_assessment_writes = {}
        self._inflight_fetches = {}
        self._cache_status_lock = threading.RLock()
        self._cache_status_snapshot = None
        self._cache_status_expires_at = 0.0
        self._assessment_sync_lock = asyncio.Lock()
        self._assessment_sync_wakeup = asyncio.Event()
        self._open_stores()

    async def _singleflight_fetch(
        self,
        key: tuple[str, ...],
        loader: Callable[[], Awaitable[Any]],
    ) -> Any:
        """Share one upstream fetch without sharing its mutable result."""
        async with self.lock:
            task = self._inflight_fetches.get(key)
            if task is None:
                task = asyncio.create_task(loader())
                self._inflight_fetches[key] = task

                def cleanup(completed: asyncio.Task[Any]) -> None:
                    asyncio.create_task(self._remove_inflight_fetch(key, completed))

                task.add_done_callback(cleanup)

        try:
            result = await asyncio.shield(task)
        finally:
            if task.done():
                await self._remove_inflight_fetch(key, task)
        return await asyncio.to_thread(copy.deepcopy, result)

    def cancel_inflight_fetches(
        self, project_uuids: Iterable[str] | None = None
    ) -> list[asyncio.Task[Any]]:
        """The shared upstream reads are shielded from their callers'
        cancellation: at shutdown the background loop cancels them itself
        before its client closes, and a person's cancel of a version sync
        cancels that version's reads (``project_uuids``; keys whose second
        part is the project). Returns them, to be awaited."""
        wanted = None if project_uuids is None else {str(uuid) for uuid in project_uuids}
        tasks = [
            task
            for key, task in self._inflight_fetches.items()
            if not task.done()
            and (wanted is None or (len(key) > 1 and str(key[1]) in wanted))
        ]
        for task in tasks:
            task.cancel()
        return tasks

    async def _remove_inflight_fetch(
        self,
        key: tuple[str, ...],
        task: asyncio.Task[Any],
    ) -> None:
        async with self.lock:
            if self._inflight_fetches.get(key) is task:
                self._inflight_fetches.pop(key, None)

    def load_persisted_runtime_state(self) -> None:
        self._report_legacy_import()
        self._install_startup_cache_state(self._read_startup_cache_state())

    async def flush_cache_writes(self) -> None:
        """Compatibility for integrations. All writes have committed on return."""

    async def close(self) -> None:
        await self.flush_cache_writes()
        self.store.close()
        self._release_instance()

    @contextmanager
    def _document_transaction(self):
        """Keep the previous revision visible if SQLite fails at commit."""
        with self._cache_meta_lock:
            previous = self.cache_meta
            try:
                with self.store.transaction():
                    yield
            except BaseException:
                self.cache_meta = previous
                raise

    def _save_project_cache(
        self,
        path: DocumentRef,
        data: Any,
        *,
        project_uuid: str | None = None,
        assessment_keys: Iterable[AssessmentKey] | None = None,
    ) -> bool:
        with self._document_transaction():
            previous = self._read_document(path, MISSING)
            if (same_findings(previous, data) if path.kind == KIND_FINDINGS else previous == data):
                if path.kind == KIND_PROJECTS:
                    self._save_projects_meta(self.cache_meta)
                return False
            self._persist_document(path, data)
            project = project_uuid or path.project_uuid
            self._touch_cache_meta(
                project_uuids={project} if project else None, assessment_keys=assessment_keys,
            )
            return True

    def _load_project_cache(self, ref: DocumentRef, default: Any = None) -> Any:
        return self._read_document(ref, default)

    def _report_legacy_import(self) -> None:
        outbox_report = self.assessment_outbox.legacy_import_report
        if outbox_report:
            self.assessment_outbox.legacy_import_report = None
            logger.warning("%s", outbox_report)
        imported, self._legacy_import_report = self._legacy_import_report, None
        if imported:
            logger.warning(
                "Imported the JSON cache in %s into the local database %s: %s. "
                "The JSON files are no longer read and can be removed once "
                "the database is verified.",
                self.base_path,
                self.store.path,
                ", ".join(f"{count} {name}" for name, count in imported.items()),
            )

    async def initialize(self) -> None:
        self._report_legacy_import()
        meta = await asyncio.to_thread(self._read_startup_cache_state)
        async with self.lock:
            self._install_startup_cache_state(meta)

    def _project_exchange(self, project_uuid: str) -> ExchangeGate:
        """Per project: export writes run together, a findings read runs
        alone. Created on first use, in the event loop's thread."""
        gates = self.__dict__.setdefault("_exchange_gates", {})
        gate = gates.get(project_uuid)
        if gate is None:

            def drop() -> None:
                if gates.get(project_uuid) is gate:
                    del gates[project_uuid]

            gate = gates[project_uuid] = ExchangeGate(on_idle=drop)
        return gate

    def attach_scheduler(self, scheduler: Any) -> None:
        """The app's ``SourceSync`` (ADR 0004 step 5), which owns every
        background read of the source."""
        self.scheduler = scheduler

    def read_budget(self) -> ReadBudget:
        """One cap on the version-range reads for a scheduler pass."""
        return ReadBudget(self.fixed_versions_reads_per_cycle)

    async def background_sync_loop(self) -> None:
        from .source_sync import SourceSync

        scheduler = self.scheduler or SourceSync(self)
        settings = DTSettings()
        async with DTClient(
            settings.api_url, api_key=settings.api_key,
            allow_http=settings.MOSA_DT_ALLOW_HTTP,
        ) as client:
            await scheduler.run(client, wakeup=self._assessment_sync_wakeup)

    async def _refresh_project_list(self, client: VulnerabilitySource) -> None:
        try:
            projects = await client.get_projects("")
            async with self.lock:
                previous = await asyncio.to_thread(self._load_project_cache, self._projects_ref(), []) or []
                await asyncio.to_thread(self._save_project_list, projects)
                self.project_query_cache.clear()
            await self.flush_cache_writes()
            self._record_sync_state(self.sync_state.record_project_list, projects)
            self._notify_sync(self._project_list_listeners, previous, projects)
            self._notify_sync(self._source_state_listeners, True, None)
        except Exception as exc:
            self._notify_sync(self._source_state_listeners, False, exc)
            logger.debug("Failed to refresh project list: %s", type(exc).__name__)

    async def record_local_versions(self) -> None:
        """Record the versions of every local backend in the sync state,
        beside Dependency-Track's (``_refresh_project_list``): new versions
        get a row, deleted ones are marked gone, and each row takes the
        change hints the backend gives now. A backend that cannot be listed
        keeps its rows as they are; the others are still recorded."""
        for backend in self.local_backends:
            try:
                versions = await backend.get_projects()
            except Exception as exc:
                logger.warning(
                    "Could not list the versions of the %s backend: %s",
                    backend.key, type(exc).__name__,
                )
                continue
            self._record_sync_state(
                self.sync_state.record_project_list, versions, backend=backend.key
            )

    async def local_owners(self, project_uuids: Iterable[str]) -> dict[str, ProjectBackend]:
        """Of these project versions, the ones a local backend holds, each
        with its backend. Every other version is Dependency-Track's.

        A version is a local backend's when the backend lists it now, or
        when the sync state remembers that it did (a version deleted since).
        So an assessment of a direct version is never sent to
        Dependency-Track, also not after the version was deleted (ADR 0038,
        decision 7). A backend that cannot be listed raises: the caller
        must not guess whose a version is."""
        wanted = {str(uuid) for uuid in project_uuids if uuid}
        if not wanted or not self.local_backends:
            return {}
        by_key = {backend.key: backend for backend in self.local_backends}
        owners = {}
        for project_uuid in wanted:
            row = self.sync_state.row(project_uuid)
            if row and row["backend"] in by_key:
                owners[project_uuid] = by_key[row["backend"]]
                continue
            for backend in self.local_backends:
                if await backend.owns(project_uuid):
                    owners[project_uuid] = backend
                    break
        return owners

    async def forget_project_version(self, project_uuid: str) -> None:
        """Forget what was read of a project version its backend deleted.

        The stored findings, vulnerability records, BOM and per-finding
        analyses are removed, and the sync row is marked gone
        (``SyncStateStore.forget``). Nothing of a deleted SBOM can be read
        from the store by its UUID after that, and a version created again
        under the same UUID starts with a first import. The assessment
        records and the record of what happened to its findings stay: they
        are mosa's record, not a copy of the backend's data."""
        reads = self.cancel_inflight_fetches([project_uuid])
        if reads:
            await asyncio.wait(reads, timeout=5.0)
        async with self.lock:
            await asyncio.to_thread(self.store.delete_project_version, project_uuid)
        await asyncio.to_thread(self._notify_sync, list(self._forget_listeners), project_uuid)
        self._record_sync_state(self.sync_state.forget, project_uuid)
        async with self.lock:
            self._invalidate_cache_status()
            await asyncio.to_thread(self._touch_cache_meta, project_uuids={project_uuid})

    async def refresh_project(
        self,
        project_uuid: str,
        client: VulnerabilitySource,
        *,
        fixed_versions_budget: ReadBudget | None = None,
    ) -> None:
        """Read a project version again from the source, in the background.

        The last step reads the version ranges of its vulnerabilities that
        are missing or stale, for the VDR's recommendation; its failure does
        not fail the refresh.
        """
        await self.source_findings(client, project_uuid, refresh=True)
        await self.get_project_vulnerabilities(client, project_uuid, refresh=True)
        await self.get_bom(client, project_uuid, refresh=True)
        try:
            await self.refresh_fixed_versions(
                client, project_uuid, budget=fixed_versions_budget
            )
        except Exception as exc:
            logger.warning(
                "Failed to read the fixed versions of project %s: %s", project_uuid, type(exc).__name__
            )

    async def refresh_fixed_versions(
        self,
        client: Any,
        project_uuid: str,
        *,
        budget: ReadBudget | None = None,
    ) -> int:
        """Read the version ranges of the project's vulnerabilities that have
        no recommendation and are missing or stale in the local database.

        Background only: an export reads the stored rows and never calls
        the source. The rows are shared by all projects, and one read per
        vulnerability is in flight at a time. Returns the number of reads.
        """
        # The scheduler passes its budgeted wrapper (source_sync.LimitedSource),
        # whose methods a protocol check cannot see: check what it wraps.
        if not isinstance(getattr(client, "_source", client), AffectedVersionSource):
            return 0
        async with self.lock:
            records = await asyncio.to_thread(self._load_project_cache,
                self._project_vulns_ref(project_uuid), None
            )
        wanted: dict[tuple[str, str], str] = {}
        for record in records if isinstance(records, list) else []:
            if not isinstance(record, dict):
                continue
            source = str(record.get("source") or "").strip()
            vuln_id = str(record.get("vulnId") or "").strip()
            if source and vuln_id and not str(record.get("recommendation") or "").strip():
                wanted[(source, vuln_id)] = _updated_text(record.get("updated"))
        if not wanted:
            return 0
        rows = await asyncio.to_thread(self.store.fixed_version_entries, wanted)
        now = datetime.now(UTC)
        ttl = timedelta(days=self.fixed_versions_refresh_days)
        due = sorted(
            (
                key for key in wanted
                if fixed_versions_due(rows.get(key), wanted[key], now, ttl)
            ),
            key=lambda key: fixed_versions_order(key, rows.get(key)),
        )
        if budget is None:
            budget = ReadBudget(self.fixed_versions_reads_per_cycle)
        due = due[: budget.take(len(due))]
        if not due:
            return 0
        semaphore = asyncio.Semaphore(FIXED_VERSIONS_CONCURRENCY)

        async def read(key: tuple[str, str]) -> None:
            async with semaphore:
                await self._singleflight_fetch(
                    ("fixed_versions", *key),
                    lambda: self._read_fixed_versions(client, key, wanted[key], ttl),
                )

        await asyncio.gather(*(read(key) for key in due))
        return len(due)

    async def _read_fixed_versions(
        self,
        client: Any,
        key: tuple[str, str],
        updated: str,
        ttl: timedelta,
    ) -> str:
        source, vuln_id = key
        # Another project may have read it since this one looked.
        rows = await asyncio.to_thread(self.store.fixed_version_entries, [key])
        now = datetime.now(UTC)
        if not fixed_versions_due(rows.get(key), updated, now, ttl):
            return "fresh"
        at = now.isoformat()
        try:
            answer = await client.get_vulnerability_affected(source, vuln_id)
            if answer is not None and not isinstance(answer, dict):
                raise TypeError("Unexpected answer for the affected versions")
        except Exception as exc:
            logger.info(
                "Could not read the affected versions of %s %s: %s", source, vuln_id, exc
            )
            await asyncio.to_thread(
                self.store.save_fixed_version_entry,
                source, vuln_id, status="failed", at=at,
            )
            return "failed"
        if answer is None:
            status, payload = "not_found", None
        else:
            status = "read"
            payload = slim_affected_components(answer.get("affectedComponents"))
        await asyncio.to_thread(
            self.store.save_fixed_version_entry,
            source, vuln_id, status=status, payload=payload,
            vuln_updated=updated, at=at,
        )
        return status

    async def get_projects(
        self, client: VulnerabilitySource, name: str | None = None
    ) -> list[dict[str, Any]]:
        async with self.lock:
            projects = await asyncio.to_thread(self._load_project_cache, self._projects_ref(), []) or []
            projects_meta = self.cache_meta
            full_list_is_stored = self._project_list_is_stored()

        if not name:
            # The scheduler re-reads the list every refresh interval; only a
            # list never read is fetched here (ADR 0004: no request-time read).
            if full_list_is_stored:
                return projects
            try:

                async def fetch_all_projects() -> list[dict[str, Any]]:
                    fresh_projects = await client.get_projects("")
                    async with self.lock:
                        previous = (
                            await asyncio.to_thread(self._load_project_cache, self._projects_ref(), [])
                            or []
                        )
                        await asyncio.to_thread(self._save_project_list, fresh_projects)
                        self.project_query_cache.clear()
                    self._record_sync_state(
                        self.sync_state.record_project_list, fresh_projects
                    )
                    self._notify_sync(
                        self._project_list_listeners, previous, fresh_projects
                    )
                    self._notify_sync(self._source_state_listeners, True, None)
                    return fresh_projects

                projects = await self._singleflight_fetch(
                    ("projects", "all"),
                    fetch_all_projects,
                )
                return projects
            except Exception as exc:
                self._notify_sync(self._source_state_listeners, False, exc)
                if projects:
                    logger.warning(
                        "Dependency-Track project list unavailable; using stale "
                        "cached project list with %d entries",
                        len(projects),
                    )
                    return projects
                raise

        if projects_meta.get("fully_cached"):
            return [
                project for project in projects
                if name.lower() in (project.get("name", "") or "").lower()
            ]

        if name in self.project_query_cache:
            self.project_query_cache.move_to_end(name)
            return await asyncio.to_thread(copy.deepcopy, self.project_query_cache[name])

        try:

            async def fetch_matching_projects() -> list[dict[str, Any]]:
                fresh_results = await client.get_projects(name)
                merged: list[dict[str, Any]] | None = None
                previous: list[dict[str, Any]] = []
                async with self.lock:
                    self.project_query_cache[name] = fresh_results
                    self.project_query_cache.move_to_end(name)
                    while (
                        len(self.project_query_cache)
                        > self.project_query_cache_max_entries
                    ):
                        self.project_query_cache.popitem(last=False)
                    if fresh_results:
                        current = await asyncio.to_thread(self._load_project_cache,
                            self._projects_ref(), []
                        ) or []
                        previous = list(current)
                        existing_uuids = {
                            project.get("uuid")
                            for project in current
                            if project.get("uuid")
                        }
                        merged = list(current)
                        for project in fresh_results:
                            if project.get("uuid") not in existing_uuids:
                                merged.append(project)
                        await asyncio.to_thread(self._save_project_cache, self._projects_ref(), merged)
                if merged is not None:
                    self._record_sync_state(
                        self.sync_state.record_project_list, merged, complete=False
                    )
                    self._notify_sync(
                        self._project_list_listeners, previous, merged
                    )
                return fresh_results

            results = await self._singleflight_fetch(
                ("projects", "query", name),
                fetch_matching_projects,
            )
        except Exception:
            cached_matches = [
                project
                for project in projects
                if name.lower() in (project.get("name", "") or "").lower()
            ]
            if cached_matches:
                logger.warning(
                    "Dependency-Track project search for %r unavailable; using "
                    "stale cached matches with %d entries",
                    name,
                    len(cached_matches),
                )
                return cached_matches
            raise
        return results

    async def source_findings(
        self, client: VulnerabilitySource, project_uuid: str, *, refresh: bool = False,
    ) -> list[dict[str, Any]]:
        """Only findings reported by the backend, before managed feed composition."""
        path = self._findings_ref(project_uuid)
        findings = None

        if not refresh:
            findings = await asyncio.to_thread(self._load_project_cache, path, None)

        if findings is None:

            async def fetch_findings() -> list[dict[str, Any]]:
                return (await self.import_findings(client, project_uuid)).findings

            findings = await self._singleflight_fetch(
                ("vulnerabilities", project_uuid),
                fetch_findings,
            )
        return findings

    async def get_vulnerabilities(
        self,
        client: VulnerabilitySource,
        project_uuid: str,
        cve: str | None = None,
        refresh: bool = False,
    ) -> list[dict[str, Any]]:
        source = await self.source_findings(client, project_uuid, refresh=refresh)
        return await asyncio.to_thread(self._review_rows, project_uuid, source, cve)

    def _review_rows(self, project_uuid: str, source: list[dict], cve: str | None) -> list[dict]:
        findings = self._overlay_local_analysis(project_uuid, self._with_origins(project_uuid, source))

        if cve:
            cve_upper = cve.upper()
            filtered = []
            for finding in findings:
                vuln = finding.get("vulnerability", {})
                if cve_upper in (vuln.get("vulnId") or "").upper() or cve_upper in (vuln.get("name") or "").upper():
                    filtered.append(finding)
                else:
                    for alias_obj in vuln.get("aliases", []):
                        for alias in alias_obj.values():
                            if isinstance(alias, str) and cve_upper in alias.upper():
                                filtered.append(finding)
                                break
                        else:
                            continue
                        break
            findings = filtered

        return findings

    def _routing_findings(self, project_uuid: str) -> list[dict[str, Any]] | None:
        path = self._findings_ref(project_uuid)
        stored = self._load_project_cache(path, None)
        if stored is None:
            return None
        try:
            return self._with_origins(project_uuid, stored)
        except MatchPending:
            # Positive source evidence remains usable. Unresolved keys stay held.
            return compose(stored, [], None)

    def _destinations(
        self, payloads: list[dict[str, Any]], native: set[str],
    ) -> dict[AssessmentKey, Destination]:
        keys = [key for payload in payloads if (key := assessment_key(payload))]
        routes = self.routing.classify(
            (key for key in keys if key[0] not in native), enabled=self.feed_findings_on(),
        )
        routes.update({key: Destination.LOCAL for key in keys if key[0] in native})
        return routes

    def _with_origins(self, project_uuid: str, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Join backend rows with the current persisted match on a worker thread."""
        if self.finding_origins is None or not self.feed_findings_on():
            return compose(findings, [], None)
        if not findings and (self.sync_state.row(project_uuid) or {}).get("backend") == "direct":
            return []
        return self.finding_origins(project_uuid, findings)

    async def import_findings(
        self,
        client: VulnerabilitySource,
        project_uuid: str,
    ) -> FindingsImport:
        """Read a project's findings from the source and follow them.

        The assessments the source holds are compared with the record.
        Findings the source no longer has are kept as gone, with a reason,
        their records are retired, and an assessment of a replaced finding
        is carried over to its successor. Every read is acted on: a read
        taken while the source still re-analyses the project heals on the
        next one (``finding_lifecycle_services``).
        """
        path = self._findings_ref(project_uuid)
        fetch_started_at = datetime.now(UTC)
        # No export of this project's assessments between the read and its
        # classification: an export landing in between would leave the
        # source holding mosa's value before ``mark_synced`` records it as
        # exported, and the echo would count as a change in the source.
        async with self._project_exchange(project_uuid).read():
            try:
                fresh_findings, detail_reads = await self._read_findings_list(
                    client, project_uuid
                )
            except Exception as exc:
                self._record_sync_state(self.sync_state.record_failure, project_uuid, exc)
                raise
            self.last_analysis_reads[project_uuid] = detail_reads

            def classify():
                # Over the raw response, before anything of mosa's is read into it.
                findings_identity, analyses, analyses_index = findings_digests(fresh_findings)
                portfolio = portfolio_digest(fresh_findings)
                # Which analyses the source changed, and which are mosa's own
                # export coming back; against the record before this read is
                # merged into it.
                try:
                    analysis_origins = classify_analysis_changes(
                        self.sync_state.previous_analyses_index(project_uuid),
                        analyses_index,
                        fresh_findings,
                        lambda component_uuid, vulnerability_uuid: self._exported_value(
                            (project_uuid, component_uuid, vulnerability_uuid)
                        ),
                    )
                except Exception:
                    logger.exception("Failed to classify the analysis changes")
                    analysis_origins = {}
                return findings_identity, analyses, analyses_index, portfolio, analysis_origins

            findings_identity, analyses, analyses_index, portfolio, analysis_origins = await asyncio.to_thread(classify)
        await self._read_texts_without_state(client, project_uuid, fresh_findings)
        source_analyses = {
            key: finding.get("analysis")
            for finding in fresh_findings or []
            if isinstance(finding, dict)
            and (key := finding_analysis_key(project_uuid, finding))
        }
        await self._merge_source_assessments(source_analyses, fetch_started_at)
        await self._reopen_changed_inventory(project_uuid, fresh_findings)

        result = FindingsImport(
            findings=fresh_findings,
            read_at=fetch_started_at.isoformat(),
        )
        plan = None
        if isinstance(fresh_findings, list):
            plan = await self.finding_import.follow(
                client, project_uuid, fresh_findings, source_analyses,
                fetch_started_at,
            )
            result.went = dict(plan.presence.went)
            result.returned = plan.presence.returned
            result.carried_over = [carry.target for carry in plan.carried]
            result.not_carried = plan.carry.not_carried
            # Before the overlay, which shows why a finding went.
            await asyncio.to_thread(
                self.finding_lifecycle.record_read,
                project_uuid,
                [plan.presence.rows[key] for key in plan.presence.changed],
            )

        def commit_findings():
            with self._cache_meta_lock:
                restored = self._restore_recreated_finding_assessments(project_uuid, fresh_findings)
                rows = self._overlay_local_analysis(project_uuid, restored)
                # Delivery changes independently. The outbox supplies its current
                # status at review time, including a concurrent acknowledgement.
                snapshot = [self.assessments.snapshot_row(row) for row in rows]
                self._save_project_cache(path, snapshot, project_uuid=project_uuid)
                return rows

        fresh_findings = await asyncio.to_thread(commit_findings)
        result.findings = fresh_findings
        self._record_sync_state(
            self.sync_state.record_read,
            project_uuid,
            KIND_FINDINGS,
            (findings_identity, analyses),
            at=fetch_started_at.isoformat(),
            analyses_index=analyses_index,
            origins=analysis_origins,
            portfolio=portfolio,
        )
        echoes = [
            (project_uuid, *key.split(":", 1))
            for key in (analysis_origins or {}).get(ORIGIN_EXPORT_ECHO, [])
        ]
        if echoes:
            # The source now holds mosa's own export: nothing changed here.
            await self._notify_assessments_changed(
                echoes, value_changed=False, origin=ORIGIN_EXPORT_ECHO
            )
        if plan is not None:
            await asyncio.to_thread(
                self.finding_lifecycle.record_read, project_uuid, [], read_summary(plan)
            )
            changed = sorted(
                set(plan.retired)
                | {carry.target for carry in plan.carried}
                | {key for carry in plan.carried for key in carry.candidates}
            )
            if changed:
                async with self.lock:
                    self._invalidate_cache_status()
                    await asyncio.to_thread(self._touch_cache_meta, project_uuids={project_uuid})
                await self._notify_assessments_changed(changed)
        return result

    async def _reopen_changed_inventory(self, project_uuid: str, fresh_findings: list[Any]) -> None:
        """A direct approval is only current for the inventory it reviewed."""
        direct = [
            finding for finding in fresh_findings
            if isinstance(finding, dict) and _is_direct_finding(finding)
            and finding.get("mosaInventoryFingerprint")
        ]
        if not direct:
            return
        previous = {
            finding_analysis_key(project_uuid, finding): finding.get("mosaInventoryFingerprint")
            for finding in await asyncio.to_thread(self._load_project_cache, self._findings_ref(project_uuid), []) or []
            if isinstance(finding, dict)
        }
        changed = [
            key for finding in direct
            if (key := finding_analysis_key(project_uuid, finding)) is not None
            and previous.get(key) != finding["mosaInventoryFingerprint"]
        ]
        if not changed:
            return
        identities = [
            dict(zip(("project_uuid", "component_uuid", "vulnerability_uuid"), key, strict=True))
            for key in changed
        ]
        stored = await asyncio.to_thread(self.get_cached_assessments, identities)
        from .assessment_scopes import has_pending_review_marker

        payloads = []
        expected = {}
        for key, identity, record in zip(changed, identities, stored, strict=True):
            details = record["details"]
            if record["state"] == "NOT_SET" and not details:
                continue
            if (has_pending_review_marker(details) and without_active_approval(details) == details
                    and not record["suppressed"]):
                continue
            reopened = without_active_approval(details).rstrip()
            if not has_pending_review_marker(reopened):
                reopened = f"{reopened}\n\n[Status: Pending Review]".strip()
            payloads.append({
                **identity, "state": record["state"], "details": reopened, "suppressed": False,
            })
            expected[key] = int(record["revision"])
        if payloads:
            await self.persist_assessment_updates(
                payloads, expected_revisions=expected, origin="assessment-inventory-changed",
            )
            await self._notify_assessments_changed(list(expected), origin="assessment-inventory-changed")

    def _record_sync_state(self, record: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        """Record a read in the sync state; never fails the read itself."""
        try:
            record(*args, **kwargs)
        except Exception:
            logger.exception("Failed to record the sync state")

    def _exported_value(
        self, key: AssessmentKey
    ) -> tuple[str, str, bool] | None:
        """The value mosa last exported for a finding (``mark_synced``,
        ``note_exported``; the record's base), or ``None``. A source value
        equal to it is mosa's own export coming back (ADR 0004, "Echoes"),
        even when a newer local value is waiting for export."""
        overlay = self.assessment_outbox.get_overlay(key)
        if overlay is None:
            return None
        value = overlay.get("base")
        if not isinstance(value, dict):
            return None
        return (
            str(value.get("state") or "NOT_SET"),
            str(value.get("details") or ""),
            bool(value.get("suppressed")),
        )

    def exported_assessment(
        self, project_uuid: str, component_uuid: str, vulnerability_uuid: str
    ) -> tuple[str, str, bool] | None:
        """The last committed assessment for a direct finding, including suppression."""
        return self._exported_value((project_uuid, component_uuid, vulnerability_uuid))

    def _stored_bom_component(
        self, project_uuid: str, component_uuid: str
    ) -> dict[str, Any] | None:
        """What the stored BOM of a project version says of a component;
        each BOM is indexed once per call site's lifetime (startup)."""
        cache = self.__dict__.setdefault("_startup_bom_indexes", {})
        if project_uuid not in cache:
            try:
                cache[project_uuid] = index_bom(
                    self._load_project_cache(self._bom_ref(project_uuid), None)
                )
            except Exception:
                cache[project_uuid] = None
        index = cache[project_uuid]
        return index.components.get(component_uuid) if index is not None else None

    async def get_project_vulnerabilities(
        self,
        client: VulnerabilitySource,
        project_uuid: str,
        refresh: bool = False,
    ) -> list[dict[str, Any]]:
        path = self._project_vulns_ref(project_uuid)
        vulns = None
        if not refresh:
            vulns = await asyncio.to_thread(self._load_project_cache, path, None)
        if vulns is None:

            async def fetch_project_vulnerabilities() -> list[dict[str, Any]]:
                try:
                    fresh_vulns = await client.get_project_vulnerabilities(project_uuid)
                except Exception as exc:
                    self._record_sync_state(
                        self.sync_state.record_failure, project_uuid, exc
                    )
                    raise
                self._record_sync_state(
                    self.sync_state.record_read,
                    project_uuid,
                    KIND_VULNS,
                    (await asyncio.to_thread(vulns_digest, fresh_vulns),),
                )
                async with self.lock:
                    await asyncio.to_thread(self._save_project_cache,
                        path,
                        fresh_vulns,
                        project_uuid=project_uuid,
                    )
                return fresh_vulns

            return await self._singleflight_fetch(
                ("project_vulnerabilities", project_uuid),
                fetch_project_vulnerabilities,
            )
        return vulns

    def _store_bom(self, project: str, bom: dict | None) -> bool:
        changed = self._save_project_cache(self._bom_ref(project), bom, project_uuid=project)
        for listener in self._bom_listeners:
            listener(project)
        return changed

    async def get_bom(
        self,
        client: VulnerabilitySource,
        project_uuid: str,
        refresh: bool = False,
    ) -> dict[str, Any] | None:
        path = self._bom_ref(project_uuid)
        bom = None
        if not refresh:
            bom = await asyncio.to_thread(self._load_project_cache, path, None)
        if bom is None:

            async def fetch_bom() -> dict[str, Any] | None:
                try:
                    fresh_bom = await client.get_bom(project_uuid)
                except Exception as exc:
                    self._record_sync_state(
                        self.sync_state.record_failure, project_uuid, exc
                    )
                    raise
                self._record_sync_state(
                    self.sync_state.record_read,
                    project_uuid,
                    KIND_BOM,
                    (await asyncio.to_thread(bom_digest, fresh_bom),),
                )
                await asyncio.to_thread(self._store_bom, project_uuid, fresh_bom)
                return fresh_bom

            return await self._singleflight_fetch(
                ("bom", project_uuid),
                fetch_bom,
            )
        return bom

    async def get_analysis(
        self,
        client: VulnerabilitySource,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
        refresh: bool = False,
    ) -> dict[str, Any] | None:
        path = self._analysis_ref(project_uuid, component_uuid, vulnerability_uuid)
        analysis = None
        if not refresh:
            overlay = self.get_assessment_overlay(
                project_uuid,
                component_uuid,
                vulnerability_uuid,
            )
            if overlay is not None:
                return overlay
            analysis = await asyncio.to_thread(self._load_project_cache, path, None)
        if analysis is None:

            async def fetch_analysis() -> dict[str, Any] | None:
                previous_analysis = await asyncio.to_thread(self._load_project_cache, path, None)
                fetch_started_at = datetime.now(UTC)
                fresh_analysis = await client.get_analysis(
                    project_uuid=project_uuid,
                    component_uuid=component_uuid,
                    vulnerability_uuid=vulnerability_uuid,
                )
                if isinstance(fresh_analysis, dict):
                    await self._merge_source_assessments(
                        {
                            (
                                project_uuid,
                                component_uuid,
                                vulnerability_uuid,
                            ): fresh_analysis
                        },
                        fetch_started_at,
                    )
                fresh_analysis = self._merge_blank_source_analysis(
                    previous_analysis,
                    fresh_analysis,
                )
                async with self.lock:
                    await asyncio.to_thread(self._save_project_cache,
                        path,
                        fresh_analysis,
                        project_uuid=project_uuid,
                    )
                overlay = self.get_assessment_overlay(
                    project_uuid,
                    component_uuid,
                    vulnerability_uuid,
                )
                if overlay is not None:
                    return overlay
                if isinstance(fresh_analysis, dict):
                    fresh_analysis = dict(fresh_analysis)
                    fresh_analysis["mosaRevision"] = 0
                    fresh_analysis["mosaSyncStatus"] = "synced"
                return fresh_analysis

            return await self._singleflight_fetch(
                (
                    "analysis",
                    project_uuid,
                    component_uuid,
                    vulnerability_uuid,
                ),
                fetch_analysis,
            )
        return analysis

    async def export_cyclonedx(
        self,
        client: VulnerabilitySource,
        project_uuid: str,
        variant: str,
        *,
        assessment_source: str,
        property_prefix: str,
        tool_version: str = "",
        unowned_teams: tuple[str, ...] = (),
        ticket_prefixes: tuple[str, ...] = (),
    ) -> dict[str, Any] | None:
        """A CycloneDX document of one project version, from local state.

        ``inventory`` is the stored BOM; ``vdr`` adds every finding with its
        assessment in standard fields. ``None`` when the project has no BOM.
        """
        bom = await self.get_bom(client, project_uuid)
        if not isinstance(bom, dict) or not bom:
            return None
        findings = [
            finding
            for finding in await self.get_vulnerabilities(client, project_uuid)
            if isinstance(finding, dict)
        ]
        if variant == VARIANT_INVENTORY:
            return build_inventory(bom, findings, property_prefix=property_prefix)

        # A finding carries a summary of its vulnerability. The complete
        # records have every CVSS version, the dates, and the recommendation.
        advisories_read = True
        try:
            advisories = await self.get_project_vulnerabilities(client, project_uuid)
            if not isinstance(advisories, list):
                raise TypeError("Unexpected vulnerability records")
            findings = complete_findings(findings, advisories)
        except Exception as exc:
            advisories_read = False
            logger.warning(
                "CycloneDX export of %s without complete vulnerability records: %s",
                project_uuid,
                type(exc).__name__,
            )

        findings_read_at = self.store.snapshot_updated_at(
            DocumentRef(KIND_FINDINGS, project_uuid=project_uuid)
        )
        # Findings of the version gone now (two exports in a row agree), and
        # those that went at the last read.
        findings_gone = await asyncio.to_thread(
            self.finding_lifecycle.export_gone_summary,
            project_uuid,
            self.assessment_outbox,
        )
        # Findings a person confirmed to be the same issue as another one
        # that no source names as their alias (mosa/same_issue.py).
        same_issue_as = confirmed_pairs(
            (
                await asyncio.to_thread(self.finding_lifecycle.presence, project_uuid)
            ).values()
        )

        def assemble() -> dict[str, Any]:
            # The version ranges as the background read stored them; an
            # export never asks the source for them.
            fixed_versions = self.store.fixed_version_entries(
                {
                    (
                        str((finding.get("vulnerability") or {}).get("source") or ""),
                        str((finding.get("vulnerability") or {}).get("vulnId") or ""),
                    )
                    for finding in findings
                }
            )
            assessments = []
            incomplete = 0
            for finding in findings:
                analysis = finding.get("analysis")
                if _is_incomplete_source_assessment(analysis):
                    incomplete += 1
                value = _source_assessment_value(analysis)
                assessments.append(
                    parse_assessment(
                        value["state"],
                        # The document is of one project version: the blocks
                        # that decide it (ADR 0033).
                        decisive_details(value["details"], Version(project_uuid)),
                        value["suppressed"],
                    )
                )
            document = build_vdr(
                bom,
                findings,
                assessments,
                assessment_source=assessment_source,
                property_prefix=property_prefix,
                tool_version=tool_version,
                unowned_teams=unowned_teams,
                ticket_prefixes=ticket_prefixes,
                findings_read_at=findings_read_at or "",
                fixed_versions=fixed_versions,
                findings_gone=findings_gone,
                same_issue_as=same_issue_as,
            )
            if not advisories_read:
                # Ratings, dates, and recommendations are those of the
                # findings alone: say so.
                document["metadata"]["properties"].append(
                    {
                        "name": f"{property_prefix}:export_advisory_records",
                        "value": "unavailable",
                    }
                )
            if incomplete:
                # Assessed findings whose text could not be read from the
                # source: say so instead of exporting them as if empty.
                document["metadata"]["properties"].append(
                    {
                        "name": f"{property_prefix}:export_incomplete_findings",
                        "value": str(incomplete),
                    }
                )
            return document

        return await asyncio.to_thread(assemble)

    async def _read_findings_list(
        self, client: VulnerabilitySource, project_uuid: str
    ) -> tuple[Any, int]:
        """A version's findings with complete analyses, and how many
        analyses had to be read one by one.

        A source that can leave the details out (``analysis_details=False``)
        lists each analysis with its state and suppression only. Where that
        equals the value mosa last saw in the source or last exported for the
        finding, the details come from that record: the source still holds
        them, so reading them again costs a request and tells nothing new.
        Only the other assessed findings are read one by one: those mosa has
        no record of (adoption) and those whose state or suppression changed
        in the source. A change of the details alone in the source is seen
        by the safety re-read, which reads every assessment
        (``FULL_ANALYSIS_DETAILS``; ADR 0004, "Analysis details").
        """
        try:
            parameters = inspect.signature(client.get_vulnerabilities).parameters
        except (TypeError, ValueError):
            parameters = {}
        if "analysis_details" not in parameters or FULL_ANALYSIS_DETAILS.get():
            return await client.get_vulnerabilities(project_uuid, cve=None), 0
        findings = await client.get_vulnerabilities(
            project_uuid, cve=None, analysis_details=False
        )
        if not isinstance(findings, list):
            return findings, 0
        wanted: list[tuple[dict[str, Any], tuple[str, str, str]]] = []
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            key = finding_analysis_key(project_uuid, finding)
            listed = finding.get("analysis")
            listed = listed if isinstance(listed, dict) else {}
            state = str(
                listed.get("analysisState") or listed.get("state") or "NOT_SET"
            )
            suppressed = _get_analysis_suppressed(listed)
            if key is None or (
                state == "NOT_SET" and not suppressed
            ) or any(
                name in listed
                for name in ("analysisDetails", "analysis_details", "detail")
            ):
                continue  # nothing assessed, or the list already has it all
            known = self._known_source_value(key, state, suppressed)
            if known is not None:
                finding["analysis"] = {**listed, "analysisDetails": known}
                continue
            wanted.append((finding, key))
        batch_size = 20
        for start in range(0, len(wanted), batch_size):
            batch = wanted[start : start + batch_size]
            results = await asyncio.gather(
                *[
                    client.get_analysis(
                        project_uuid=key[0],
                        component_uuid=key[1],
                        vulnerability_uuid=key[2],
                    )
                    for _finding, key in batch
                ],
                return_exceptions=True,
            )
            for (finding, key), analysis in zip(batch, results):
                if isinstance(analysis, BaseException):
                    logger.warning(
                        "Could not read the analysis of %s/%s in %s: %s",
                        key[1], key[2], project_uuid, type(analysis).__name__,
                    )
                    continue
                if isinstance(analysis, dict):
                    listed = finding.get("analysis")
                    finding["analysis"] = {
                        **(listed if isinstance(listed, dict) else {}),
                        **analysis,
                    }
        return findings, len(wanted)

    def _known_source_value(
        self, key: AssessmentKey, state: str, suppressed: bool
    ) -> str | None:
        """The details the source holds for a finding, when mosa knows them:
        the value it last read from the source or last exported, if that has
        the listed state and suppression; else ``None``."""
        overlay = self.assessment_outbox.get_overlay(key)
        if overlay is None:
            return None
        for value in (overlay.get("remote"), overlay.get("base")):
            if (
                isinstance(value, dict)
                and str(value.get("state") or "NOT_SET") == state
                and bool(value.get("suppressed")) == suppressed
            ):
                return str(value.get("details") or "")
        return None

    async def _read_texts_without_state(
        self,
        client: VulnerabilitySource,
        project_uuid: str,
        findings: Any,
    ) -> None:
        """Read the text of findings that are recorded with a text and no state.

        The findings list carries the text of assessed findings only. Without
        this, the source would seem to have dropped the text of such a record
        at every import, and the record would be exported again and again.
        """
        if not isinstance(findings, list):
            return
        wanted = await asyncio.to_thread(
            self.assessment_outbox.keys_with_text_and_no_state, project_uuid
        )
        if not wanted:
            return
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            key = finding_analysis_key(project_uuid, finding)
            if key not in wanted:
                continue
            listed = finding.get("analysis")
            if isinstance(listed, dict) and (
                _get_analysis_state(listed) != "NOT_SET" or _get_analysis_details(listed)
            ):
                continue  # the list already says what the source holds
            try:
                analysis = await client.get_analysis(
                    project_uuid=key[0],
                    component_uuid=key[1],
                    vulnerability_uuid=key[2],
                )
            except Exception as exc:
                logger.warning(
                    "Could not read the analysis of %s/%s in %s: %s",
                    key[1], key[2], project_uuid, type(exc).__name__,
                )
                continue
            if isinstance(analysis, dict):
                finding["analysis"] = {
                    **(listed if isinstance(listed, dict) else {}),
                    **analysis,
                }

    async def _merge_source_assessments(
        self,
        source_analyses: dict[AssessmentKey, Any],
        fetch_started_at: datetime,
    ) -> None:
        """Compare assessments just read from the source with the local record.

        The local database is the record. An assessment the source holds for
        a finding without a local record is adopted once; after that the
        source never changes local state. Where it holds something else, the
        local value is exported again.
        """
        remote = {
            key: _source_assessment_value(analysis)
            for key, analysis in source_analyses.items()
            if not _is_incomplete_source_assessment(analysis)
        }
        if not remote:
            return
        outcomes = await asyncio.to_thread(
            self.assessment_outbox.reconcile_remote,
            remote,
            fetched_at=fetch_started_at,
            retry_delay=export_retry_delay_seconds,
        )
        if not any(outcomes.values()):
            return
        logger.info(
            "Compared source assessments: %s",
            ", ".join(
                f"{len(keys)} {name}" for name, keys in outcomes.items() if keys
            ),
        )
        # Adopting a value does not change what is shown for the finding.
        changed = {
            key
            for name, keys in outcomes.items()
            if name != "adopted"
            for key in keys
        }
        if not changed:
            return
        async with self.lock:
            self._invalidate_cache_status()
            await asyncio.to_thread(self._touch_cache_meta, project_uuids={key[0] for key in changed})
        self._assessment_sync_wakeup.set()
        await self._notify_assessments_changed(sorted(changed), origin="dt")

    def wake_sync(self) -> None:
        """Let the background sync loop run its next pass now (a request)."""
        self._assessment_sync_wakeup.set()

    def add_assessment_change_listener(
        self,
        listener: Callable[..., None],
    ) -> None:
        """Be told when a merge changed local assessments outside a save, so
        views built from them can follow. Called on a worker thread as
        ``listener(keys, value_changed=..., origin=...)``; ``value_changed``
        is False when only the sync status changed (an export); ``origin`` is
        ``local``, ``dt`` (the source changed it) or ``export_echo`` (the
        source now holds mosa's own export; nothing changed here)."""
        self._assessment_change_listeners.append(listener)

    async def _notify_assessments_changed(
        self,
        keys: list[AssessmentKey],
        *,
        value_changed: bool = True,
        origin: str = "local",
    ) -> None:
        for listener in list(self._assessment_change_listeners):
            try:
                await asyncio.to_thread(
                    listener, keys, value_changed=value_changed, origin=origin
                )
            except Exception:
                logger.exception("Assessment change listener failed")

    def list_export_queue(self, *, include_texts: bool = True) -> list[dict[str, Any]]:
        """Local assessments not yet in the source, oldest first, with what
        is needed to review them before exporting."""
        entries = self.assessment_outbox.pending_export_rows(include_texts=include_texts)
        if not entries:
            return []
        # The versions of every backend: an entry of a direct version is not
        # shown as one of a deleted project.
        projects = {
            project.get("uuid"): project
            for project in [
                *(self._load_project_cache(self._projects_ref(), []) or []),
                *self.local_project_versions(),
            ]
            if isinstance(project, dict)
        }
        keys = [(row["project_uuid"], row["component_uuid"], row["vulnerability_uuid"]) for row in entries]
        described = self.store.describe_findings(keys)
        remembered = self.store.describe_projects(key[0] for key in keys if key[0] not in projects)
        for entry, key in zip(entries, keys):
            project = projects.get(key[0]) or remembered.get(key[0]) or {}
            finding = described.get(key) or {}
            entry.update(
                project_known=key[0] in projects,
                project_last_seen_at=None if key[0] in projects else project.get("last_seen_at"),
                project_name=project.get("name"),
                project_version=project.get("version"),
                component_name=finding.get("component_name"),
                component_version=finding.get("component_version"),
                vulnerability_id=finding.get("vuln_id"),
            )
        return entries

    def get_assessment_history(self, project_uuid: str, component_uuid: str, vulnerability_uuid: str, *, limit: int=50) -> list[dict[str, Any]]:
        return self.assessments.get_assessment_history(project_uuid, component_uuid, vulnerability_uuid, limit=limit)

    def unknown_component_records(self, project_uuid: str) -> dict[str, dict[str, Any]]:
        return self.assessments.unknown_component_records(project_uuid)

    def get_ticket_histories(self) -> dict[AssessmentKey, list[dict[str, Any]]]:
        return self.assessments.get_ticket_histories()

    def get_assessment_fields(self, project_uuid: str, component_uuid: str, vulnerability_uuid: str) -> dict[str, Any] | None:
        return self.assessments.get_assessment_fields(project_uuid, component_uuid, vulnerability_uuid)

    def get_assessment_overlay(self, project_uuid: str, component_uuid: str, vulnerability_uuid: str) -> dict[str, Any] | None:
        return self.assessments.get_assessment_overlay(project_uuid, component_uuid, vulnerability_uuid)

    def get_cached_assessments(self, instances: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return self.assessments.get_cached_assessments(instances)

    def get_cached_assessment_details(self, instances: list[dict[str, Any]]) -> list[str]:
        return self.assessments.get_cached_assessment_details(instances)

    def _overlay_local_analysis(self, project_uuid: str, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return self.assessments.overlay_local_analysis(project_uuid, findings)

    def _finding_cache_identity(
        self, finding: dict[str, Any]
    ) -> tuple[str, tuple[str, ...]] | None:
        component = finding.get("component", {}) or {}
        vulnerability = finding.get("vulnerability", {}) or {}

        component_identity = _component_cache_identity(component)
        vulnerability_identity = _vulnerability_cache_identity(vulnerability)
        if not component_identity or not vulnerability_identity:
            return None

        return component_identity, vulnerability_identity

    def _merge_blank_source_analysis(
        self,
        cached_analysis: dict[str, Any] | None,
        source_analysis: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        if _get_analysis_details(source_analysis):
            return source_analysis

        if not _has_meaningful_assessment(cached_analysis):
            return source_analysis

        return _mark_assessment_for_review(cached_analysis)

    def _restore_recreated_finding_assessments(
        self,
        project_uuid: str,
        findings: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Mark stored assessments of a finding for review where the source
        sent none, or changed a threat-model rescoring.

        Assessments of replaced findings are carried over from the record
        (``import_findings``), not from the previous snapshot.
        """
        if not findings:
            return findings

        read_analysis = self.assessments.project_analysis_reader(project_uuid)
        for finding in findings:
            source_analysis = finding.get("analysis") or {}
            analysis_key = finding_analysis_key(project_uuid, finding)
            if not analysis_key:
                continue

            current_path = self._analysis_ref(*analysis_key)
            current_cached_analysis = read_analysis(
                analysis_key[1], analysis_key[2], None
            )

            if _get_analysis_details(source_analysis):
                if _has_meaningful_assessment(current_cached_analysis):
                    changed, previous_score, current_score = _threadmodel_score_changed(
                        current_cached_analysis, source_analysis
                    )
                    if changed:
                        marked = _mark_assessment_for_review_with_threadmodel_change(
                            source_analysis, previous_score, current_score
                        )
                        self._save_project_cache(
                            current_path,
                            marked,
                            project_uuid=project_uuid,
                        )
                        finding["analysis"] = marked
                continue

            if _has_meaningful_assessment(current_cached_analysis):
                finding["analysis"] = _mark_assessment_for_review(current_cached_analysis)

        return findings

    async def queue_analysis_update(
        self, payload: dict[str, Any], replace: bool = False
    ) -> str:
        entries = await self.persist_assessment_updates(
            [payload],
            replace=replace,
        )
        return str(entries[0]["id"])

    async def persist_assessment_updates(
        self,
        payloads: list[dict[str, Any]],
        *,
        replace: bool = True,
        expected_revisions: dict[AssessmentKey, int] | None = None,
        author: str | None = None,
        origin: str = "user",
        seen: dict[AssessmentKey, dict[str, Any]] | None = None,
        supersedes: dict[AssessmentKey, list[AssessmentKey]] | None = None,
        expected_records: dict[AssessmentKey, int | None] | None = None,
        skip_changed: bool = False,
        evidence: dict[AssessmentKey, dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """Commit native revisions locally and queue changes that require delivery.

        ``seen`` is the value each change was made on top of, where the
        caller knows it. It is the reference for conflict detection on a
        first edit; without it the stored source value is used, which can be
        newer than what the author was looking at.

        ``supersedes`` names the records a value was carried over from; they
        become ``superseded`` in the same transaction. ``expected_records``
        and ``skip_changed`` guard against records that changed since the
        caller read them; see ``AssessmentOutboxStore.enqueue_many``.
        """
        if not payloads:
            return []
        if origin == "assessment-approval":
            await self._validate_approval_inventory(expected_revisions or {
                key: 0 for payload in payloads if (key := assessment_key(payload)) is not None
            })
        for payload in payloads:
            # Every writer's text gets the same layout here, in place, so the
            # caller reports what was stored.
            if isinstance(payload.get("details"), str):
                payload["details"] = canonical_assessment_text(
                    payload.get("state"), payload["details"], payload.get("suppressed")
                )
        native = set()
        if any(getattr(backend, "native_assessments", False) for backend in self.local_backends):
            owners = await self.local_owners(payload.get("project_uuid") for payload in payloads)
            native = {project for project, owner in owners.items() if getattr(owner, "native_assessments", False)}
        try:
            with trace_operation(
                "assessment_save",
                count=len(payloads),
                conflicts=(AssessmentOutboxConflictError, AssessmentRecordChangedError,
                           AssessmentRevisionConflictError),
            ):
                entries = await asyncio.to_thread(
                    self._enqueue_with_bases,
                    payloads,
                    seen or {},
                    native=native,
                    replace=replace,
                    expected_revisions=expected_revisions,
                    author=author,
                    origin=origin,
                    supersedes=supersedes,
                    expected_records=expected_records,
                    skip_changed=skip_changed,
                    evidence=evidence,
                )
        except AssessmentOutboxConflictError as exc:
            raise PendingUpdateExistsError(str(exc)) from exc
        if not entries:
            return []
        if skip_changed:
            # Only committed targets advance snapshot invalidation and write tracking.
            saved = {assessment_key(entry["payload"]) for entry in entries}
            payloads = [payload for payload in payloads if assessment_key(payload) in saved]
        # Review feedback can be carried forward by the store while holding
        # the write lock. Snapshot refresh and results must use that value.
        stored_details = {
            assessment_key(entry["payload"]): entry["payload"].get("details")
            for entry in entries
        }
        for payload in payloads:
            if assessment_key(payload) in stored_details:
                payload["details"] = stored_details[assessment_key(payload)]
        async with self.lock:
            self._invalidate_cache_status()
            # A local write: the caller patches the live snapshots with it
            # (``confirm_assessment_writes_applied``); until then a snapshot
            # built before it is not reused.
            await asyncio.to_thread(self._touch_cache_meta,
                project_uuids={
                    str(payload.get("project_uuid") or "").strip()
                    for payload in payloads
                    if str(payload.get("project_uuid") or "").strip()
                },
                assessment_keys=[
                    key for payload in payloads
                    if (key := assessment_key(payload)) is not None
                ],
            )
        self._assessment_sync_wakeup.set()
        if any(not getattr(backend, "native_assessments", False) for backend in self.local_backends):
            await self._export_local_entries([entry for entry in entries if entry.get("destination") != Destination.LOCAL])
        return entries

    async def _validate_approval_inventory(self, keys: Iterable[AssessmentKey]) -> None:
        """Check the current inventory for all direct versions being approved."""
        from .project_backends import DirectProjectBackend

        by_project: dict[str, set[AssessmentKey]] = {}
        for key in keys:
            by_project.setdefault(key[0], set()).add(key)
        for project, backend in (await self.local_owners(by_project)).items():
            if not isinstance(backend, DirectProjectBackend):
                continue
            stored = await asyncio.to_thread(self.stored_findings, project) or []
            reviewed = {
                finding_analysis_key(project, finding): finding.get("mosaInventoryFingerprint")
                for finding in stored if isinstance(finding, dict)
            }
            current = await backend.inventory_fingerprint(project)
            if current is None or any(reviewed.get(key) != current for key in by_project[project]):
                raise AssessmentInventoryChangedError(
                    "The direct project inventory changed. Reload the findings after the next check before approving."
                )

    def _enqueue_with_bases(
        self,
        payloads: list[dict[str, Any]],
        seen: dict[AssessmentKey, dict[str, Any]],
        native: set[str],
        **options: Any,
    ) -> list[dict[str, Any]]:
        """Queue local values, recording for each first-time edit what the
        source was last known to hold. A later import compares against it."""
        first_edits = [
            payload
            for payload in payloads
            if (key := assessment_key(payload)) is not None
            and self.assessment_outbox.get_overlay(key) is None
        ]
        bases = {
            assessment_key(payload): {
                "state": stored["state"],
                "details": stored["details"],
                "suppressed": stored["suppressed"],
            }
            for payload, stored in zip(
                first_edits, self.get_cached_assessments(first_edits)
            )
        }
        bases.update({key: value for key, value in seen.items() if key in bases})
        return self.assessment_outbox.enqueue_many(
            payloads, bases=bases, destinations=self._destinations(payloads, native), **options
        )

    async def queue_analysis_updates(
        self,
        payloads: list[dict[str, Any]],
        replace: bool = False,
    ) -> list[str]:
        """Persist and coalesce several writes in one SQLite transaction."""
        persisted_entries = await self.persist_assessment_updates(
            payloads,
            replace=replace,
        )
        return [str(entry["id"]) for entry in persisted_entries]

    async def remove_pending_update(self, update_id: str) -> None:
        await self.discard_exports([update_id])

    async def discard_exports(
        self,
        update_ids: list[str],
        *,
        author: str | None = None,
    ) -> list[AssessmentKey]:
        """Drop queued exports so they are never sent; see
        ``AssessmentOutboxStore.discard_many``."""
        keys = await asyncio.to_thread(
            self.assessment_outbox.discard_many, update_ids, author=author
        )
        if keys:
            async with self.lock:
                self._invalidate_cache_status()
                # The listeners bring the live snapshots in step.
                await asyncio.to_thread(self._touch_cache_meta,
                    project_uuids={key[0] for key in keys}, assessment_keys=keys
                )
            await self._notify_assessments_changed(keys)
        return keys

    async def export_if_automatic(self, client: AssessmentSink | None) -> bool:
        """The background export step. ``client`` is Dependency-Track, or
        ``None`` while it is unavailable.

        Recover legacy local revisions in every mode. Remote delivery
        runs only in automatic mode and with an available client."""
        automatic = client is not None and get_export_mode() == EXPORT_MODE_AUTO
        await self.flush_pending_updates(client if automatic else None)
        return automatic

    async def flush_pending_updates(
        self,
        client: AssessmentSink | None,
        *,
        update_ids: set[str] | None = None,
        manual: bool = False,
    ) -> set[str]:
        """Export due local assessments; ``update_ids`` limits it to a
        chosen subset. Manual requests bypass retry delays. Return only IDs
        whose source write was attempted; busy projects remain queued.

        Each assessment goes to the backend of its project version: a local
        backend's to that backend, every other one to ``client``
        (Dependency-Track). Without a client only the local backends'
        assessments are exported."""
        if client is not None:
            require_source_writes()
        run = ExportRun()
        if client is None and not self._local_exports_waiting():
            return run.attempted
        async with self._assessment_sync_lock:
            if manual:
                pending = await asyncio.to_thread(
                    self.assessment_outbox.list_pending, update_ids=update_ids
                )
            else:
                pending = await asyncio.to_thread(self.assessment_outbox.list_due)
                if update_ids is not None:
                    pending = [entry for entry in pending if entry["id"] in update_ids]
            local = await self.local_owners(_entry_project(entry) for entry in pending)
            run = await self._dispatch(pending, local, client)
        return run.attempted

    def _local_exports_waiting(self) -> bool:
        """Whether an assessment of a local backend's version waits for
        export. Asked every pass of the background loop, so it is cheap: it
        copies no queue entry and asks no backend, only the sync state. A
        queue that waits for a manual export costs one small query a pass."""
        if self.assessment_outbox.has_pending_destination(Destination.LOCAL):
            return True
        waiting = self.assessment_outbox.pending_projects()
        return bool(waiting) and any(
            row["project_uuid"] in waiting for row in self.sync_state.local_versions()
        )

    async def _export_local_entries(self, entries: list[dict[str, Any]]) -> None:
        """Export the entries of local backends right after they were
        recorded, in every export mode: mosa's record is the only copy of
        such an assessment, so there is no other system whose state a
        reviewer would want to check first. Each exported entry gets
        ``exported`` set.

        A failure does not fail the save. The assessment is recorded, its
        entry stays queued, and the background loop exports it
        (``export_if_automatic``)."""
        try:
            local = await self.local_owners(_entry_project(entry) for entry in entries)
            mine = [entry for entry in entries if _entry_project(entry) in local]
            if not mine:
                return
            run = await self._dispatch(mine, local, None)
            for entry in mine:
                entry["exported"] = assessment_key(entry.get("payload") or {}) in run.exported
        except Exception:
            logger.exception("Could not export the assessments of a local backend at once")

    async def _dispatch(
        self, entries: list[dict[str, Any]], local: dict[str, ProjectBackend], client: AssessmentSink | None,
    ) -> ExportRun:
        run = await self.exporter.dispatch(
            entries, local, client, enabled=self.feed_findings_on(),
            concurrency=_positive_int_env("MOSA_ASSESSMENT_SYNC_CONCURRENCY", 4),
        )
        self._invalidate_cache_status()
        if run.exported:
            await self.flush_cache_writes()
            await self._notify_assessments_changed(run.exported, value_changed=False)
        return run

    async def _record_delivery(self, payload: dict[str, Any]) -> None:
        # The store serializes document and revision writes together.
        await asyncio.to_thread(self._save_local_analysis, payload, exported=True)

    def _save_local_analysis(
        self, payload: dict[str, Any], *, exported: bool = False
    ) -> None:
        """Store what the source holds for a finding. ``exported`` says it is
        mosa's own value that just went out: the assessment shown does not
        change, only its sync status, which the caller reports to the
        assessment change listeners. It is not an unapplied write either: a
        snapshot that shows the value stays reusable; its sync status is
        patched when the export batch ends."""
        project_uuid = payload.get("project_uuid")
        component_uuid = payload.get("component_uuid")
        vulnerability_uuid = payload.get("vulnerability_uuid")
        if not (project_uuid and component_uuid and vulnerability_uuid):
            return

        analysis_data = {
            "analysisState": payload.get("state"),
            "analysisDetails": payload.get("details"),
            "isSuppressed": payload.get("suppressed", False),
        }
        self._save_project_cache(
            self._analysis_ref(project_uuid, component_uuid, vulnerability_uuid),
            analysis_data,
            project_uuid=project_uuid,
            # Not a source change: the value is the one already shown.
            assessment_keys=() if exported else None,
        )

    def _save_local_analyses(self, payloads: list[dict[str, Any]]) -> None:
        """Persist local overlays while updating cache metadata only once."""
        with self._document_transaction():
            self._write_analyses(payloads)

    def _write_analyses(self, payloads: list[dict[str, Any]]) -> None:
        changed_projects: set[str] = set()
        for payload in payloads:
            project_uuid = payload.get("project_uuid")
            component_uuid = payload.get("component_uuid")
            vulnerability_uuid = payload.get("vulnerability_uuid")
            if not (project_uuid and component_uuid and vulnerability_uuid):
                continue
            analysis_data = {
                "analysisState": payload.get("state"),
                "analysisDetails": payload.get("details"),
                "isSuppressed": payload.get("suppressed", False),
            }
            ref = self._analysis_ref(project_uuid, component_uuid, vulnerability_uuid)
            if self._read_document(ref, MISSING) != analysis_data:
                self._persist_document(ref, analysis_data)
                changed_projects.add(str(project_uuid))
        if changed_projects:
            self._touch_cache_meta(project_uuids=changed_projects)


# Compatibility for callers importing the original public class.
CacheManager = ProjectRepository


def __getattr__(name: str):
    if name == "cache_manager":
        from .project_runtime import repository
        return repository
    raise AttributeError(name)
