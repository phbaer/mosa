"""What mosa needs from the systems it exchanges data with (ADR 0002).

The local database is the system of record. A *source* is imported from; a
*sink* is exported to. Dependency-Track is both, through ``DTClient``. The
cache manager is written against these protocols, so another source or sink
only has to provide these methods; nothing else in mosa depends on
Dependency-Track's API.

Assessments are exchanged as three fields per finding: state, details, and
whether the finding is suppressed. A finding is identified by the UUIDs of
its project, component, and vulnerability.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class VulnerabilitySource(Protocol):
    """Read access to projects, their findings, and current assessments."""

    async def get_projects(self, name: str | None = None) -> list[dict[str, Any]]:
        """Project versions, each named by its project's full name
        (``project_names.py``). With ``name``, only those whose full name
        contains it, compared without case (``project_name_matches``).

        Each version may carry ``mosaSourceMarks``: the change hints of
        ``ChangeHints``, one value per kind, each changing whenever that
        part of the source's data for the version changes (for
        Dependency-Track: a BOM upload or a new analysis). Without it,
        changes are only noticed by reading the version again.
        """

    async def get_vulnerabilities(
        self,
        project_uuid: str,
        cve: str | None = None,
        *,
        analysis_details: bool = True,
    ) -> list[dict[str, Any]]:
        """Findings of one project version, each with its component,
        vulnerability, and current assessment under ``analysis``.

        With ``analysis_details=False`` it may list each assessment's state
        and suppression only; mosa then reads the details of the findings it
        needs with ``get_analysis`` (``CacheManager._read_findings_list``). A
        source may leave the keyword out and always return complete
        assessments."""

    async def get_project_vulnerabilities(
        self, project_uuid: str
    ) -> list[dict[str, Any]]:
        """Full vulnerability records of one project version."""

    async def get_bom(self, project_uuid: str) -> dict[str, Any] | None:
        """The CycloneDX BOM of one project version.

        mosa finds the component of a finding in the BOM by the component
        UUID the finding names (``bom_component_uuid``). Dependency-Track
        uses that UUID as the component's ``bom-ref``. A source whose
        bom-refs are something else states the UUID in the component
        property ``COMPONENT_UUID_PROPERTY``."""

    async def get_analysis(
        self,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
    ) -> dict[str, Any] | None:
        """The current assessment of one finding, or ``None`` if it has none."""


@runtime_checkable
class AffectedVersionSource(Protocol):
    """The affected version ranges a source holds per vulnerability.

    Kept apart from ``VulnerabilitySource``: a source without it still
    serves findings, and its VDR has no derived recommendation.
    """

    async def get_vulnerability_affected(
        self, source: str, vuln_id: str
    ) -> dict[str, Any] | None:
        """``{"affectedComponents": [...]}`` with identity, version or
        bounds, and attribution sources per entry; ``None`` when the
        vulnerability is unknown. Raises on other failures."""


@runtime_checkable
class AssessmentHistorySource(Protocol):
    """The texts a finding's assessment held over time, where the source
    records them. Optional, like ``AffectedVersionSource``: used to restore
    team assessments that mosa no longer has (docs/review-workflows.md)."""

    async def get_assessment_history(
        self,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
    ) -> list[dict[str, Any]]:
        """``[{"at": epoch ms or None, "author": str or None, "details": str}]``,
        oldest first, the current text last; empty when the source has no
        assessment of the finding. Raises on other failures."""


@runtime_checkable
class AssessmentSink(Protocol):
    """Write access for assessments made in mosa."""

    async def update_analysis(
        self,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
        state: str,
        details: str,
        comment: str | None = None,
        justification: str | None = None,
        suppressed: bool = False,
        response: str | None = None,
    ) -> Any:
        """Store an assessment. Raises on failure. ``response`` is the
        finding's analysis response; ``None`` means not set."""

    async def get_analysis(
        self,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
    ) -> dict[str, Any] | None:
        """Read back the assessment a write would replace."""

    async def finding_exists(
        self,
        project_uuid: str,
        component_uuid: str,
        vulnerability_uuid: str,
    ) -> bool:
        """Whether the finding still exists, checked after a rejected write."""


@runtime_checkable
class BudgetedTransport(Protocol):
    """Optional: a source that lets the sync scheduler count every HTTP
    request against its budget, and answer a cheap health probe (ADR 0004,
    "Limits"). Without it, the scheduler counts method calls and probes
    with ``get_projects``."""

    def add_request_hook(self, hook: Any) -> None:
        """Run ``await hook()`` before every request."""

    async def ping(self) -> bool:
        """One cheap request; raises when the source does not answer."""


@runtime_checkable
class VulnerabilityIdentifiers(Protocol):
    """Optional: the ids under which one vulnerability is known (its own id
    and its aliases, for example a CVE and its GitHub advisory), read from a
    finding or a vulnerability record as the source stores them."""

    @staticmethod
    def vulnerability_ids(item: Any) -> set[str]:
        """Every id of the item's vulnerability, upper case; empty when the
        item is not one of the source's findings or records."""

    @staticmethod
    def vulnerability_reference(item: Any) -> tuple[str, str] | None:
        """The item's vulnerability UUID and its own id (as the source names
        it), or ``None``."""


class VulnerabilityFacts(Protocol):
    """Optional: what a stored finding or vulnerability record tells of its
    vulnerability, so mosa can guess that two records without an alias are
    one issue (``mosa/same_issue.py``): the same description. A source
    without it gets no such guesses."""

    @staticmethod
    def vulnerability_facts(item: Any) -> dict[str, Any] | None:
        """``uuid``, ``vuln_id``, ``source``, ``description`` and ``cwes``
        (CWE ids as integers) of the item's vulnerability; ``None`` when the
        item is not one of the source's findings or records."""


@runtime_checkable
class ChangeHints(Protocol):
    """Optional: the source tells, per project version, when its data
    changed, so unchanged versions are not read again (ADR 0004, "Change
    hints are optional"). It puts the hints under ``mosaSourceMarks`` in
    ``get_projects`` and names their kinds here:

    - ``"bom"``: the components changed; every kind is read again;
    - ``"analysis"``: the findings or vulnerability records may have changed.

    Without it, versions are read again on a regular schedule and changes
    are found by comparing content digests."""

    def change_hint_kinds(self) -> tuple[str, ...]:
        """The hint kinds this source provides."""


@runtime_checkable
class AnalysisTrigger(Protocol):
    """Optional: the source can be asked to analyse a project version again
    (match its components against its vulnerability data) on request. The
    result shows up in the findings of the next read."""

    source_display_name: str

    async def request_analysis(self, project_uuid: str) -> str | None:
        """Start an analysis; a token to follow it with, or ``None``."""

    async def analysis_running(self, token: str) -> bool:
        """Whether the analysis started with ``token`` is still running."""


@runtime_checkable
class BulkFindings(Protocol):
    """Optional: the source lists the findings of every active project
    version in one paginated read. The scheduler uses it to tell which
    versions changed, and reads only those one by one (ADR 0004,
    "Portfolio pass")."""

    async def portfolio_findings(
        self,
        *,
        page_size: int = 1000,
        on_page: Callable[[int, int], None] | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Every finding of every active version, by project version UUID.
        Each finding carries its component UUID, vulnerability UUID and the
        source's analysis (state, suppression, details). ``on_page`` gets
        (pages read, pages in total) after each page."""


@runtime_checkable
class VulnerabilityCheckReporter(Protocol):
    """Optional: the backend matches components against vulnerability data
    itself and says what that check covered for one project version. The
    views show the gaps where the findings are read, so that "no finding" is
    not taken for "clean" where nothing was checked. A backend whose system
    does the matching (Dependency-Track) has no such report."""

    async def check_report(self, project_uuid: str) -> dict[str, Any] | None:
        """What the check of the version covered, or ``None`` when the
        backend does not hold the version:

        - ``coverage``: ``checked`` and ``unchecked``, the ecosystems of the
          version's components with and without vulnerability data. No
          finding in an unchecked ecosystem means "not checked";
        - ``uncomparable``: how many components could not be compared at
          all, by reason;
        - ``unknown``: each component and advisory the check could not
          decide, with the reason.
        """


@runtime_checkable
class RemoteFindingComparer(Protocol):
    """Matches mosa's vulnerability feeds against a version another system
    holds and compares the result with that system's findings
    (``feed_comparison.FeedComparison``; ADR 0038, decision 9). The other
    system's findings stay the ones mosa shows and assesses."""

    enabled: bool
    """False when the comparison is turned off: it then reports nothing."""

    async def report(self, client: Any, project_uuid: str, *, system: str | None) -> dict[str, Any] | None:
        """The parts of ``VulnerabilityCheckReporter.check_report`` and
        ``comparison``: where the feeds and ``system`` agree and differ.
        ``client`` reads the version where mosa does not hold it yet. None
        when nothing is reported for the version."""


def source_display_name(source: Any) -> str:
    """How the UI names the source ("Dependency-Track"); a neutral default."""
    name = getattr(source, "source_display_name", None)
    return str(name) if isinstance(name, str) and name.strip() else "the source"


# The CycloneDX property in which a BOM component states the UUID its
# findings name it by, when its ``bom-ref`` is not that UUID (see
# ``VulnerabilitySource.get_bom``).
COMPONENT_UUID_PROPERTY = "mosa:component-uuid"


# The CycloneDX property that marks a BOM component as software the BOM
# describes, where a BOM is made of several documents: the component each of
# them names as its own, or the root mosa creates for one that names none
# (``sbom_assembly.assemble``). Like the BOM's own root
# (``metadata.component``), such a component need not name a package.
DESCRIBED_SOFTWARE_PROPERTY = "mosa:described-software"


def bom_describes(component: Mapping[str, Any]) -> bool:
    """Whether the BOM marks the component as software it describes
    (``DESCRIBED_SOFTWARE_PROPERTY``)."""
    properties = component.get("properties")
    return any(
        isinstance(item, Mapping)
        and item.get("name") == DESCRIBED_SOFTWARE_PROPERTY
        and item.get("value") == "true"
        for item in (properties if isinstance(properties, list) else [])
    )


def bom_component_uuid(component: Mapping[str, Any]) -> str:
    """The UUID the source's findings name a BOM component by: the value of
    ``COMPONENT_UUID_PROPERTY`` when the component states one, else its
    ``bom-ref``. Empty when it has neither."""
    properties = component.get("properties")
    for item in properties if isinstance(properties, list) else []:
        if isinstance(item, Mapping) and item.get("name") == COMPONENT_UUID_PROPERTY and item.get("value"):
            return str(item["value"])
    return str(component.get("bom-ref") or "").strip()


def change_hint(project: Any, kind: str) -> Any:
    """One change hint of a project version (``ChangeHints``), or ``None``
    when the source gives none."""
    marks = project.get("mosaSourceMarks") if isinstance(project, dict) else None
    return marks.get(kind) if isinstance(marks, dict) else None


@runtime_checkable
class SourceAndSink(VulnerabilitySource, AssessmentSink, Protocol):
    """A system mosa both imports from and exports to."""


# The capability flags of a project version, as the project list carries
# them under ``mosaCapabilities``. The views read these and never a backend
# name (ADR 0024).
CAPABILITY_SYNC = "sync"
CAPABILITY_ARCHIVE = "archive"
CAPABILITY_ASSESSMENTS = "assessments"
CAPABILITY_SBOM_UPLOAD = "sbomUpload"
# mosa reports what its own vulnerability check covered for the version: the
# backend's own check (``VulnerabilityCheckReporter``), or the feeds matched
# against a version of another system (``RemoteFindingComparer``).
CAPABILITY_CHECK_REPORT = "checkReport"
PROJECT_CAPABILITIES = (
    CAPABILITY_SYNC,
    CAPABILITY_ARCHIVE,
    CAPABILITY_ASSESSMENTS,
    CAPABILITY_SBOM_UPLOAD,
    CAPABILITY_CHECK_REPORT,
)


def project_name_matches(query: str | None, project_name: str) -> bool:
    """The one rule for filtering a project list by name: ``project_name``,
    a full name, contains ``query``, compared without case. An empty query
    matches all. The query is a text to find, not a project reference, so
    ``direct`` finds every project of that namespace and ``dt:`` is not
    read as the Dependency-Track namespace."""
    wanted = (query or "").strip().casefold()
    return wanted in project_name.casefold()


def finding_mentions(finding: Mapping[str, Any], text: str) -> bool:
    """The one rule for filtering findings by a vulnerability id: the id of the
    finding's vulnerability (``vulnId``, ``name``) or one of its aliases
    contains ``text``, compared without case. Every backend's findings are
    filtered by it, so ``?cve=`` means the same for each."""
    wanted = text.upper()
    vulnerability = finding.get("vulnerability") or {}
    names = [vulnerability.get("vulnId"), vulnerability.get("name")]
    names += [
        value
        for alias in vulnerability.get("aliases") or []
        if isinstance(alias, Mapping)
        for value in alias.values()
    ]
    return any(isinstance(name, str) and wanted in name.upper() for name in names)


class BackendUnsupported(Exception):
    """The backend that owns a project version does not support the operation
    (see ``ProjectBackend.capabilities``)."""

    status = 409
    """The HTTP status the API answers with."""


@runtime_checkable
class ProjectBackend(SourceAndSink, AssessmentHistorySource, Protocol):
    """One system that holds projects: Dependency-Track, the projects mosa
    owns (direct projects, ADR 0038), and later CyBeats (ADR 0024).

    ``ManagedBackends`` (``project_backends.py``) sends every call that names
    a project version to the backend that owns it, so routes and views never
    ask which backend serves a project.

    A new backend provides:

    - ``key``, ``namespace``, ``capabilities`` and ``local``;
    - ``owns``, so its versions are routed to it. Version UUIDs must not
      collide with those of another backend;
    - the project list (``get_projects``, ``project_names``), in which every
      project carries its full name: ``<namespace>:<name>``, or the plain
      name for Dependency-Track (``project_names.py``, ADR 0026);
    - the reads of ``VulnerabilitySource`` and ``AssessmentHistorySource``
      and the write of ``AssessmentSink``, in the shapes those protocols
      describe. A backend without an operation says so in ``capabilities``
      and raises ``BackendUnsupported`` from it;
    - optionally ``ProjectArchiveBackend``, so its projects can be exported
      to a project archive and restored from one;
    - optionally ``VulnerabilityCheckReporter``, when it matches components
      against vulnerability data itself.

    The cache manager stores what it reads from any backend, and the sync
    scheduler follows the versions of every backend (``source_sync.py``).

    Calls without a project version (portfolio reads, analysis requests) are
    not part of this interface. They stay on the client of the system they
    belong to. What the project archive needs is ``ProjectArchiveBackend``.
    """

    key: str
    """A short, stable name of the backend, for example ``"dependency-track"``
    or ``"direct"``. The project list carries it as ``mosaSource``."""

    namespace: str
    """The prefix of this backend's full project names, for example ``"dt"``
    or ``"direct"``. It keeps the backend's projects apart from every other
    backend's. The project list carries it as ``mosaNamespace``."""

    capabilities: Mapping[str, bool]
    """What a version of this backend supports: one flag for each name in
    ``PROJECT_CAPABILITIES``."""

    local: bool
    """True when mosa holds this backend's data itself. Three things follow:

    - a read costs no request to another system, so the scheduler reads a
      local version without the request budget and also while
      Dependency-Track is unavailable;
    - mosa's assessment record is the only copy of its assessments. They
      are exported to the backend itself at once, in every export mode, and
      never to Dependency-Track. ``update_analysis`` has nothing to store,
      and ``get_analysis`` answers with the value the record last exported;
    - the backend lists its versions itself; the cache manager records them
      in the sync state beside Dependency-Track's.

    False for a remote system such as Dependency-Track."""

    project_type: str
    """``"managed"`` when another system holds this backend's projects,
    ``"direct"`` when mosa holds them (``project_names.py``). The project
    list carries it as ``mosaProjectType``; the views mark a project with
    it, because two projects of different backends may share a label."""

    external_system: str | None
    """The name of the other system that holds this backend's projects and
    receives their assessments, as the views show it, for example
    ``"Dependency-Track"``. ``None`` for a local backend. The project list
    carries it as ``mosaExternalSystem``, so a text about a project names
    the right system, or none."""

    async def owns(self, project_uuid: str) -> bool:
        """Whether this backend holds the project version."""

    async def project_names(self) -> set[str]:
        """The full name of every project this backend holds, also of a
        project without a version."""


# -- the project archive ------------------------------------------------------


class ArchiveRefused(Exception):
    """A backend cannot export or restore a version for the project archive.
    The message says why and is shown to the user."""


@dataclass(frozen=True)
class ArchiveFile:
    """One file a backend keeps in a project archive for a version, besides
    the documents every version has (project, BOM, findings, vulnerability
    records, assessments)."""

    name: str
    """Its path below the backend's directory of the version, for example
    ``uploads/0001.cdx.json``. The archive decides where that directory is."""

    read: Callable[[], bytes]
    """Reads the content. It blocks, so it is called in a worker thread, and
    only when the file is written or restored: one file is in memory at a
    time."""


@dataclass(frozen=True)
class ArchivedVersion:
    """One project version as a project archive holds it, for the backend
    that restores it (``ProjectArchiveBackend.restore_version``)."""

    project: str
    """The project's local name in the backend."""

    version: str

    bom: Mapping[str, Any]
    """The BOM the backend served when the archive was written."""

    finding_count: int
    """How many findings the version had then."""

    files: tuple[ArchiveFile, ...] = ()
    """The backend's own files, under the names it gave them
    (``ProjectArchiveBackend.archive_files``). The archive has verified their
    checksums."""


@runtime_checkable
class ProjectArchiveBackend(Protocol):
    """What the project archive needs from a backend, besides the reads and
    the assessment write of ``ProjectBackend`` (ADR 0024, decision 13).

    The archive service (``project_archive_services.py``) reads a version
    through the cache manager, writes the documents every version has, and
    restores assessments. This protocol is the part only the backend can do:
    say where it is, find a version by name, add what it needs to rebuild a
    version exactly, and rebuild it.

    A backend that implements it sets its ``archive`` capability. Every
    method takes the project's local name, as the backend itself uses it.
    """

    def archive_origin(self) -> Mapping[str, str]:
        """Facts about this backend for the ``source`` of an archive's
        manifest, for example the URL of the system. May be empty."""

    async def find_version(self, project: str, version: str) -> dict[str, Any] | None:
        """The project version with exactly this name and version, in the
        shape of ``get_projects``, or ``None`` when the backend has none."""

    async def archive_files(self, project_uuid: str) -> list[ArchiveFile]:
        """What the backend needs, besides the BOM, to rebuild the version
        exactly. Empty when the BOM is enough."""

    async def project_missing(self, project: str) -> bool:
        """Whether the project has to be created (``create_project``) before
        one of its versions can be restored. False for a backend that creates
        a project together with its first version."""

    async def create_project(self, project: str, *, created_by: str) -> None:
        """Create the project. The archive service has checked that the user
        may do so and that no other backend holds the full name."""

    async def restore_version(
        self,
        archived: ArchivedVersion,
        *,
        existing: Mapping[str, Any] | None,
        restored_by: str,
    ) -> str:
        """Create the version from the archive, or replace ``existing`` (the
        answer of ``find_version``) with it. Returns the UUID of the restored
        version, once its findings can be read. Raises ``ArchiveRefused`` when
        the archive does not hold what the backend needs."""
