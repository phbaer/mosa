import functools
import json
import logging
import os
import re
import time
from collections.abc import Iterator
from typing import Any

from .assessment_model import (
    RESPONSE_TAG_PATTERN,
    analysis_response,
    closed_tags_end,
    render_team_block,
    set_shared_response,
    without_tags,
)
from .assessment_restore_services import refresh_group_restore_metadata
from .assessment_review import (
    changes_requests,
    flag_self_approved_assessments,
    non_compliant_lifecycle,
    strip_changes_requests,
    with_changes_requests,
)
from .assessment_scopes import (
    Scope,
    ScopeView,
    Version,
    assessment_scopes,
    decisive_details,
    scoped_group,
)
from .dependency_graph import DependencyGraph, upward_paths
from .finding_keys import finding_key
from .matcher.cvss import severity_of, valid_score
from .severity_services import SEVERITIES, original_severity
from .ssvc_services import DETAILS as SSVC_DETAILS
from .ssvc_services import mask_details as mask_ssvc_details
from .ssvc_services import strip_details as strip_ssvc_details
from .ssvc_services import summarize_group as summarize_ssvc_group
from .team_config import selector_mapping
from .team_mapping import (
    ComponentIdentity,
    compile_team_mapping,
    find_team_mapping_match,
    get_team_mapping_tags,
    project_fallback_match,
)

logger = logging.getLogger(__name__)

# Pre-compile regex patterns
RE_SCORE = re.compile(r"\[Rescored:\s*([\d\.]+)\]")
RE_VECTOR = re.compile(r"\[Rescored Vector:\s*([^\]]+)\]")
# The trailing "-- user" signature of a line, with the word it is attached to.
# A text may hold thousands of "--": each word is read once (possessive, and
# only from its start), so the time grows with the length of the text.
_SIGNATURE = re.compile(
    r"(?<!\S)(?:((?:(?!--)\S)*+)--\S++\s*$|(\S*?)--\s++\S++\s*$)", re.MULTILINE
)
RE_ANY_VECTOR = re.compile(r"\b(CVSS:\d\.\d/\S+|AV:[NLA]/\S+)")

DEFAULT_DEPENDENCY_CHAIN_LIMIT = 100

# The alias keys whose ids join findings into one group. ``euvdId`` is not
# Dependency-Track's: the native matcher writes it (ADR 0009, decision 8).
_ALLOWED_ALIAS_KEYS = {
    "cveId",
    "ghsaId",
    "sonatypeId",
    "osvId",
    "snykId",
    "gsdId",
    "vulnDbId",
    "bdsaId",
    "euvdId",
}

# Base metric keys by CVSS major version. Everything else (temporal,
# environmental, supplemental, and modified-base metrics) is considered a
# rescoring addition.
_CVSS_BASE_METRIC_KEYS = {
    "2": frozenset({"AV", "AC", "Au", "C", "I", "A"}),
    "3": frozenset({"AV", "AC", "PR", "UI", "S", "C", "I", "A"}),
    "4": frozenset(
        {"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}
    ),
}


def _text_or_none(value: Any) -> str | None:
    text = str(value).strip() if value is not None else ""
    return text or None


# What the advisory feeds say about a vulnerability beyond its severity and CWEs.
# Direct projects carry these from the matcher; Dependency-Track records have none.
ADVISORY_LIST_KEYS = ("descriptions", "severities", "cpes", "products", "links", "mitigations")


# Items that a feed states per source stay per source; the others are the same fact from several feeds.
CONTENT_DEDUPED_KEYS = ("cpes",)


_MARKDOWN_URL = re.compile(r"https?://[^\s<>()\[\]]+")


def _merge_advisory(group: dict[str, Any], vulnerability: dict[str, Any]) -> None:
    """Add one record's advisory fields to its group, each distinct item once, in order."""
    if "links" not in vulnerability and isinstance(vulnerability.get("references"), str):
        # Dependency-Track keeps the references as markdown; their links are the record's references.
        label = str(vulnerability.get("source") or "").strip()
        urls = dict.fromkeys(_MARKDOWN_URL.findall(vulnerability["references"]))
        vulnerability = {**vulnerability, "links": [{"url": url, "source": label} for url in urls]}
    for key in ADVISORY_LIST_KEYS:
        items = group.setdefault(key, [])
        for item in vulnerability.get(key) or []:
            if key in CONTENT_DEDUPED_KEYS:
                content = {name: value for name, value in item.items() if name != "source"}
                if any({name: value for name, value in existing.items() if name != "source"} == content
                       for existing in items):
                    continue
            elif item in items:
                continue
            items.append(item)
    if vulnerability.get("mosaSource") == "direct":
        group["mosaSource"] = "direct"
    # A direct finding lists the feeds of its records; a Dependency-Track record names one source.
    named = vulnerability.get("advisory_sources")
    if not isinstance(named, list):
        named = [vulnerability.get("source")]
    labels = group.setdefault("advisory_sources", [])
    for label in named:
        label = str(label or "").strip()
        if label and label not in labels:
            labels.append(label)
    # Other CVEs a record of this vulnerability names as well (direct findings; ADR 0009, decision 8).
    shared = group.setdefault("sharedWith", [])
    for vuln_id in vulnerability.get("sharedWith") or []:
        if vuln_id not in shared:
            shared.append(vuln_id)


def vulnerability_cwes(vulnerability: dict[str, Any]) -> list[dict[str, Any]]:
    """The CWEs of a Dependency-Track vulnerability as ``{"id", "name"}``,
    from ``cwes`` or, in older records, ``cweId`` and ``cweName``; unique
    and in the source's order."""
    entries = vulnerability.get("cwes") or []
    if not entries and vulnerability.get("cweId") is not None:
        entries = [{"cweId": vulnerability.get("cweId"), "name": vulnerability.get("cweName")}]
    result: list[dict[str, Any]] = []
    seen: set[int] = set()
    for entry in entries:
        value = entry.get("cweId") if isinstance(entry, dict) else entry
        if not str(value or "").strip().isdigit():
            continue
        cwe_id = int(str(value).strip())
        if cwe_id in seen:
            continue
        seen.add(cwe_id)
        name = _text_or_none(entry.get("name")) if isinstance(entry, dict) else None
        result.append({"id": cwe_id, "name": name})
    return result

def _metric_key(token: str) -> str:
    """Extract the metric key from a CVSS token like ``AV:N`` → ``AV``."""
    return token.split(":")[0]


def _cvss_vector_major_version(vector: str) -> str | None:
    normalized = vector.strip().lstrip("(")
    if normalized.startswith("CVSS:4."):
        return "4"
    if normalized.startswith("CVSS:3."):
        return "3"
    if normalized.startswith("CVSS:2.") or normalized.startswith("AV:"):
        return "2"
    return None


def _cvss_vector_parts(vector: str) -> tuple[list[str], int]:
    parts = vector.strip().replace("(", "").replace(")", "").split("/")
    metric_start = 1 if parts and parts[0].startswith("CVSS:") else 0
    return parts, metric_start


def sanitize_rescored_vector(
    original_vector: str | None, rescored_vector: str | None
) -> str | None:
    """Ensure a rescored CVSS vector preserves all base metric components from
    the original vector, only adding non-base tokens (temporal, environmental,
    modified-base).

    If the rescored vector already has the correct base, it is returned as-is.
    Otherwise the base components are taken from ``original_vector`` and only
    the non-base tokens from ``rescored_vector`` are appended.

    The original vector's CVSS version and version-specific base metrics are
    retained. Cross-version vectors are returned unchanged so the caller can
    expose them for manual review. Returns ``None`` when correction removes all
    meaningful rescoring additions.
    """
    if not original_vector or not rescored_vector:
        return rescored_vector or None

    original_version = _cvss_vector_major_version(original_vector)
    rescored_version = _cvss_vector_major_version(rescored_vector)
    if (
        original_version is None
        or rescored_version is None
        or original_version != rescored_version
    ):
        # Cross-version vectors cannot safely share base components. Keep the
        # submitted vector intact so the existing mismatch indicator can route
        # it to manual review.
        return rescored_vector

    base_metric_keys = _CVSS_BASE_METRIC_KEYS[original_version]
    orig_parts, orig_start = _cvss_vector_parts(original_vector)
    rescored_parts, rescored_start = _cvss_vector_parts(rescored_vector)

    orig_base = {
        p for p in orig_parts[orig_start:] if _metric_key(p) in base_metric_keys
    }
    rescored_base = {
        p
        for p in rescored_parts[rescored_start:]
        if _metric_key(p) in base_metric_keys
    }

    original_prefix = orig_parts[:orig_start]
    rescored_prefix = rescored_parts[:rescored_start]
    if orig_base == rescored_base and original_prefix == rescored_prefix:
        # Base metrics and the precise CVSS version already match.
        return rescored_vector

    # Reconstruct using the original vector version and base metrics plus only
    # the non-base tokens from the rescored vector.
    original_base = [
        p for p in orig_parts[orig_start:] if _metric_key(p) in base_metric_keys
    ]
    non_base = [
        p
        for p in rescored_parts[rescored_start:]
        if _metric_key(p) not in base_metric_keys
    ]
    corrected = "/".join(original_prefix + original_base + non_base)
    normalized_original = "/".join(original_prefix + original_base)

    if corrected == normalized_original:
        return None  # No meaningful change after correction

    logger.debug(
        "Corrected rescored vector (base metrics were altered): %s -> %s",
        rescored_vector,
        corrected,
    )
    return corrected


def get_team_mapping_path() -> str:
    return os.getenv("TEAM_MAPPING_PATH", "data/team_mapping.json")


def get_team_groups_path() -> str:
    return os.getenv("TEAM_GROUPS_PATH", "data/team_groups.json")


STATE_PRIORITY = {
    "EXPLOITABLE": 0,
    "IN_TRIAGE": 1,
    "RESOLVED": 2,
    "NOT_AFFECTED": 3,
    "FALSE_POSITIVE": 4,
    "NOT_SET": 5,
}


# Worst first. The one order for every "worst state": the derived Global
# decision, the exported analysis state, Repair and the analyzer verdicts
# (AFFECTED -> EXPLOITABLE, INCONCLUSIVE/PROBABLY_AFFECTED -> IN_TRIAGE).
# The web client has the same (STATE_PRIORITY in assessment-helpers.ts);
# both are tested against frontend/src/lib/__tests__/fixtures/state_order.json.
STATE_ORDER = tuple(sorted(STATE_PRIORITY, key=STATE_PRIORITY.__getitem__))


def _decides(state: Any) -> bool:
    return bool(state) and state != "NOT_SET"


def global_decision(blocks: list[dict[str, Any]]) -> dict[str, Any]:
    """The effective Global decision of parsed assessment blocks
    (docs/assessment-model.md#the-global-decision, ADR 0014).

    ``manual``: the first current General block that decides, as a reviewer
    set it. ``derived``: otherwise the worst state among the current team
    blocks that decide (``STATE_ORDER``); every team with that state is a
    source, named in order, and the justification is that of the first of
    them that has one. ``none``: nothing decides. ``derived`` is the derived
    decision in every case (``None`` without deciding team blocks), so a
    manual one can be compared with it.
    """
    current = (block for block in blocks if not block.get("historical"))
    general = None
    worst = None
    worst_priority = None
    teams: dict[str, str] = {}
    justifications: dict[str, str] = {}
    for block in current:
        state = block.get("state")
        if not _decides(state):
            continue
        name = str(block.get("team") or "").strip()
        team = _assessment_team_key(name)
        if team == "general":
            if general is None:
                general = block
            continue
        priority = (STATE_PRIORITY.get(state, 10), str(state))
        if worst_priority is None or priority < worst_priority:
            worst, worst_priority = state, priority
            teams.clear()
            justifications.clear()
        if state != worst:
            continue
        if name:
            teams.setdefault(team, name)
        if _decides(block.get("justification")):
            justifications.setdefault(team, str(block["justification"]))

    derived = None
    if worst is not None:
        first_justification = justifications[min(justifications)] if justifications else "NOT_SET"
        derived = {
            "state": worst,
            "justification": first_justification,
            "teams": [teams[key] for key in sorted(teams)],
        }
    if general is not None:
        return {
            "source": "manual",
            "state": general["state"],
            "justification": str(general.get("justification") or "NOT_SET"),
            "teams": [],
            "derived": derived,
        }
    if derived is not None:
        return {"source": "derived", **derived, "derived": derived}
    return {"source": "none", "state": "NOT_SET", "justification": "NOT_SET", "teams": [], "derived": None}


def _team_tickets(
    blocks: list[dict[str, Any]], state: str | None = None,
) -> list[str]:
    """Distinct references from current team records."""
    return list(dict.fromkeys(
        ticket for block in blocks
        if not block.get("historical") and _assessment_team_key(block["team"]) != "general"
        and (state is None or block["state"] == state)
        for ticket in _tickets(block.get("ticket"))
    ))


def with_derived_global_block(
    details: str, user: str, now_ms: int,
) -> str:
    """``details`` with the derived Global decision recorded as its General
    block, when no General block decides; else unchanged. An approval
    records what it approves (ADR 0014)."""
    _shared, parsed = _parse_assessment_blocks(details)
    decision = global_decision(parsed)
    if decision["source"] != "derived":
        return details
    teams = ", ".join(decision["teams"])
    tickets = _team_tickets(parsed, decision["state"])
    header = render_team_block({
        "team": "General", "state": decision["state"], "user": user, "timestamp": now_ms,
        "justification": decision["justification"], "ticket": ", ".join(tickets),
        "details": f"Worst of the team assessments: {teams}.",
    })
    found = re.search(r"---\s*\[Team:", details)
    if found is None:
        return f"{details.rstrip()}\n\n{header}" if details.strip() else header
    lead = details[: found.start()].rstrip()
    rest = details[found.start():]
    return f"{lead}\n\n{header}\n\n{rest}" if lead else f"{header}\n\n{rest}"


def load_team_mapping_document(path: str = None) -> dict[str, Any]:
    """The team mapping file as stored: organised by team, or the older
    selector format (``mosa.team_config``)."""
    if path is None:
        path = get_team_mapping_path()

    if not os.path.exists(path):
        return {}
    try:
        with open(path) as f:
            payload = json.load(f)
            return payload if isinstance(payload, dict) else {}
    except Exception as e:
        logger.warning(f"Failed to load team mapping from {path}: {e}")
        return {}


def load_team_mapping(path: str = None) -> dict[str, Any]:
    """The selector mapping the matcher reads (``selector -> team`` or
    ``[team, *aliases]``), from a file of either format."""
    return selector_mapping(load_team_mapping_document(path))


def load_team_groups(path: str = None) -> dict[str, Any]:
    if path is None:
        path = get_team_groups_path()

    if not os.path.exists(path):
        return {}
    try:
        with open(path) as f:
            payload = json.load(f)
            return payload if isinstance(payload, dict) else {}
    except Exception as e:
        logger.warning(f"Failed to load team groups from {path}: {e}")
        return {}


def get_user_roles_path() -> str:
    return os.getenv("USER_ROLES_PATH", "data/user_roles.json")


def score_to_severity(score: float) -> str:
    """The severity band of a CVSS score as Dependency-Track names it. A score
    above the scale is rated as its top; anything that is no score is INFO."""
    return severity_of(valid_score(min(score, 10.0))) or "INFO"


def load_user_roles(path: str = None) -> dict[str, Any] | None:
    if path is None:
        path = get_user_roles_path()

    if not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except Exception as e:
        logger.warning(f"Failed to load user roles from {path}: {e}")
        return {}


def get_rescore_rules_path() -> str:
    return os.getenv("RESCORE_RULES_PATH", "data/rescore_rules.json")


def load_rescore_rules(path: str = None) -> dict[str, Any] | None:
    if path is None:
        path = get_rescore_rules_path()

    if not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except Exception as e:
        logger.warning(f"Failed to load rescore rules from {path}: {e}")
        return None


def _directory_entry(username: str, roles_map: dict | None) -> dict:
    """The user's entry in the user directory, as a profile object."""
    if roles_map is None:
        roles_map = load_user_roles()
    entry = roles_map.get(username) if isinstance(roles_map, dict) else None
    if isinstance(entry, str):
        entry = {"role": entry}
    return entry if isinstance(entry, dict) else {}


def get_user_profile(username: str, roles_map: dict | None = None) -> dict:
    """The user's role, sysadmin capability and teams. The role is the
    highest of the directory entry and the user's groups (ADR 0042); the
    sysadmin capability and teams come from the directory only."""
    # Imported here: user_access builds on this module.
    from .user_access import higher_role, role_from_groups

    entry = _directory_entry(username, roles_map)
    teams = entry.get("teams", [])
    role = "REVIEWER" if str(entry.get("role")).upper() == "REVIEWER" else "ANALYST"
    return {
        "role": higher_role(role, role_from_groups(username)),
        "sysadmin": entry.get("sysadmin") is True or username == os.getenv("MOSA_BOOTSTRAP_SYSADMIN"),
        "teams": [team for team in teams if isinstance(team, str)] if isinstance(teams, list) else [],
    }


def is_automation_user(username: str, roles_map: dict | None = None) -> bool:
    """Whether the user directory marks ``username`` as an account for a
    machine, such as a CI pipeline (ADR 0025). It holds SBOM upload tokens
    and cannot sign in. A sysadmin is never one, so marking the bootstrap
    administrator cannot close the operator's way back in."""
    entry = _directory_entry(username, roles_map)
    return entry.get("automation") is True and not get_user_profile(username, {username: entry})["sysadmin"]


def automation_users(roles_map: dict | None = None) -> list[str]:
    """The automation users of the user directory, by name."""
    if roles_map is None:
        roles_map = load_user_roles()
    if not isinstance(roles_map, dict):
        return []
    return sorted(name for name in roles_map if isinstance(name, str) and is_automation_user(name, roles_map))


def get_user_role(username: str, roles_map: dict | None = None) -> str:
    return get_user_profile(username, roles_map)["role"]


def build_parent_map(bom: dict[str, Any]) -> dict[str, list[str]]:
    """
    Builds a map of child_ref -> list of parent_refs from BOM.
    """
    return {child: list(parents) for child, parents in DependencyGraph.from_bom(bom).parents.items()}


class DisjointSet:
    def __init__(self):
        self.parent = {}

    def find(self, item):
        self.parent.setdefault(item, item)
        while self.parent[item] != item:
            # Path halving also handles long chains of imported aliases.
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, item1, item2):
        root1 = self.find(item1)
        root2 = self.find(item2)
        if root1 != root2:
            self.parent[root1] = root2


class BOMAnalysisCache:
    """
    Caches analysis data for a specific BOM to avoid re-parsing for every vulnerability.
    """

    def __init__(
        self,
        bom: dict[str, Any],
        mapping: dict[str, str],
        project_name: str | None = None,
    ):
        self.bom = bom
        self.mapping = compile_team_mapping(mapping)
        # The Dependency-Track project the BOM belongs to, for
        # ``project:<name>::`` and ``project::<name>`` selectors. Without one
        # given, the BOM's root component names it (Dependency-Track exports
        # the project as the root).
        root_name = ((bom or {}).get("metadata") or {}).get("component") or {}
        self.project_name = (
            str(project_name).strip()
            if project_name not in (None, "")
            else str(root_name.get("name") or "").strip() or None
        )
        self.parent_map = build_parent_map(bom)
        self.comp_map = {}  # ref -> comp

        # Caches
        self.uuid_to_ref = {}
        self.name_to_ref_candidates = {}  # name -> list of refs (in case of dupes, though rare)
        self.purl_to_ref_candidates = {}
        self.direct_tags_cache = {}  # component identity -> tuple(tags)
        self.tags_cache = {}  # ref -> tuple(tags)
        self.owner_refs_cache = {}  # ref -> tuple(nearest mapped BOM refs)
        self.owner_mapping_keys_cache = {}  # target ref -> tuple(mapping selectors)
        self.path_cache = {}  # (ref, max_paths) -> (tuple(paths), truncated)
        self.analysis_cache = {}  # (component_uuid, component_name, purl) -> (tags, paths)
        self.team_mapped_ref_cache = {}  # ref -> bool
        self.mapped_tags_cache = {}  # ref -> tuple(tags of the ref's own team mapping)
        self.mapped_frontier_cache = {}  # unmapped ref -> tuple(nearest mapped refs above it)
        self.mapped_ancestors_cache = {}  # mapped ref -> frozenset(mapped refs above it)
        self._scc_of = None  # unmapped ref -> SCC index, built on first cyclic lookup
        self._scc_frontiers = None  # SCC index -> frozenset(mapped refs above it)
        self.ref_to_name = {}  # ref -> human-readable name (includes metadata component)
        self.ref_to_group = {}  # ref -> group (CycloneDX component group)
        self.ref_to_purl = {}  # ref -> package URL

        self._preprocess_components()

    def _preprocess_components(self):
        if not self.bom:
            return

        # Index metadata component (project root) if present
        meta_comp = self.bom.get("metadata", {}).get("component", {})
        meta_ref = meta_comp.get("bom-ref")
        if meta_ref:
            if meta_ref not in self.comp_map:
                self.comp_map[meta_ref] = meta_comp
            meta_name = meta_comp.get("name")
            if meta_name:
                self.ref_to_name[meta_ref] = meta_name
            meta_group = meta_comp.get("group")
            if meta_group:
                self.ref_to_group[meta_ref] = meta_group
            meta_purl = meta_comp.get("purl")
            if meta_purl:
                self.ref_to_purl[meta_ref] = meta_purl

        for comp in self.bom.get("components", []):
            ref = comp.get("bom-ref")
            if not ref:
                continue

            self.comp_map[ref] = comp

            c_uuid = comp.get("uuid")
            c_name = comp.get("name")
            c_group = comp.get("group")
            c_purl = comp.get("purl")

            if c_uuid:
                self.uuid_to_ref[c_uuid] = ref

            if c_name:
                self.ref_to_name[ref] = c_name
                if c_name not in self.name_to_ref_candidates:
                    self.name_to_ref_candidates[c_name] = []
                self.name_to_ref_candidates[c_name].append(ref)

            if c_group:
                self.ref_to_group[ref] = c_group

            if c_purl:
                self.ref_to_purl[ref] = c_purl
                if c_purl not in self.purl_to_ref_candidates:
                    self.purl_to_ref_candidates[c_purl] = []
                self.purl_to_ref_candidates[c_purl].append(ref)

    def _get_component_group(self, ref: str) -> str | None:
        """Return the CycloneDX group for a BOM ref, if known."""
        return self.ref_to_group.get(ref)

    def _get_component_purl(self, ref: str) -> str | None:
        """Return the package URL for a BOM ref, if known."""
        return self.ref_to_purl.get(ref)

    def _get_direct_tags(
        self,
        component_name: str | None,
        component_group: str | None = None,
        component_purl: str | None = None,
        *,
        group_known: bool = False,
        include_wildcard: bool = False,
    ) -> set[str]:
        if not component_name and not component_purl:
            return set()
        cache_key = (
            str(component_name or ""),
            str(component_group or ""),
            str(component_purl or ""),
            group_known,
            include_wildcard,
        )
        cached = self.direct_tags_cache.get(cache_key)
        if cached is not None:
            return set(cached)

        tags = tuple(
            get_team_mapping_tags(
                self.mapping,
                component_name,
                component_group,
                component_purl,
                group_known=group_known,
                include_wildcard=include_wildcard,
                project=self.project_name,
            )
        )
        self.direct_tags_cache[cache_key] = tags
        return set(tags)

    def _get_component_name(self, ref: str) -> str:
        # Fast path: pre-built ref→name mapping (covers components + metadata)
        if ref in self.ref_to_name:
            return self.ref_to_name[ref]
        # Fallback to comp_map lookup
        comp = self.comp_map.get(ref, {})
        name = comp.get("name")
        if name:
            self.ref_to_name[ref] = name
            return name
        # Try extracting a human-readable name from purl or ref
        readable = self._humanize_ref(ref)
        self.ref_to_name[ref] = readable
        return readable

    @staticmethod
    def _humanize_ref(ref: str) -> str:
        """Extract a human-readable name from a purl or bom-ref string."""
        # purl format: pkg:type/namespace/name@version or pkg:type/name@version
        if ref.startswith("pkg:"):
            path = ref.split(":", 1)[1]  # drop "pkg:"
            path = path.split("?", 1)[0]  # drop qualifiers
            path = path.split("#", 1)[0]  # drop subpath
            # type/namespace/name@version or type/name@version
            parts = path.split("/", 1)
            if len(parts) > 1:
                name_part = parts[1]  # namespace/name@version or name@version
                name_part = name_part.split("@", 1)[0]  # drop version
                return name_part
        return ref

    def _get_parent_refs(self, ref: str) -> list[str]:
        return list(dict.fromkeys(self.parent_map.get(ref, [])))

    def _is_team_mapped_ref(self, ref: str) -> bool:
        """Check whether a BOM ref corresponds to a component with an explicit team mapping."""
        if ref in self.team_mapped_ref_cache:
            return self.team_mapped_ref_cache[ref]

        name = self._get_component_name(ref)
        if not name:
            self.team_mapped_ref_cache[ref] = False
            return False
        group = self._get_component_group(ref)
        purl = self._get_component_purl(ref)
        is_mapped = bool(self._get_direct_tags(name, group, purl, group_known=True))
        self.team_mapped_ref_cache[ref] = is_mapped
        return is_mapped

    def is_direct_dependency(
        self,
        component_uuid: str,
        component_name: str,
    ) -> bool | None:
        """
        Determine whether a component is a direct dependency.  A component is
        *direct* when at least one of its immediate parents is either:
          - the project root (a ref with no parents of its own), or
          - a team-mapped component.
        It is *transitive* (False) when none of its parents satisfy the above.
        Returns None when the component cannot be located or has no parents.
        """
        target_ref = self.get_target_ref(component_uuid, component_name)
        if not target_ref:
            return None

        parent_refs = self._get_parent_refs(target_ref)
        if not parent_refs:
            return None

        for parent_ref in parent_refs:
            # Direct child of the project root
            if not self._get_parent_refs(parent_ref):
                return True
            # Direct child of a team-mapped component
            if self._is_team_mapped_ref(parent_ref):
                return True

        return False

    def _get_tags_for_ref(self, ref: str) -> list[str]:
        if ref in self.tags_cache:
            return list(self.tags_cache[ref])

        # Every unmapped component on a single-parent chain has the same
        # owners. Resolve the chain once, even when the leaf is visited first.
        chain = set()
        while ref not in self.tags_cache:
            direct = self._get_direct_tags(
                self._get_component_name(ref), self._get_component_group(ref),
                self._get_component_purl(ref), group_known=True,
            )
            if direct:
                self.owner_refs_cache[ref] = (ref,)
                self.tags_cache[ref] = tuple(tag for tag in direct if tag)
                break
            parents = self._get_parent_refs(ref)
            if len(parents) != 1 or ref in chain:
                self._resolve_parent_owners(ref, parents)
                break
            chain.add(ref)
            ref = parents[0]

        for child in chain:
            self.owner_refs_cache[child] = self.owner_refs_cache[ref]
            self.tags_cache[child] = self.tags_cache[ref]
        return list(self.tags_cache[ref])

    def _mapped_tags(self, ref: str) -> tuple[str, ...]:
        """Tags of the team mapping that names this component itself, if any."""
        cached = self.mapped_tags_cache.get(ref)
        if cached is None:
            cached = tuple(
                self._get_direct_tags(
                    self._get_component_name(ref), self._get_component_group(ref),
                    self._get_component_purl(ref), group_known=True,
                )
            )
            self.mapped_tags_cache[ref] = cached
        return cached

    def _mapped_frontier(self, root: str) -> tuple[str, ...] | None:
        """Nearest mapped refs above an unmapped ref, in the order the upward
        walk finds them. Each unmapped ref is resolved once and reused by
        every finding below it. Returns None when a cycle is reachable from
        ``root``; the caller then walks it step by step."""
        cached = self.mapped_frontier_cache.get(root)
        if cached is not None:
            return cached
        on_path = {root}
        stack: list[tuple[str, Iterator[str], list[str]]] = [
            (root, iter(self._get_parent_refs(root)), [])
        ]
        while stack:
            node, parents, found = stack[-1]
            descended = False
            for parent_ref in parents:
                if parent_ref in self.mapped_frontier_cache:
                    found.extend(self.mapped_frontier_cache[parent_ref])
                elif self._mapped_tags(parent_ref):
                    found.append(parent_ref)
                elif parent_ref in on_path:
                    return None
                else:
                    on_path.add(parent_ref)
                    stack.append(
                        (parent_ref, iter(self._get_parent_refs(parent_ref)), [])
                    )
                    descended = True
                    break
            if descended:
                continue
            stack.pop()
            on_path.discard(node)
            result = tuple(dict.fromkeys(found))
            self.mapped_frontier_cache[node] = result
            if stack:
                stack[-1][2].extend(result)
            else:
                return result
        return None  # unreachable: the root is always on the stack until it returns

    def _cyclic_frontier(self, ref: str) -> tuple[str, ...]:
        """Nearest mapped refs above a ref whose upward paths reach a cycle.

        The step-by-step walk is order-sensitive but costs as much as the
        ancestor set on every call. Here the reachable mapped refs are
        computed once per strongly connected component of the unmapped
        refs (Tarjan), in sorted order.
        """
        if self._scc_of is None:
            self._build_scc_frontiers()
        comp = self._scc_of.get(ref)
        return tuple(sorted(self._scc_frontiers[comp])) if comp is not None else ()

    def _build_scc_frontiers(self) -> None:
        nodes = set(self.parent_map)
        for parents in self.parent_map.values():
            nodes.update(parents)
        index: dict[str, int] = {}
        low: dict[str, int] = {}
        on_stack: set[str] = set()
        stack: list[str] = []
        scc_of: dict[str, int] = {}
        frontiers: list[frozenset[str]] = []
        for start in nodes:
            if start in index or self._mapped_tags(start):
                continue
            index[start] = low[start] = len(index)
            stack.append(start)
            on_stack.add(start)
            work = [(start, iter(self._get_parent_refs(start)))]
            while work:
                node, parents = work[-1]
                descended = False
                for parent_ref in parents:
                    if self._mapped_tags(parent_ref):
                        continue
                    if parent_ref not in index:
                        index[parent_ref] = low[parent_ref] = len(index)
                        stack.append(parent_ref)
                        on_stack.add(parent_ref)
                        work.append((parent_ref, iter(self._get_parent_refs(parent_ref))))
                        descended = True
                        break
                    if parent_ref in on_stack:
                        low[node] = min(low[node], index[parent_ref])
                if descended:
                    continue
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] != index[node]:
                    continue
                # ``node`` roots a component: its members are the stack's top.
                members: list[str] = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    members.append(member)
                    if member == node:
                        break
                comp = len(frontiers)
                for member in members:
                    scc_of[member] = comp
                reached: set[str] = set()
                for member in members:
                    for parent_ref in self._get_parent_refs(member):
                        if self._mapped_tags(parent_ref):
                            reached.add(parent_ref)
                        elif scc_of.get(parent_ref, comp) != comp:
                            reached.update(frontiers[scc_of[parent_ref]])
                frontiers.append(frozenset(reached))
        self._scc_of = scc_of
        self._scc_frontiers = frontiers

    def _mapped_ancestors(self, ref: str) -> frozenset[str]:
        """Every mapped ref above ``ref`` in the BOM, through any component.
        Computed once per mapped ref."""
        cached = self.mapped_ancestors_cache.get(ref)
        if cached is not None:
            return cached
        visited = {ref}
        to_visit = list(self._get_parent_refs(ref))
        found: set[str] = set()
        while to_visit:
            parent_ref = to_visit.pop()
            if parent_ref in visited:
                continue
            visited.add(parent_ref)
            if self._mapped_tags(parent_ref):
                found.add(parent_ref)
            to_visit.extend(self._get_parent_refs(parent_ref))
        result = frozenset(found)
        self.mapped_ancestors_cache[ref] = result
        return result

    def _resolve_parent_owners(self, ref: str, parents: list[str]) -> None:
        frontier = self._mapped_frontier(ref)
        if frontier is None:
            frontier = self._cyclic_frontier(ref)
        mapped_parents = {mapped_ref: list(self._mapped_tags(mapped_ref)) for mapped_ref in frontier}

        # A mapped component owns its subtree even when another dependency path
        # bypasses it and reaches one of its mapped ancestors directly.
        shadowed_refs: set[str] = set()
        if len(mapped_parents) > 1:
            for mapped_ref in mapped_parents:
                shadowed_refs.update(
                    above for above in self._mapped_ancestors(mapped_ref)
                    if above in mapped_parents
                )

        tags: list[str] = []
        tag_seen: set[str] = set()
        for mapped_ref, parent_tags in mapped_parents.items():
            if mapped_ref in shadowed_refs:
                continue
            for tag in parent_tags:
                if tag and tag not in tag_seen:
                    tags.append(tag)
                    tag_seen.add(tag)
        self.owner_refs_cache[ref] = tuple(
            mapped_ref for mapped_ref in mapped_parents if mapped_ref not in shadowed_refs
        )
        self.tags_cache[ref] = tuple(tags)

    def get_product_components(
        self, component_uuid: str, component_name: str,
        component_purl: str | None = None,
    ) -> list[str]:
        """BOM component names that determine ownership; excludes project/catch-all fallbacks."""
        target_ref = self.get_target_ref(component_uuid, component_name, component_purl)
        if not target_ref:
            match = find_team_mapping_match(
                self.mapping, ComponentIdentity(name=component_name or "", purl=component_purl),
                project=self.project_name,
            )
            return [component_name] if match and component_name else []
        self._get_tags_for_ref(target_ref)
        return sorted({
            self._get_component_name(ref)
            for ref in self.owner_refs_cache.get(target_ref, ())
            if self._get_component_name(ref)
        })

    def get_owner_mapping_keys(
        self,
        component_uuid: str,
        component_name: str,
        component_purl: str | None = None,
    ) -> list[str]:
        """Mapping selectors responsible for this finding, using the same BOM walk as tags."""
        target_ref = self.get_target_ref(component_uuid, component_name, component_purl)
        if not target_ref:
            match = find_team_mapping_match(
                self.mapping,
                ComponentIdentity(name=component_name or "", purl=component_purl),
                project=self.project_name,
            ) or project_fallback_match(self.mapping, self.project_name)
            return [match.key] if match else []
        if target_ref in self.owner_mapping_keys_cache:
            return list(self.owner_mapping_keys_cache[target_ref])
        self._get_tags_for_ref(target_ref)
        keys: list[str] = []
        for owner_ref in self.owner_refs_cache.get(target_ref, ()):
            match = find_team_mapping_match(
                self.mapping,
                ComponentIdentity(
                    name=self._get_component_name(owner_ref),
                    group=self._get_component_group(owner_ref),
                    purl=self._get_component_purl(owner_ref),
                    group_known=True,
                ),
                project=self.project_name,
            )
            if match and match.key not in keys:
                keys.append(match.key)
        if not keys:
            # No component owns it: the project's ``project::`` entry does.
            fallback = project_fallback_match(self.mapping, self.project_name)
            if fallback is not None:
                keys.append(fallback.key)
        self.owner_mapping_keys_cache[target_ref] = tuple(keys)
        return keys

    def _get_dependency_paths_for_ref(
        self,
        ref: str,
        max_paths: int | None = None,
    ) -> tuple[tuple[str, ...], bool]:
        cache_key = (ref, max_paths)
        cached = self.path_cache.get(cache_key)
        if cached is not None:
            return cached

        result = upward_paths(self.parent_map, ref, self._get_component_name, max_paths)
        self.path_cache[cache_key] = result
        return result

    def get_target_ref(
        self,
        component_uuid: str,
        component_name: str,
        component_purl: str | None = None,
    ) -> str:
        # 1. Match by UUID
        if component_uuid and component_uuid in self.uuid_to_ref:
            return self.uuid_to_ref[component_uuid]

        # 2. Match by Ref (if UUID provided is actually a Ref)
        if component_uuid and component_uuid in self.comp_map:
            return component_uuid

        # 3. Match by package URL
        if component_purl and component_purl in self.purl_to_ref_candidates:
            return self.purl_to_ref_candidates[component_purl][0]

        # 4. Match by Name
        if component_name and component_name in self.name_to_ref_candidates:
            # Return first match. Logic could be improved if name collisions matter.
            return self.name_to_ref_candidates[component_name][0]

        return None

    def get_component_group(
        self,
        component_uuid: str,
        component_name: str,
        component_purl: str | None = None,
    ) -> str | None:
        target_ref = self.get_target_ref(component_uuid, component_name, component_purl)
        if not target_ref:
            return None
        return self._get_component_group(target_ref)

    def get_component_purl(
        self,
        component_uuid: str,
        component_name: str,
        component_purl: str | None = None,
    ) -> str | None:
        target_ref = self.get_target_ref(component_uuid, component_name, component_purl)
        if not target_ref:
            return component_purl
        return self._get_component_purl(target_ref) or component_purl

    def resolve_owner(
        self,
        component_uuid: str,
        component_name: str,
        component_purl: str | None = None,
    ) -> tuple[str, list[str], str | None]:
        """How a finding's owner is found: ``("component", tags, ref)`` when
        a mapped component of its chain owns it, ``("project", ...)`` for the
        project's ``project::`` entry, ``("wildcard", ...)`` for ``*`` and
        ``("none", [], ref)`` without any. ``ref`` is the component's BOM ref,
        ``None`` when the BOM does not contain it."""
        target_ref = self.get_target_ref(component_uuid, component_name, component_purl)
        if target_ref:
            tags = self._get_tags_for_ref(target_ref)
        else:
            tags = list(
                self._get_direct_tags(
                    component_name,
                    component_purl=component_purl,
                    group_known=False,
                )
            )
        if tags:
            return "component", tags, target_ref
        fallback = project_fallback_match(self.mapping, self.project_name)
        if fallback is not None:
            return "project", list(fallback.tags), target_ref
        wildcard = find_team_mapping_match(
            self.mapping,
            ComponentIdentity(name=component_name or ""),
            include_wildcard=True,
        )
        if wildcard is not None and wildcard.selector.wildcard:
            return "wildcard", list(wildcard.tags), target_ref
        return "none", [], target_ref

    def get_tags_only(
        self,
        component_uuid: str,
        component_name: str,
        component_purl: str | None = None,
    ) -> list[str]:
        cache_key = (component_uuid or "", component_name or "", component_purl or "")
        cached = self.analysis_cache.get(cache_key)
        if cached and cached[0] is not None:
            return list(cached[0])

        target_ref = self.get_target_ref(component_uuid, component_name, component_purl)
        found_tags: list[str] = []

        if target_ref:
            found_tags = self._get_tags_for_ref(target_ref)
        else:
            found_tags = list(
                self._get_direct_tags(
                    component_name,
                    component_purl=component_purl,
                    group_known=False,
                )
            )

        if not found_tags:
            if target_ref:
                found_tags = list(
                    self._get_direct_tags(
                        self._get_component_name(target_ref),
                        self._get_component_group(target_ref),
                        self._get_component_purl(target_ref),
                        group_known=True,
                        include_wildcard=True,
                    )
                )
            else:
                found_tags = list(
                    self._get_direct_tags(
                        component_name,
                        component_purl=component_purl,
                        group_known=False,
                        include_wildcard=True,
                    )
                )

        tag_list = found_tags
        self.analysis_cache[cache_key] = (
            tuple(tag_list),
            cached[1] if cached else None,
        )
        return tag_list

    def get_dependency_paths(
        self,
        component_uuid: str,
        component_name: str,
        max_paths: int | None = None,
        return_truncated: bool = False,
        component_purl: str | None = None,
    ):
        """
        Returns dependency paths, optionally limited to max_paths.
        """
        cache_key = (component_uuid or "", component_name or "", component_purl or "")
        cached = self.analysis_cache.get(cache_key)
        if cached and cached[1] is not None and max_paths is None:
            return list(cached[1]) if not return_truncated else (list(cached[1]), False)

        found_paths = set()
        truncated = False
        target_ref = self.get_target_ref(component_uuid, component_name, component_purl)

        start_name = component_name
        if target_ref:
            target_comp = self.comp_map.get(target_ref)
            if target_comp:
                start_name = target_comp.get("name") or component_name

        if target_ref:
            paths, truncated = self._get_dependency_paths_for_ref(
                target_ref, max_paths=max_paths
            )
            found_paths.update(paths)
            if not found_paths:
                found_paths.add(start_name)
        else:
            found_paths.add(component_name)

        path_list = sorted(found_paths)
        if max_paths is None:
            self.analysis_cache[cache_key] = (
                cached[0] if cached else None,
                tuple(path_list),
            )
        if return_truncated:
            return path_list, truncated
        return path_list


def group_vulnerabilities(
    versions_data: list[dict[str, Any]],
    project_boms: dict[str, Any] = None,
    processed_boms: dict[str, BOMAnalysisCache] = None,
    include_dependency_paths: bool = True,
    *,
    defer_compliance: bool = False,
) -> list[dict[str, Any]]:
    """
    Groups vulnerabilities across multiple project versions.
    Optionally tags them based on BOM hierarchy and team mapping.
    processed_boms: Optional dict of project_uuid -> BOMAnalysisCache.
                    If provided, raw 'project_boms' are ignored for that uuid.
    """
    if project_boms is None:
        project_boms = {}
    if processed_boms is None:
        processed_boms = {}

    mapping = load_team_mapping()

    project_names = {
        (entry.get("version") or {}).get("uuid"): (entry.get("version") or {}).get("name")
        for entry in versions_data
    }

    # Pre-process BOMs
    bom_processors = processed_boms.copy()
    for proj_uuid, bom in project_boms.items():
        if proj_uuid not in bom_processors:
            bom_processors[proj_uuid] = BOMAnalysisCache(
                bom, mapping, project_names.get(proj_uuid)
            )

    groups = {}  # Key: canonical_id -> Group Data

    # Pass 1: Build Alias Network
    ds = DisjointSet()

    # We need to collect all IDs mentioned to ensure they are in the DS
    # and to potentially map aliases found in one finding to another finding that uses that alias as its primary ID.

    for entry in versions_data:
        for finding in entry["vulnerabilities"]:
            vuln = finding.get("vulnerability", {})
            vid = vuln.get("vulnId") or vuln.get("name")
            if not vid:
                continue

            # Normalize ID for grouping
            vid_norm = vid.upper()
            ds.find(vid_norm)  # Register

            aliases = vuln.get("aliases", [])
            for alias_obj in aliases:
                for key, alias_id in alias_obj.items():
                    if key not in _ALLOWED_ALIAS_KEYS:
                        continue
                    if alias_id and isinstance(alias_id, str):
                        ds.union(vid_norm, alias_id.upper())

    # Pass 2: Determine Canonical ID for each set
    # We want a deterministic canonical ID. Preference: CVE > GHSA > Others > lexicographical
    # We need to group all known IDs by their root
    groups_by_root = {}
    for item in ds.parent.keys():
        r = ds.find(item)
        ds.parent[item] = r
        if r not in groups_by_root:
            groups_by_root[r] = []
        groups_by_root[r].append(item)

    def alias_priority(identifier: str) -> tuple[int, str]:
        if identifier.startswith("CVE-"):
            return 0, identifier
        if identifier.startswith("GHSA-"):
            return 1, identifier
        return 2, identifier

    root_to_canonical = {
        root: min(members, key=alias_priority) for root, members in groups_by_root.items()
    }
    # Every finding ID was registered above. Resolve aliases once per distinct ID.
    alias_roots = ds.parent

    for entry in versions_data:
        version_info = entry["version"]
        vulns = entry["vulnerabilities"]
        proj_uuid = version_info.get("uuid")

        # Get processor for this project version, or create an empty one/default if missing
        processor = bom_processors.get(proj_uuid)
        if not processor:
            # Just in case it wasn't in processed_boms AND wasn't in project_boms
            processor = BOMAnalysisCache({}, mapping, version_info.get("name"))
            bom_processors[proj_uuid] = processor

        for finding in vulns:
            # Finding structure depends on DT API.
            vuln = finding.get("vulnerability", {})
            raw_id = vuln.get("vulnId") or vuln.get("name")  # Fallback

            if not raw_id:
                continue

            # map to canonical (normalized)
            root = alias_roots[raw_id.upper()]
            canonical_id = root_to_canonical[root]

            new_cvss_score = next((vuln[key] for key in (
                "cvssV4", "cvssV4BaseScore", "cvssV3", "cvssV3BaseScore",
                "cvssV2", "cvssV2BaseScore",
            ) if vuln.get(key) is not None), None)
            source_severity = original_severity(new_cvss_score, vuln.get("severity"))
            new_cvss_vector = (
                vuln.get("cvssV4Vector")
                or vuln.get("cvssV3Vector")
                or vuln.get("cvssV2Vector")
            )

            if canonical_id not in groups:
                groups[canonical_id] = {
                    "id": canonical_id,
                    "title": vuln.get("title"),
                    "description": vuln.get("description"),
                    "cwes": vulnerability_cwes(vuln),
                    "recommendation": _text_or_none(vuln.get("recommendation")),
                    "severity": vuln.get("severity"),
                    "original_severity": source_severity,
                    "cvss_score": new_cvss_score,
                    "cvss_vector": new_cvss_vector,
                    "rescored_cvss": None,
                    "rescored_vector": None,
                    "rescored_vector_adjusted": False,
                    "affected_versions": {},
                    "tags": [],
                    "assignees": [],
                    "aliases": set(groups_by_root.get(root, [])) - {canonical_id},
                    "assessment_restore_count": 0,
                    "assessment_restore_recoverable_count": 0,
                    "assessment_restore_reasons": [],
                    "assessment_restore_status": None,
                }
            else:
                # Aliases of one issue: take what the first record lacked.
                if not groups[canonical_id].get("cwes"):
                    groups[canonical_id]["cwes"] = vulnerability_cwes(vuln)
                if not groups[canonical_id].get("recommendation"):
                    groups[canonical_id]["recommendation"] = _text_or_none(
                        vuln.get("recommendation")
                    )
                if SEVERITIES.index(source_severity) < SEVERITIES.index(groups[canonical_id]["original_severity"]):
                    groups[canonical_id]["original_severity"] = source_severity
                # Update base CVSS to maximum
                curr_score = groups[canonical_id].get("cvss_score")
                if new_cvss_score is not None:
                    if curr_score is None or new_cvss_score > curr_score:
                        groups[canonical_id]["cvss_score"] = new_cvss_score
                        groups[canonical_id]["cvss_vector"] = new_cvss_vector

            _merge_advisory(groups[canonical_id], vuln)
            # The mark is on the finding, not its vulnerability: which source gives it
            # (ADR 0038, decision 15). The group keeps the union of the marks.
            origins = groups[canonical_id].setdefault("mosaFoundBy", [])
            for origin in finding.get("mosaFoundBy") or []:
                if origin not in origins:
                    origins.append(origin)

            # Prepare component info
            component = finding.get("component", {})
            comp_uuid = component.get("uuid")
            comp_name = component.get("name")
            comp_ver = component.get("version")
            comp_group = component.get("group")
            comp_purl = component.get("purl")

            # Calculate Tags only
            tags = []
            if processor:
                tags = processor.get_tags_only(comp_uuid, comp_name, comp_purl)
                comp_group = (
                    processor.get_component_group(comp_uuid, comp_name, comp_purl)
                    or comp_group
                )
                comp_purl = (
                    processor.get_component_purl(comp_uuid, comp_name, comp_purl)
                    or comp_purl
                )

            for tag in tags:
                if tag not in groups[canonical_id]["tags"]:
                    groups[canonical_id]["tags"].append(tag)

            analysis = finding.get("analysis", {})
            details = analysis.get("analysisDetails") or ""
            attribution = finding.get("attribution") or {}
            attributed_on = (
                attribution.get("attributedOn")
                or finding.get("attributedOn")
                or finding.get("attributed_on")
            )

            # Parse rescored value if present
            rescored_score = None
            rescored_vector = None
            # Historical blocks are records; they do not rescore the finding.
            rescoring_text = without_historical_blocks(details)
            if rescoring_text:
                # Parse Score
                match_score = RE_SCORE.search(rescoring_text)
                if match_score:
                    try:
                        rescored_score = float(match_score.group(1))
                    except ValueError:
                        pass

                # Parse Vector
                match_vector = RE_VECTOR.search(rescoring_text, 0, closed_tags_end(rescoring_text))
                if match_vector:
                    rescored_vector = match_vector.group(1).strip()
                else:
                    # Fallback: Search for any CVSS vector string in the details
                    match_any_vector = RE_ANY_VECTOR.search(rescoring_text)
                    if match_any_vector:
                        rescored_vector = match_any_vector.group(1).strip()

            # Sanitize: ensure rescored vector preserves original base metrics
            base_vector = groups[canonical_id].get("cvss_vector")
            rescored_vector_adjusted = groups[canonical_id].get(
                "rescored_vector_adjusted", False
            )
            if rescored_vector and base_vector:
                sanitized = sanitize_rescored_vector(base_vector, rescored_vector)
                if sanitized != rescored_vector:
                    rescored_vector_adjusted = True
                rescored_vector = sanitized
            groups[canonical_id]["rescored_vector_adjusted"] = (
                groups[canonical_id].get("rescored_vector_adjusted", False)
                or rescored_vector_adjusted
            )

            # Set rescored score/vector if they were explicitly provided
            if rescored_score is not None:
                curr_rescored = groups[canonical_id]["rescored_cvss"]
                if curr_rescored is None or rescored_score > curr_rescored:
                    groups[canonical_id]["rescored_cvss"] = rescored_score
                    # Also update group severity based on rescored score
                    groups[canonical_id]["severity"] = score_to_severity(rescored_score)
                    # Also update vector if provided alongside the highest score
                    if rescored_vector:
                        groups[canonical_id]["rescored_vector"] = rescored_vector
            elif rescored_vector and groups[canonical_id]["rescored_vector"] is None:
                groups[canonical_id]["rescored_vector"] = rescored_vector

            # Extract assignees from assessment blocks
            if details and "Assigned" in details:
                _, detail_blocks = _assessment_blocks_for_read(details)
                for blk in detail_blocks:
                    if blk.get("historical"):
                        continue
                    for assignee in blk.get("assigned", []):
                        if (
                            assignee
                            and assignee not in groups[canonical_id]["assignees"]
                        ):
                            groups[canonical_id]["assignees"].append(assignee)

            component_info = {
                "project_uuid": proj_uuid,
                "project_name": version_info.get("name"),
                "project_version": version_info.get("version"),
                "component_name": comp_name,
                "component_group": comp_group,
                "component_purl": comp_purl,
                "component_version": comp_ver,
                # The version the native matcher compared (that of the package URL); absent for Dependency-Track.
                "matched_version": (finding.get("matching") or {}).get("version"),
                **({"inventory_fingerprint": inventory,
                    "inventory_coverage_incomplete": finding.get("mosaCoverageIncomplete")}
                   if (inventory := finding.get("mosaInventoryFingerprint")) else {}),
                "component_uuid": comp_uuid,
                # Which source gives the finding (ADR 0038, decision 15).
                "found_by": list(finding.get("mosaFoundBy") or []),
                "vulnerability_uuid": vuln.get("uuid"),
                "finding_uuid": finding_key(proj_uuid, finding),
                "attributed_on": attributed_on,
                # When the source published the vulnerability (ADR 0015).
                "published": vuln.get("published"),
                "analysis_state": analysis.get("state")
                or analysis.get("analysisState"),
                "justification": analysis.get("justification")
                or analysis.get("analysisJustification")
                or "NOT_SET",
                "analysis_details": details,
                "analysis_comments": analysis.get("analysisComments", []),
                "is_suppressed": analysis.get("isSuppressed", False)
                or analysis.get("suppressed", False),
                "is_direct_dependency": None,
                "tags": tags,
                "product_components": (
                    processor.get_product_components(comp_uuid, comp_name, comp_purl)
                    if processor and hasattr(processor, "get_product_components") else []
                ),
                "owner_mapping_keys": (
                    processor.get_owner_mapping_keys(comp_uuid, comp_name, comp_purl)
                    if processor and hasattr(processor, "get_owner_mapping_keys") else []
                ),
            }
            if analysis.get("mosaSyncStatus"):
                # Present only for findings assessed in mosa.
                component_info["sync_status"] = analysis["mosaSyncStatus"]
                if analysis.get("mosaRemote"):
                    component_info["source_assessment"] = analysis["mosaRemote"]

            if include_dependency_paths and proj_uuid in bom_processors and comp_uuid:
                try:
                    paths, truncated = bom_processors[proj_uuid].get_dependency_paths(
                        comp_uuid,
                        comp_name,
                        max_paths=DEFAULT_DEPENDENCY_CHAIN_LIMIT,
                        return_truncated=True,
                        component_purl=comp_purl,
                    )
                    component_info["dependency_chains"] = paths
                    component_info["dependency_chains_truncated"] = truncated
                except Exception:
                    component_info["dependency_chains"] = []
                    component_info["dependency_chains_truncated"] = False

            aff_vers_map = groups[canonical_id]["affected_versions"]
            if proj_uuid not in aff_vers_map:
                aff_vers_map[proj_uuid] = {
                    "project_name": version_info.get("name"),
                    "project_version": version_info.get("version"),
                    "project_uuid": proj_uuid,
                    "components": [],
                }

            # Resolve the cheap direct/transitive classification without expanding full paths.
            if proj_uuid in bom_processors:
                try:
                    component_info["is_direct_dependency"] = bom_processors[
                        proj_uuid
                    ].is_direct_dependency(
                        comp_uuid,
                        comp_name,
                    )
                except Exception:
                    # best effort, keep unknown on failure
                    component_info["is_direct_dependency"] = component_info.get(
                        "is_direct_dependency"
                    )

            aff_vers_map[proj_uuid]["components"].append(component_info)

    # Define Severity Rank
    severity_rank = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3,
        "INFO": 4,
        "UNASSIGNED": 5,
        None: 6,
    }

    # Convert groups to list and flatten affected_versions
    result = []
    for g in groups.values():
        # Sort affected versions by project version (descending - assuming later versions first)
        # Using string sort for stability.
        g["affected_versions"] = sorted(
            list(g["affected_versions"].values()),
            key=lambda x: x.get("project_version") or "",
            reverse=True,
        )
        g["aliases"] = sorted(list(g.get("aliases", [])))
        refresh_group_restore_metadata(g)
        g["ssvc_summary"] = summarize_ssvc_group(g)
        # Summary builds share one scope calculation with list metadata.
        if not defer_compliance:
            g.update(assessment_compliance_fields(g))
        result.append(g)

    # Sort final result: Severity (asc rank), then Score (desc), then ID (asc)
    result.sort(
        key=lambda x: (
            severity_rank.get(x.get("severity"), 6),
            -1
            * (
                x.get("rescored_cvss")
                if x.get("rescored_cvss") is not None
                else (x.get("cvss_score") or 0.0)
            ),
            x.get("id"),
        )
    )

    return result


def populate_group_dependency_chains(
    group: dict[str, Any],
    processed_boms: dict[str, BOMAnalysisCache] | None,
    max_paths: int = DEFAULT_DEPENDENCY_CHAIN_LIMIT,
) -> dict[str, Any]:
    if not processed_boms:
        return group

    for affected_version in group.get("affected_versions") or []:
        project_uuid = affected_version.get("project_uuid")
        processor = processed_boms.get(project_uuid)
        if not processor:
            continue
        for component in affected_version.get("components") or []:
            if "dependency_chains" in component:
                continue
            component_uuid = component.get("component_uuid")
            component_name = component.get("component_name")
            if not component_uuid:
                component["dependency_chains"] = []
                component["dependency_chains_truncated"] = False
                continue
            try:
                paths, truncated = processor.get_dependency_paths(
                    component_uuid,
                    component_name,
                    max_paths=max_paths,
                    return_truncated=True,
                    component_purl=component.get("component_purl"),
                )
                component["dependency_chains"] = paths
                component["dependency_chains_truncated"] = truncated
            except Exception:
                component["dependency_chains"] = []
                component["dependency_chains_truncated"] = False
    return group


def _display_state(instances: list[dict[str, Any]]) -> str:
    """The state one group (or scope) counts under in the statistics."""
    states = set(i.get("analysis_state") or "NOT_SET" for i in instances)
    non_missing_states = set(s for s in states if s != "NOT_SET")
    if not non_missing_states:
        return "NOT_SET"
    if len(non_missing_states) == 1:
        return "INCOMPLETE" if "NOT_SET" in states else next(iter(non_missing_states))
    return "INCONSISTENT"


def _found_by_key(found_by: Any) -> str:
    """The key of a component finding's sources: ``dependency-track``, ``feeds``,
    ``both``, or ``unmarked`` for a finding without a mark."""
    sources = set(found_by or [])
    if {"dependency-track", "feeds"} <= sources:
        return "both"
    if "feeds" in sources:
        return "feeds"
    if "dependency-track" in sources:
        return "dependency-track"
    return "unmarked"


def calculate_statistics(grouped_vulns: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Calculates statistics from grouped vulnerabilities.
    """
    stats = {
        # Total findings across versions/components (not deduplicated)
        "severity_counts": {},
        # Unique vulnerability group counts (deduplicated by canonical vuln)
        "unique_severity_counts": {},
        # Total instance (finding-level) state counts
        "finding_state_counts": {},
        # Group-level deduped state counts based on aggregated analysis for each vuln group
        "state_counts": {},
        "total_unique": len(grouped_vulns),
        "total_findings": 0,
        "affected_projects_count": 0,
        # Groups with a dedicated record (ADR 0033).
        "groups_with_dedicated_records": 0,
        # Component findings by the source that gives them (ADR 0038, decision 15).
        "found_by_counts": {"dependency-track": 0, "feeds": 0, "both": 0, "unmarked": 0},
    }

    project_uuids = set()

    for group in grouped_vulns:
        # Group severity (unique vulnerability canonical grouping)
        sev = group.get("severity", "UNKNOWN")
        stats["unique_severity_counts"][sev] = (
            stats["unique_severity_counts"].get(sev, 0) + 1
        )

        # Collect all instances to aggregate state and count findings
        all_instances = []
        for av in group.get("affected_versions", []):
            project_uuids.add(av.get("project_uuid"))
            for comp in av.get("components", []):
                stats["total_findings"] += 1
                # Reporting findings-based severity distribution by the group severity
                stats["severity_counts"][sev] = stats["severity_counts"].get(sev, 0) + 1

                # Findings-level state distribution (each component finding)
                fv_state = (comp.get("analysis_state") or "NOT_SET").upper()
                stats["finding_state_counts"][fv_state] = (
                    stats["finding_state_counts"].get(fv_state, 0) + 1
                )

                stats["found_by_counts"][_found_by_key(comp.get("found_by"))] += 1

                all_instances.append(comp)

        from .assessment_scopes import assessment_scopes

        view = assessment_scopes(group)
        if view.has_dedicated:
            # Each scope decides on its own; a dedicated record is never
            # INCONSISTENT only because it differs from base (ADR 0033).
            stats["groups_with_dedicated_records"] += 1
            primary = view.primary
            scope_states = {
                scope.name: _display_state(scope.instances)
                for scope in view.scopes
                if scope.instances
            }
            values = set(scope_states.values())
            if "INCONSISTENT" in values:
                display_state = "INCONSISTENT"
            elif "INCOMPLETE" in values or (
                "NOT_SET" in values and len(values) > 1
            ):
                display_state = "INCOMPLETE"
            else:
                display_state = scope_states.get(
                    primary.name if primary else "", "NOT_SET"
                )
        else:
            display_state = _display_state(all_instances)

        stats["state_counts"][display_state] = (
            stats["state_counts"].get(display_state, 0) + 1
        )

    stats["affected_projects_count"] = len(project_uuids)

    return stats


# One team block header. Also read by the web client
# (``parseAssessmentBlocks``); tests/fixtures/assessment_parser_cases.json
# holds the cases both must read alike.
def without_signatures(text: str) -> str:
    """``text`` without a "-- user" at the end of its lines."""
    if "--" not in text:
        return text
    return _SIGNATURE.sub(lambda match: match[1] or match[2] or "", text)


HEADER_PATTERN = re.compile(r"---(?=\s*\[Team:)\s*(?P<tags>(?:\[[^\]\n]*\]\s*)+)---")
_HEADER_START = re.compile(r"---(?=\s*\[Team:)")
_TAG_END = re.compile(r"[\]\n]")


def _team_headers(text: str) -> Iterator[re.Match[str]]:
    """The matches of ``HEADER_PATTERN``, in time that grows with the length
    of the text: when no header starts at one "---", none whose first tag
    opens before the end of that tag does either, so those are not tried."""
    position = 0
    while (start := _HEADER_START.search(text, position)) is not None:
        header = HEADER_PATTERN.match(text, start.start())
        if header is not None:
            yield header
            position = header.end()
            continue
        end = _TAG_END.search(text, text.index("[", start.end()))
        if end is None:
            return
        position = end.start()
        if text[position] == "\n":
            # A "---" before the line break may open a header on the next line.
            while text[position - 1].isspace():
                position -= 1
            while text[position - 1] == "-":
                position -= 1
        position = max(position, start.start() + 1)


def _parse_assessment_blocks(details: str) -> tuple[str, list[dict[str, Any]]]:
    """
    Parses assessment details string into shared text and a list of team blocks.
    Returns: (shared_text, blocks_list)
    Preserves entry order.

    Parsed once per distinct text: a grouped snapshot reads the same texts
    many times (every version of a finding, several passes per group). Each
    caller gets its own copies of the blocks, which callers may change.
    """
    if not details:
        return "", []
    if not isinstance(details, str):
        return _parse_assessment_blocks_uncached(details)
    shared, blocks = _parse_assessment_blocks_cached(details)
    # Assigned is the only mutable field in a parsed block.
    return shared, [dict(block, assigned=list(block["assigned"])) for block in blocks]


def _assessment_blocks_for_read(details: str):
    """Borrow cached blocks for internal reads. Never mutate or return them to editors."""
    if not details:
        return "", ()
    if not isinstance(details, str):
        return _parse_assessment_blocks_uncached(details)
    return _parse_assessment_blocks_cached(details)


_ASSESSMENT_HEADER_TAGS = re.compile(r"\[([\w\s]+):\s*([^\]]+)\]")


@functools.lru_cache(maxsize=8192)
def _parse_assessment_blocks_cached(details: str) -> tuple[str, tuple[dict[str, Any], ...]]:
    shared, blocks = _parse_assessment_blocks_uncached(details)
    return shared, tuple(blocks)


def _parse_assessment_blocks_uncached(details: str) -> tuple[str, list[dict[str, Any]]]:
    if not details:
        return "", []

    from .assessment_review import strip_changes_requests

    details = strip_changes_requests(details)
    blocks = []

    # JSON is a separate payload, never assessment prose or team headers. A
    # header is read whole: "---", tags starting with [Team:], "---". Its
    # closing "---" is never the start of the next header, even when the
    # text after it begins with a tag.
    headers = list(_team_headers(mask_ssvc_details(details)))
    shared_text = details[:headers[0].start()].strip() if headers else details.strip()

    for index, match in enumerate(headers):
        end = headers[index + 1].start() if index + 1 < len(headers) else len(details)
        header = match.group("tags")
        content = details[match.end():end].strip()
        ssvc_details = ""
        if "[SSVC Details]" in content:
            ssvc_details = "\n\n".join(match[0].lstrip() for match in SSVC_DETAILS.finditer(content))
            content = strip_ssvc_details(content)

        if "[" in content:
            # Clean metadata from content to prevent leakage
            content = without_tags(
                r"\[(Rescored|Rescored Vector|Assessed By|Reviewed By|Reviewed At|Team|State|Justification|Date):\s*[^\]]*\]",
                content,
            )
            # The response belongs to the finding, never to a team's text.
            content = re.sub(RESPONSE_TAG_PATTERN, "", content, flags=re.IGNORECASE)
            content = re.sub(
                r"\[Status: Pending Review\]", "", content, flags=re.IGNORECASE
            )
        if "--" in content:
            content = re.sub(r"\bAssessed\s*--\s*\S+", "", content)
            content = without_signatures(content)
        content = content.strip()

        # Robust Parsing: Find all tags
        parsed_tags = {key.strip(): value.strip()
                       for key, value in _ASSESSMENT_HEADER_TAGS.findall(header)}

        t_name = parsed_tags.get("Team")
        if t_name:
            rescored_val = None
            if "Rescored" in parsed_tags:
                try:
                    rescored_val = float(parsed_tags["Rescored"])
                except ValueError:
                    pass

            assigned_raw = parsed_tags.get("Assigned", "")
            assigned_list = (
                [u.strip() for u in assigned_raw.split(",") if u.strip()]
                if assigned_raw
                else []
            )
            timestamp = None
            try:
                if parsed_tags.get("Date"):
                    timestamp = float(parsed_tags["Date"])
            except ValueError:
                pass

            reviewed_at_ms = None
            try:
                if parsed_tags.get("Reviewed At"):
                    reviewed_at_ms = int(parsed_tags["Reviewed At"])
            except ValueError:
                pass

            blocks.append(
                {
                    "team": "General" if t_name.casefold() == "general" else t_name,
                    "historical": parsed_tags.get("Historical", "").casefold() == "yes",
                    "copied_from": parsed_tags.get("Copied From"),
                    "state": parsed_tags.get("State", "NOT_SET"),
                    "user": parsed_tags.get("Assessed By", "unknown"),
                    "reviewer": parsed_tags.get("Reviewed By"),
                    "reviewed_at_ms": reviewed_at_ms,
                    "justification": parsed_tags.get("Justification", "NOT_SET"),
                    "rescored": rescored_val,
                    "vector": parsed_tags.get("Rescored Vector"),
                    "ssvc": parsed_tags.get("SSVC"),
                    "ssvc_details": ssvc_details,
                    "assigned": assigned_list,
                    "ticket": parsed_tags.get("Ticket"),
                    "evidence_reviewed": parsed_tags.get("Evidence Reviewed"),
                    "version_coverage": parsed_tags.get("Version Coverage"),
                    "decides_versions": parsed_tags.get("Decides Versions"),
                    "timestamp": timestamp,
                    "details": content,
                }
            )

    return shared_text, blocks


def _assessment_team_key(value: Any) -> str:
    return str(value or "").strip().casefold()


_IDENTITY_SEPARATOR = "\x1f"


def _coverage_key(value: Any) -> str:
    """The versions a coverage tag lists, casefolded, sorted and joined; ""
    for a block without coverage (ADR 0033)."""
    items = {item.strip().casefold() for item in str(value or "").split(",") if item.strip()}
    return ",".join(sorted(items))


def _block_identity(team: Any, coverage: Any = None) -> str:
    """What makes a team block one block: its team and the versions it
    decides. A block without coverage is the team's own decision for every
    version and keeps the team's name as its identity, so blocks that name no
    version are compared exactly as before (ADR 0033)."""
    key = _assessment_team_key(team)
    covered = _coverage_key(coverage)
    return f"{key}{_IDENTITY_SEPARATOR}{covered}" if covered else key


def _identity_team(identity: str) -> str:
    return identity.split(_IDENTITY_SEPARATOR, 1)[0]


def _coverage_text(value: Any) -> str | None:
    """The coverage of a block as stored: the listed versions in the order
    given, without repeats; None without coverage."""
    items = list(dict.fromkeys(
        item.strip() for item in str(value or "").split(",") if item.strip()
    ))
    return ", ".join(items) or None


def _tickets(value: Any) -> list[str]:
    # As ``_ticket_keys`` in the repair reads a ``Ticket`` tag.
    return list(dict.fromkeys(
        key for key in (part.strip() for part in str(value or "").split(",")) if key
    ))


def _record_key(block: dict[str, Any]) -> tuple[Any, ...]:
    """What makes a historical block one record: its team, what it says,
    who made it, when, and under which ticket."""

    def score(value: Any) -> float | None:
        try:
            return None if value in (None, "") else float(value)
        except (TypeError, ValueError):
            return None

    justification = block.get("justification")
    return (
        _assessment_team_key(block.get("team")),
        block.get("state") or "NOT_SET",
        "" if justification in (None, "", "NOT_SET") else str(justification),
        _collapsed(block.get("details")),
        *_attribution(block),
        tuple(_tickets(block.get("ticket"))),
        score(block.get("rescored")),
        block.get("vector") or None,
    )


def _block_key(block: dict[str, Any]) -> tuple[Any, ...]:
    """One active block per team; historical blocks are records of their
    own and are only merged with an identical record."""
    if block.get("historical"):
        return ("historical", *_record_key(block))
    return ("active", _block_identity(block.get("team"), block.get("decides_versions")))


def _deduplicate_assessment_blocks(
    blocks: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """One active block per team, the newest, plus every distinct
    historical block. A historical block never stands in for a team's
    active one, nor the other way round."""
    unique: dict[tuple[Any, ...], tuple[int, dict[str, Any]]] = {}
    for index, block in enumerate(blocks):
        if not _assessment_team_key(block.get("team")):
            continue
        key = _block_key(block)
        candidate = dict(block)
        if _identity_team(key[1]) == "general":
            candidate["team"] = "General"
        existing = unique.get(key)
        if existing is None:
            unique[key] = (index, candidate)
            continue
        existing_index, existing_block = existing
        existing_timestamp = float(existing_block.get("timestamp") or 0)
        candidate_timestamp = float(candidate.get("timestamp") or 0)
        if candidate_timestamp > existing_timestamp or (
            candidate_timestamp == existing_timestamp
            and len(str(candidate.get("details") or ""))
            >= len(str(existing_block.get("details") or ""))
        ):
            unique[key] = (existing_index, candidate)
    return [block for _index, block in sorted(unique.values(), key=lambda item: item[0])]


def clear_global_assessment(details: str) -> str:
    """Clear the current General block and shared Global fields, keeping
    team blocks, historical records, change requests and the version scope.
    Unlike removing a block, this also works without a General block."""
    text = strip_changes_requests(_PENDING_MARKER.sub("", details or ""))
    kept = [
        text[start:end].strip()
        for start, end, key, historical in _team_block_spans(text)
        if key != "general" or historical
    ]
    return with_changes_requests("\n\n".join(kept), changes_requests(details))


def reopen_global_assessment(
    details: str, project_uuid: str | None = None
) -> tuple[str, str]:
    """Clear Global and withdraw the approval from the remaining active teams."""
    kept = without_active_approval(clear_global_assessment(details))
    state = calculate_aggregated_state(kept, project_uuid)
    if state != "NOT_SET":
        kept += "\n\n[Status: Pending Review]"
    return state, kept


def without_active_approval(details: str) -> str:
    """Keep the rationale and historical records, removing active signatures."""
    kept = details
    for start, end, _, historical in reversed(_team_block_spans(kept)):
        if historical:
            continue
        header_end = kept.find("---", start + 3, end)
        if header_end >= 0:
            header = re.sub(r"(?<!\s)\s*+\[Reviewed (?:By|At):[^\]]*\]", "", kept[start:header_end])
            kept = kept[:start] + header + kept[header_end:]
    return kept


def remove_assessment_blocks(details: str, team: str | None = None, coverage: str | None = None) -> str:
    """Remove one team's block from stored assessment text, or everything.

    ``team`` names the block to remove ("General" for the global one);
    ``None`` removes the whole assessment. The text of the other blocks and
    anything stored ahead of them is kept exactly as it was, except the
    response, which is removed with the General assessment. The pending
    review marker is dropped; the caller decides whether the result needs one.
    """
    if not details:
        return ""
    if team is None:
        return ""
    text = re.sub(r"\[Status: Pending Review\]", "", details, flags=re.IGNORECASE)
    headers = list(re.finditer(r"---(?=\s*\[Team:)", mask_ssvc_details(text)))
    if not headers:
        return text.strip()
    wanted = _block_identity(team, coverage)
    lead = text[: headers[0].start()]
    if wanted == "general":
        # The response is part of the General assessment and goes with it.
        lead = set_shared_response(lead, None)
    spans = _team_block_spans(text)
    # Deleting a team's assessment deletes its current one; its historical
    # records stay unless they are all the team has.
    active = any(key == wanted and not historical for _s, _e, key, historical in spans)
    kept = [lead]
    for start, end, key, historical in spans:
        if key == wanted and (not historical or not active):
            continue
        kept.append(text[start:end])
    return "\n\n".join(part.strip() for part in kept if part.strip())


_PENDING_MARKER = re.compile(r"\[Status: Pending Review\]", re.IGNORECASE)


_HISTORICAL_TAG = re.compile(r"\[Historical:\s*yes\s*\]", re.IGNORECASE)


def _team_block_spans(text: str) -> list[tuple[int, int, str, bool]]:
    """Start, end, block identity and whether it is historical, of each block."""
    headers = list(re.finditer(r"---(?=\s*\[Team:)", mask_ssvc_details(text)))
    spans = []
    for index, match in enumerate(headers):
        end = headers[index + 1].start() if index + 1 < len(headers) else len(text)
        block = text[match.start():end]
        header_end = block.find("---", 3)
        header = block[3:header_end] if header_end != -1 else block[3:]
        name = re.search(r"\[Team:\s*([^\]]+)\]", header)
        coverage = re.search(r"\[Decides Versions:\s*([^\]]*)\]", header)
        spans.append(
            (
                match.start(),
                end,
                _block_identity(name.group(1), coverage.group(1) if coverage else None) if name else "",
                bool(_HISTORICAL_TAG.search(header)),
            )
        )
    return spans


def active_assessment_block(details: str, team: str, coverage: str | None = None) -> str | None:
    """``team``'s current block of ``details`` exactly as stored, without
    the pending-review marker; ``None`` when the team has none."""
    wanted = _block_identity(team, coverage)
    for start, end, key, historical in _team_block_spans(details or ""):
        if key == wanted and not historical:
            return _PENDING_MARKER.sub("", details[start:end]).strip()
    return None


def replace_assessment_block(details: str, team: str, rendered: str, coverage: str | None = None) -> str:
    """``details`` with ``team``'s active block replaced by ``rendered``;
    all other text, the team's historical blocks included, stays exactly as
    it was."""
    wanted = _block_identity(team, coverage)
    for start, end, key, historical in _team_block_spans(details):
        if key != wanted or historical:
            continue
        block = details[start:end]
        # The review marker after the last block is not part of the block.
        marker = _PENDING_MARKER.search(block)
        if marker:
            end = start + marker.start()
            block = details[start:end]
        trailing = block[len(block.rstrip()):]
        return details[:start] + rendered.strip() + trailing + details[end:]
    return details


def insert_assessment_blocks(
    details: str, rendered_blocks: list[str], *, first: bool = False
) -> str:
    """``details`` with ``rendered_blocks`` added: before the first block when
    ``first``, otherwise after the last one. A pending-review marker stays
    at the very end."""
    if not rendered_blocks:
        return details
    pending = bool(_PENDING_MARKER.search(details or ""))
    text = _PENDING_MARKER.sub("", details or "").strip()
    added = "\n\n".join(block.strip() for block in rendered_blocks)
    spans = _team_block_spans(text)
    if first and spans:
        start = spans[0][0]
        parts = [text[:start], added, text[start:]]
    else:
        parts = [text, added]
    result = "\n\n".join(part.strip() for part in parts if part.strip())
    return f"{result}\n\n[Status: Pending Review]" if pending else result


def _same_justification(left: Any, right: Any) -> bool:
    def norm(value: Any) -> str:
        return "" if value in (None, "", "NOT_SET") else str(value)

    return norm(left) == norm(right)


def _collapsed(value: Any) -> str:
    return " ".join(str(value or "").split())


def _same_assessment(stored: dict[str, Any], new: dict[str, Any]) -> bool:
    """Whether two blocks say the same, apart from attribution and metadata."""

    def score(value: Any) -> float | None:
        try:
            return None if value in (None, "") else float(value)
        except (TypeError, ValueError):
            return None

    return (
        stored.get("state") == new.get("state")
        and _same_justification(stored.get("justification"), new.get("justification"))
        and _collapsed(stored.get("details")) == _collapsed(new.get("details"))
        and score(stored.get("rescored")) == score(new.get("rescored"))
        and (stored.get("vector") or None) == (new.get("vector") or None)
        and (stored.get("ssvc") or None) == (new.get("ssvc") or None)
        and _collapsed(stored.get("ssvc_details")) == _collapsed(new.get("ssvc_details"))
        and (stored.get("copied_from") or None) == (new.get("copied_from") or None)
    )


def missing_required_ticket(
    details: str, stored: str, team: str | None, required: list[str],
) -> str | None:
    """Check the saved scope and any other changed decisions in the same submission."""
    target = _assessment_team_key(team or "General")
    previous = None
    blocks = _parse_assessment_blocks(details)[1]
    for block in blocks:
        if block.get("historical") or block["state"] not in required or _tickets(block.get("ticket")):
            continue
        key = _assessment_team_key(block["team"])
        if key == "general" and _team_tickets(blocks):
            continue
        if key != target:
            # An unrelated save need not repair legacy decisions on other teams.
            if previous is None:
                previous = {_block_key(b): b for b in _parse_assessment_blocks(stored)[1] if not b.get("historical")}
            old = previous.get(_block_key(block))
            if old and not _tickets(old.get("ticket")) and _same_assessment(old, block):
                continue
        return block["team"]
    return None


def _metadata_differs(stored: dict[str, Any], new: dict[str, Any]) -> bool:
    """Whether ticket, evidence, coverage or assignment differ."""

    return (
        _tickets(stored.get("ticket")) != _tickets(new.get("ticket"))
        or (stored.get("evidence_reviewed") or None) != (new.get("evidence_reviewed") or None)
        or (stored.get("version_coverage") or None) != (new.get("version_coverage") or None)
        or sorted(stored.get("assigned") or []) != sorted(new.get("assigned") or [])
    )


def _attribution(block: dict[str, Any]) -> tuple[Any, ...]:
    user = block.get("user")
    return (
        None if user in (None, "", "unknown") else user,
        float(block["timestamp"]) if block.get("timestamp") else None,
        block.get("reviewer") or None,
        block.get("reviewed_at_ms") or None,
    )


def _holds_something(block: dict[str, Any]) -> bool:
    """Whether a block tracks anything beside a decision: a text, a ticket,
    assignees, evidence, version coverage or an SSVC decision. As
    ``_holds_something`` in the repair reads it."""
    return bool(
        str(block.get("details") or "").strip()
        or block.get("ticket")
        or block.get("assigned")
        or block.get("evidence_reviewed")
        or block.get("version_coverage")
        or block.get("decides_versions")
        or block.get("ssvc")
    )


def _worth_keeping(block: dict[str, Any]) -> bool:
    return bool(
        block.get("historical")
        or (block.get("state") or "NOT_SET") != "NOT_SET"
        or _holds_something(block)
    )


def keep_team_records(
    stored: str, new: str, *, saved_team: str | None, saved_coverage: str | None = None
) -> str:
    """``new`` with every assessed block of ``stored`` that it drops kept.

    A save replaces the saved team's own block (``saved_team``; ``None`` is
    the General assessment); leaving that block out clears it. Any other
    team's assessed block a save leaves out, for example because the
    client's view lacked it, stays as ``[Historical: yes]`` with every tag
    and its text: it no longer counts, and nothing is lost (ADR 0003). When
    the save sends only historical records of that team, its current block
    stays current: a record never retires a team's assessment. A
    team save never removes the General assessment; it comes back as it was.
    A historical block is a record, never a team's current assessment: a
    save that leaves it out, the saved team's own included, gets it back.
    Deleting a block is ``remove_assessment_blocks``' job.

    A save that is not an approval (``new`` is pending review) does not
    re-attribute a block whose assessment it leaves as it was: another
    team's block, or the saved team's when only its ticket, evidence,
    coverage or assignment changed, keeps assessor, date and reviewer.
    """
    if not stored:
        return new
    _shared, stored_blocks = _parse_assessment_blocks(stored)
    stored_blocks = _deduplicate_assessment_blocks(stored_blocks)
    if not stored_blocks:
        return new
    _shared, new_blocks = _parse_assessment_blocks(new or "")
    new_blocks = _deduplicate_assessment_blocks(new_blocks)
    saved = _block_identity(saved_team or "General", saved_coverage)
    by_team = {
        _block_identity(block["team"], block.get("decides_versions")): block
        for block in new_blocks
        if not block.get("historical")
    }
    new_records = {
        _record_key(block) for block in new_blocks if block.get("historical")
    }
    # Teams the new text has only historical records of. A client that took
    # such a record for the team's current block must not retire it.
    recorded_only = {
        _block_identity(block["team"], block.get("decides_versions"))
        for block in new_blocks
        if block.get("historical")
    } - set(by_team)
    # A team whose assessment another team took over ([Copied From]) is
    # retired by the save, even where it sent only that team's records.
    copied_teams = {
        _assessment_team_key(block.get("copied_from"))
        for block in new_blocks
        if block.get("copied_from") and not block.get("historical")
    }
    recorded_only = {key for key in recorded_only if _identity_team(key) not in copied_teams}

    result = new or ""
    if _PENDING_MARKER.search(result):
        # Not an approval: a block whose assessment did not change keeps
        # who made it and when. A change of ticket, evidence, coverage or
        # assignment alone is not a new assessment.
        for block in stored_blocks:
            key = _block_identity(block["team"], block.get("decides_versions"))
            current = by_team.get(key)
            if (
                block.get("historical")
                or current is None
                or not _same_assessment(block, current)
                or not (key != saved or _metadata_differs(block, current))
                or _attribution(block) == _attribution(current)
            ):
                continue
            result = replace_assessment_block(
                result,
                current["team"],
                coverage=current.get("decides_versions"),
                rendered=render_team_block(
                    {
                        **current,
                        "user": block.get("user"),
                        "timestamp": block.get("timestamp"),
                        "reviewer": block.get("reviewer"),
                        "reviewed_at_ms": block.get("reviewed_at_ms"),
                    }
                ),
            )
    general: list[str] = []
    kept: list[str] = []
    for block in stored_blocks:
        key = _block_identity(block["team"], block.get("decides_versions"))
        if not _worth_keeping(block):
            continue
        if not block.get("historical") and (key in by_team or key == saved):
            continue
        if _record_key({**block, "historical": True}) in new_records:
            # The save sends this record back as it was.
            continue
        if (
            not block.get("historical")
            and key != saved
            and _identity_team(key) == _identity_team(saved)
        ):
            # Another decision of the saved team (its own, or for other
            # versions) stays current: one decision never retires another.
            kept.append(render_team_block(block))
            continue
        if _identity_team(key) == "general" and not block.get("historical"):
            general.append(render_team_block(block))
        elif not block.get("historical") and key in recorded_only:
            # Another team's current assessment stays current: the save
            # sent only that team's historical records, nobody retired it.
            kept.append(render_team_block(block))
        elif (
            not block.get("historical")
            and (block.get("state") or "NOT_SET") == "NOT_SET"
            and not (block.get("copied_from") or None)
            and _identity_team(key) not in {
                _assessment_team_key(b.get("copied_from"))
                for b in new_blocks if b.get("copied_from")
            }
        ):
            # An open block (ticket, assignees, notes; no decision yet) is
            # nobody's decision to retire: it stays as it is.
            kept.append(render_team_block(block))
        else:
            kept.append(render_team_block({**block, "historical": True}))
    result = insert_assessment_blocks(result, general, first=True)
    result = insert_assessment_blocks(result, kept)
    return result


def non_compliant_approval_scopes(group: dict[str, Any], *, view: ScopeView | None = None) -> list[tuple[Scope, set[str]]]:
    """Current approved decisions authored by their reviewer, per approval scope."""
    if not flag_self_approved_assessments():
        return []

    def details(instance: dict[str, Any]) -> str:
        return instance.get("analysis_details") or instance.get("analysisDetails") or ""

    if not any("[Reviewed By:" in details(instance)
               for version in group.get("affected_versions") or []
               for instance in version.get("components") or []):
        return []

    result = []
    for scope in (view or assessment_scopes(group)).scopes:
        flagged: set[str] = set()
        if scope.pending:
            continue
        global_reviewers = set()
        decisions = []
        # Each finding is judged by the blocks that decide its version.
        decided = [
            component
            for version in scoped_group(group, scope.instances)["affected_versions"]
            for component in version["components"]
        ]
        for text in {details(instance) for instance in decided}:
            blocks = [block for block in _assessment_blocks_for_read(text)[1]
                      if not block.get("historical") and _decides(block.get("state"))]
            final_reviewer = next((b["reviewer"] for b in blocks if b["team"] == "General" and b["reviewer"]), None)
            if final_reviewer:
                global_reviewers.add(final_reviewer)
            for block in blocks:
                author = re.sub(r" \(via [A-Za-z0-9 ._-]+\)$", "", str(block.get("user") or ""))
                decisions.append((block["team"], author, final_reviewer or block.get("reviewer")))

        # Older records may only stamp the Global block, even when the team
        # decision it approved is on another finding in the same scope.
        shared_reviewer = next(iter(global_reviewers)) if len(global_reviewers) == 1 else None
        has_teams = any(team != "General" for team, _, _ in decisions)
        for team, author, reviewer in decisions:
            if team == "General" and has_teams:
                continue
            if author and author != "unknown" and author == (reviewer or shared_reviewer):
                flagged.add(team)
        if flagged:
            result.append((scope, flagged))
    return result


def non_compliant_assessment_teams(group: dict[str, Any], *, view: ScopeView | None = None) -> list[str]:
    return sorted({team for _, teams in non_compliant_approval_scopes(group, view=view) for team in teams})


def assessment_compliance_fields(group: dict[str, Any], *, view: ScopeView | None = None) -> dict[str, Any]:
    teams = non_compliant_assessment_teams(group, view=view)
    return {
        "non_compliant_assessment_teams": teams,
        "non_compliant_lifecycle": non_compliant_lifecycle() if teams else None,
    }


def with_review_provenance(stored: str, details: str, *, reviewer: str | None = None,
                           reviewed_at_ms: int | None = None) -> str:
    """Stamp an explicit approval, or preserve the review of unchanged work.

    History is immutable. Assessor and assessment date describe the original
    work; reviewer and review date describe the separate approval event.
    Client-supplied approval times are never accepted as new provenance.
    """
    # A block is its team and the versions it decides: a dedicated record must
    # never be compared with, or written over, the team's own block (ADR 0033).
    previous = {
        _block_identity(block['team'], block.get('decides_versions')): block
        for block in parse_assessment_blocks(stored)[1] if not block.get('historical')
    }
    result = details
    for block in parse_assessment_blocks(details)[1]:
        if block.get('historical'):
            continue
        old = previous.get(_block_identity(block['team'], block.get('decides_versions')))
        same = old is not None and _same_assessment(old, block)
        updated = dict(block)
        if reviewer is not None and block.get('state') not in (None, '', 'NOT_SET'):
            updated.update(reviewer=reviewer, reviewed_at_ms=reviewed_at_ms)
            if same:
                updated.update(user=old.get('user'), timestamp=old.get('timestamp'))
        elif same:
            updated.update(reviewer=old.get('reviewer'), reviewed_at_ms=old.get('reviewed_at_ms'))
        else:
            # A new/changed draft cannot claim a review supplied by its caller.
            updated.update(reviewer=None, reviewed_at_ms=None)
        if updated != block:
            result = replace_assessment_block(
                result, block['team'], render_team_block(updated),
                coverage=block.get('decides_versions'),
            )
    return result


def without_historical_blocks(details: str) -> str:
    """See ``_without_historical_blocks``; parsed once per distinct text."""
    if not isinstance(details, str):
        return _without_historical_blocks(details)
    return _without_historical_blocks_cached(details)


@functools.lru_cache(maxsize=8192)
def _without_historical_blocks_cached(details: str) -> str:
    return _without_historical_blocks(details)


def _without_historical_blocks(details: str) -> str:
    """``details`` without its historical team blocks.

    A historical block is a record, not the finding's decision: its
    rescoring tags and the CVSS vectors its text quotes do not rescore the
    finding. Read a finding's rescoring from this text. Everything else is
    kept as it is.
    """
    text = str(details or "")
    if not _HISTORICAL_TAG.search(text):
        return text
    spans = _team_block_spans(text)
    if not spans:
        return text
    kept = [text[: spans[0][0]]]
    kept.extend(text[start:end] for start, end, _key, historical in spans if not historical)
    return "".join(kept)


def blocks_in_team_order(details: str) -> str:
    """``details`` with its team blocks sorted by team, General first.

    The order of the blocks carries no meaning; writers differ in it (a save
    appends a new team's block, a carry-over keeps the predecessor's order).
    For comparing two texts only: the result is not meant to be stored.
    """
    text = str(details or "")
    spans = _team_block_spans(text)
    if len(spans) < 2:
        return text
    blocks = sorted(
        (
            (key != "general", key, index, text[start:end].strip())
            for index, (start, end, key, _historical) in enumerate(spans)
        )
    )
    return "\n\n".join(
        [text[: spans[0][0]].strip(), *(block for *_order, block in blocks)]
    ).strip()


def historical_blocks_of(details: str) -> list[str]:
    """The historical team blocks of ``details``, each exactly as stored.

    They are the records of this one finding. A writer that rebuilds the
    current blocks of several findings puts each finding's own back with
    ``insert_assessment_blocks``.
    """
    text = _PENDING_MARKER.sub("", str(details or ""))
    return [
        text[start:end].strip()
        for start, end, _key, historical in _team_block_spans(text)
        if historical
    ]


def parse_assessment_blocks(details: str) -> tuple[str, list[dict[str, Any]]]:
    """Split stored assessment text into unstructured text and team blocks."""
    return _parse_assessment_blocks(details)


def process_assessment_details(
    new_details: str,
    user: str,
    role: str,
    team: str | None = None,
    state: str = "NOT_SET",
    existing_details: str = "",
    assigned: list[str] | None = None,
    justification: str | None = None,
    ticket: str | None = None,
    decides_versions: str | None = None,
) -> tuple[str, str]:
    """
    Parses and merges assessment details, preserving multi-team blocks.

    ``justification`` sets the target team's justification; ``None`` keeps
    the one it has.

    The finding's response is kept as the existing text has it; a tag in
    ``new_details`` never changes it. Changing it is the save use case's.
    """
    role = role.upper() if role else "ANALYST"
    target_team = team if team else "General"
    new_details = strip_ssvc_details(new_details)

    # 1. Parse Existing Blocks
    shared_text, parsed_blocks = _parse_assessment_blocks(existing_details)
    blocks_list = _deduplicate_assessment_blocks(parsed_blocks)
    # The response stands beside the blocks. It is taken out here so that it
    # is neither moved into a General block with legacy text nor lost.
    final_response = analysis_response(existing_details)
    shared_text = set_shared_response(shared_text, None)

    # 2. Extract Metadata from New Content (if Reviewer)
    new_rescored_val = None
    new_rescored_vector = None
    if role == "REVIEWER":
        match_score = RE_SCORE.search(new_details)
        if match_score:
            try:
                new_rescored_val = float(match_score.group(1))
            except ValueError:
                pass

        match_vector = RE_VECTOR.search(new_details, 0, closed_tags_end(new_details)) or RE_ANY_VECTOR.search(
            new_details
        )
        if match_vector:
            new_rescored_vector = match_vector.group(1).strip()

    # 3. Clean New Content (Strip all headers and tags)
    content = re.sub(r"---.*?---", "", new_details, flags=re.DOTALL)
    content = without_tags(
        r"\[(Rescored|Rescored Vector|Assessed By|Reviewed By|Reviewed At|Team|State):\s*[^\]]*\]",
        content,
    )
    content = re.sub(RESPONSE_TAG_PATTERN, "", content, flags=re.IGNORECASE)
    content = re.sub(r"\[Status: Pending Review\]", "", content, flags=re.IGNORECASE)
    # Remove trailing metadata like "Assessed -- user" or "-- user"
    content = re.sub(r"\bAssessed\s*--\s*\S+", "", content)
    content = without_signatures(content)
    content = content.strip()

    # 4. Handle Legacy text: If shared_text exists but no General block, move it
    if shared_text and not any(
        _assessment_team_key(b["team"]) == "general" and not b.get("historical")
        for b in blocks_list
    ):
        blocks_list.insert(
            0,
            {
                "team": "General",
                "state": "NOT_SET",
                "user": "unknown",
                "details": shared_text,
                "rescored": None,
                "vector": None,
            },
        )
        shared_text = ""

    # 5. Update Target Team Block. A historical block of the team is a
    # record; it stays beside the team's new assessment. The block is the
    # team's own decision, or its decision for the versions ``decides_versions``
    # lists (ADR 0033).
    target_key = _block_identity(target_team, decides_versions)
    target_block = next(
        (
            block
            for block in blocks_list
            if _block_identity(block["team"], block.get("decides_versions")) == target_key
            and not block.get("historical")
        ),
        None,
    )

    # Logic for Reviewer vs Analyst
    final_user = user
    final_reviewer = None
    if role == "REVIEWER":
        final_reviewer = user
        # Preserve original assessor if we are reviewing their work
        final_user = (target_block.get("user") if target_block else None) or user
    else:
        # Analyst update clears previous review
        final_user = user
        final_reviewer = None

    # Rescore Logic: Use new tags if provided, otherwise preserve existing per-team tags
    res_val = (
        new_rescored_val
        if new_rescored_val is not None
        else (target_block.get("rescored") if target_block else None)
    )
    res_vec = (
        new_rescored_vector
        if new_rescored_vector
        else (target_block.get("vector") if target_block else None)
    )

    # Assigned: Use new list if provided, otherwise preserve existing
    final_assigned = (
        assigned
        if assigned is not None
        else (target_block.get("assigned", []) if target_block else [])
    )

    changed = {
        "historical": False,
        "state": state,
        "user": final_user,
        "reviewer": final_reviewer,
        "rescored": res_val,
        "vector": res_vec,
        "assigned": final_assigned,
        "details": content,
        # When this assessment was made. A reviewer who approves does not
        # re-date the assessor's work.
        "timestamp": (
            target_block.get("timestamp")
            if role == "REVIEWER" and target_block and target_block.get("timestamp")
            else int(time.time() * 1000)
        ),
    }
    if justification is not None:
        changed["justification"] = justification
    if ticket is not None:
        changed["ticket"] = ticket.strip()
    changed["decides_versions"] = _coverage_text(decides_versions)
    if target_block:
        target_block.update(changed)
    else:
        blocks_list.append({"team": target_team, **changed})
    blocks_list = _deduplicate_assessment_blocks(blocks_list)

    # 6. Reconstruct Final String
    final_parts = []
    shared_text = set_shared_response(shared_text, final_response)
    if shared_text:
        final_parts.append(shared_text)

    for b in blocks_list:
        # Skip empty blocks if they aren't the target and aren't set. A
        # block with a ticket, assignees, evidence or coverage is kept: it
        # tracks work even without a decision.
        if (
            _block_identity(b["team"], b.get("decides_versions")) != target_key
            and not b.get("historical")
            and b["state"] == "NOT_SET"
            and not _holds_something(b)
        ):
            continue

        # One renderer for every writer: it keeps every tag a block has
        # (date, justification, ticket, review confirmations). This function
        # used to write a subset and dropped the others from all blocks.
        final_parts.append(render_team_block(b))

    final_str = "\n\n".join(final_parts).strip()

    # Add Pending Status if updated by Analyst
    if role == "ANALYST" and "[Status: Pending Review]" not in final_str:
        final_str += "\n\n[Status: Pending Review]"

    # 7. Aggregate State
    agg_state = calculate_aggregated_state(final_str)

    return final_str, agg_state


def calculate_aggregated_state(details: str, project_uuid: str | None = None) -> str:
    """
    Parses and calculates aggregated state. General block has precedence if set.

    With ``project_uuid``, only the blocks that decide that project version
    count (ADR 0033).
    """
    if project_uuid:
        details = decisive_details(details, Version(str(project_uuid)))
    _, parsed_blocks = _parse_assessment_blocks(details)
    blocks_list = _deduplicate_assessment_blocks(parsed_blocks)

    if not blocks_list:
        return "NOT_SET"

    # Order of precedence:
    # 1. Any block named 'General' (if set)
    # 2. Worst state of all teams

    # The effective Global decision: the reviewer's General block, else the
    # worst team decision (global_decision); what Dependency-Track receives.
    return global_decision(blocks_list)["state"]
