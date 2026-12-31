"""Validate uploaded CycloneDX SBOMs and assemble them into one project SBOM.

Pure functions: no I/O, no clock, no database. Storage and the upload route
decide which uploads exist; this module decides what they add up to.

Identity follows ``finding_lifecycle_services.component_identity``, plus the
version, so a component keeps its key when a source recreates it.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

import attrs
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from jsonschema import FormatChecker, ValidationError
from jsonschema import validators as jsonschema_validators

from .finding_lifecycle_services import component_identity
from .ports import DESCRIBED_SOFTWARE_PROPERTY

BOM_FORMAT = "CycloneDX"
SPEC_VERSION = "1.6"
# Every CycloneDX JSON version the schema library ships that is at least 1.4.
# Accept the newest version the producing tools emit, so uploads are not
# refused for being current. Output is always CycloneDX 1.6 (SPEC_VERSION).
SUPPORTED_SPEC_VERSIONS = ("1.4", "1.5", "1.6", "1.7")
_validators: dict[str, Any] = {}
# The syntax of a URL or a relative reference (RFC 3987), read once from left to
# right: a scheme or no ":" in the first segment, brackets around an IP address
# only, at most one "#", and "%" only before two hexadecimal digits.
_IRI_CHARACTER = r"(?:[^\x00-\x20\x7f-\x9f\"<>\\^`{|}%\[\]#]|%[0-9A-Fa-f]{2})"
_IRI_REFERENCE = re.compile(
    rf"(?:[A-Za-z][A-Za-z0-9+.\-]*+:|(?![^/?#]*:))"
    rf"(?://(?:{_IRI_CHARACTER}*@)?\[[0-9A-Fa-fvV:.]+\])?"
    rf"{_IRI_CHARACTER}*+(?:#{_IRI_CHARACTER}*+)?"
)
DEFAULT_LIMITS = {
    "max_bytes": 20 * 1024 * 1024,
    "max_components": 50_000,
    "max_depth": 16,
}

# Bom-ref prefixes of the nodes mosa creates: a root for a source without
# a single root, and the root of a project version.
CREATED_ROOT_PREFIX = "mosa-root:"
PROJECT_REF_PREFIX = "mosa-project:"

# Fields whose values must agree across sources for one component key.
CONFLICT_FIELDS = ("purl", "licenses", "hashes")


class SbomValidationError(ValueError):
    """The uploaded document is not an acceptable CycloneDX SBOM."""


class SbomTooLarge(SbomValidationError):
    """The uploaded document is above the size limit (HTTP 413)."""


def parse_upload(raw: bytes, limits: Mapping[str, int] | None = None) -> dict[str, Any]:
    """Parse and structurally check one upload. Returns the BOM object.

    Checks the size, JSON syntax, the format marker, the spec version, the
    counts and nesting depth of components, and then the official CycloneDX
    JSON schema of that version. It does not fetch anything the document
    names.
    """
    lim = {**DEFAULT_LIMITS, **(limits or {})}
    if len(raw) > lim["max_bytes"]:
        raise SbomTooLarge("SBOM exceeds the size limit")
    try:
        bom = json.loads(raw.decode("utf-8"))
        # An escape such as "\ud800" is valid JSON for half a character. Such a
        # text cannot be stored or sent, so it is refused here and not later.
        json.dumps(bom, ensure_ascii=False).encode("utf-8")
    except (UnicodeError, ValueError) as exc:  # ValueError: also a number of thousands of digits
        raise SbomValidationError("SBOM is not UTF-8 JSON") from exc
    except RecursionError as exc:
        raise SbomValidationError("SBOM nests JSON too deeply") from exc
    if not isinstance(bom, dict):
        raise SbomValidationError("SBOM must be a JSON object")
    if bom.get("bomFormat") != BOM_FORMAT:
        raise SbomValidationError("SBOM is not a CycloneDX document")
    spec = bom.get("specVersion")
    if spec not in SUPPORTED_SPEC_VERSIONS:
        raise SbomValidationError("Unsupported CycloneDX spec version (1.4 to 1.7 are accepted)")
    components = bom.get("components", [])
    if not isinstance(components, list):
        raise SbomValidationError("components must be an array")
    count = 0
    stack: list[tuple[Any, int]] = [(components, 1)]
    metadata = bom.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    if isinstance(root, dict):
        stack.append(([root], 1))
    while stack:
        items, depth = stack.pop()
        if depth > lim["max_depth"]:
            raise SbomValidationError("SBOM nests components too deeply")
        for item in items:
            if not isinstance(item, dict):
                raise SbomValidationError("Each component must be an object")
            count += 1
            if count > lim["max_components"]:
                raise SbomValidationError("SBOM has too many components")
            nested = item.get("components")
            if nested is not None:
                if not isinstance(nested, list):
                    raise SbomValidationError("components must be an array")
                stack.append((nested, depth + 1))
    try:
        error = _schema_error(bom, spec)
    except RecursionError as exc:
        # Other parts of the document, such as services, can also nest.
        raise SbomValidationError("SBOM nests objects too deeply") from exc
    if error is not None:
        raise SbomValidationError(f"SBOM does not match the CycloneDX {spec} schema: {error[:300]}")
    return bom


def _schema_error(bom: dict[str, Any], spec: str) -> str | None:
    """The first error of the official CycloneDX JSON schema, or None."""
    error = next(_schema_validator(spec).iter_errors(bom), None)
    return None if error is None else str(error)


def _schema_validator(spec: str) -> Any:
    """The validator of the official CycloneDX JSON schema of one spec version.

    It is the validator the CycloneDX library builds (its schema, its
    referenced schemas and its format checks), with two checks replaced:

    - The library's ``uniqueItems`` check compares every pair of items, so its
      time grows with the square of an array's length. A BOM of 8,000
      components took 36 seconds and one at the component limit about 20
      minutes. ``_unique_items`` gives the same answer in linear time.
    - Its check of URLs runs a general grammar parser, about 20 ms per URL. A
      BOM of 100 components with three URLs each took 6 seconds.
      ``_IRI_REFERENCE`` accepts every URL the parser accepts, and a few with
      rare characters that it refuses.
    """
    validator = _validators.get(spec)
    if validator is None:
        official = JsonStrictValidator(SchemaVersion.from_version(spec))._validator
        linear = jsonschema_validators.extend(type(official), {"uniqueItems": _unique_items})
        formats = FormatChecker(formats=())
        formats.checkers = {
            **official.format_checker.checkers,
            "iri-reference": (_is_iri_reference, ()),
        }
        # Build the new class with the settings of the official instance, the
        # way jsonschema's own ``Validator.evolve`` copies them.
        settings = {
            field.alias: getattr(official, field.name)
            for field in attrs.fields(type(official))
            if field.init
        }
        settings["format_checker"] = formats
        validator = linear(**settings)
        _validators[spec] = validator
    return validator


def _is_iri_reference(instance: object) -> bool:
    return not isinstance(instance, str) or _IRI_REFERENCE.fullmatch(instance) is not None


def _unique_items(validator: Any, unique: bool, instance: Any, _schema: Any):
    """The ``uniqueItems`` rule of JSON Schema, in linear time."""
    if unique and validator.is_type(instance, "array") and not _all_distinct(instance):
        yield ValidationError("The array has non-unique elements")


def _all_distinct(items: list[Any]) -> bool:
    """True when no two items are equal as JSON values. Each item is compared
    through its canonical JSON text (sorted keys), so the order of an object's
    keys does not matter, as in JSON Schema."""
    seen: set[str] = set()
    for item in items:
        text = json.dumps(item, sort_keys=True, separators=(",", ":"))
        if text in seen:
            return False
        seen.add(text)
    return True


@dataclass
class Conflict:
    key: str
    field: str
    sources: dict[str, Any]


@dataclass
class Assembly:
    bom: dict[str, Any]
    conflicts: list[Conflict] = field(default_factory=list)
    skipped: list[dict[str, Any]] = field(default_factory=list)
    unresolved_refs: int = 0
    # One entry per source: its root key, whether mosa created it, its
    # children, and the children a stored edit named that no longer exist.
    roots: list[dict[str, Any]] = field(default_factory=list)


def _flatten(components: Iterable[Mapping[str, Any]], depth: int = 1):
    for component in components:
        yield component, depth
        nested = component.get("components") or []
        yield from _flatten(nested, depth + 1)


def _key(component: Mapping[str, Any]) -> str | None:
    identity = component_identity(component)
    if identity is None:
        return None
    version = (component.get("version") or "").strip()
    return f"{identity}@{version}"


def _graph_root(bom: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The only component that nothing in the upload depends on, as assembly
    picks it when the upload has no ``metadata.component``. None otherwise."""
    components = [c for c, _depth in _flatten(bom.get("components") or [])]
    targeted = {
        str(child)
        for entry in bom.get("dependencies") or []
        if isinstance(entry, Mapping)
        for child in entry.get("dependsOn") or []
    }
    roots = [c for c in components if c.get("bom-ref") and str(c["bom-ref"]) not in targeted]
    return roots[0] if len(roots) == 1 else None


def upload_key(bom: Mapping[str, Any], digest: str) -> str:
    """The identity of one upload: the root object of its SBOM, the same
    root assembly shows for it (its ``metadata.component``, else the single
    root of its graph). An SBOM with neither is identified by its content, so
    an identical reupload replaces it and a changed one is kept beside it.
    The uploader's source is only a label."""
    root = _upload_root(bom)
    key = _key(root) if root is not None else None
    if key is None:
        return f"sha256:{digest}"
    if len(key) > 200 or not _is_path_safe(key):
        return f"sha256:{hashlib.sha256(key.encode('utf-8')).hexdigest()}"
    return key


def _upload_root(bom: Mapping[str, Any]) -> Mapping[str, Any] | None:
    return _metadata_component(bom) or _graph_root(bom)


def upload_root_identity(bom: Mapping[str, Any]) -> str | None:
    """The root object of an upload without its version, which stays the same
    from release to release: its package URL without the version, else its name.
    None for an SBOM without a root object, whose key is its content."""
    root = _upload_root(bom)
    return component_identity(root) if root is not None else None


def root_identity(text: str) -> str:
    """The root a person names for an upload token, as ``upload_root_identity``
    gives it. A version in a package URL is dropped. A name with one is refused
    and not cut, because a name may contain an "@" itself."""
    text = text.strip()
    if text.lower().startswith("sha256:"):
        raise ValueError(
            "This is the key of an SBOM without a named root. Give the SBOM a metadata.component "
            "with a name, and name that component here"
        )
    if text.lower().startswith("pkg:"):
        identity = component_identity({"purl": text})
    else:
        if text.rfind("@") > 0:
            raise ValueError(f"Name the SBOM root without its version, for example {text[:text.rfind('@')]}")
        identity = component_identity({"name": text})
    if not identity:
        raise ValueError("Name the SBOM root")
    return identity


def _is_path_safe(key: str) -> bool:
    """True when ``key`` can be the tail of a URL path and still name the same
    resource. The key comes from the uploaded document (a component's name,
    purl and version) and the routes address an upload by it. A client or proxy
    resolves ``.`` and ``..`` segments and may merge empty ones, so a key such
    as ``x@/../../other`` would address another version or project. Control
    characters and backslashes are refused for the same reason."""
    if any(ord(ch) < 32 or ch == "\\" for ch in key):
        return False
    return all(segment not in ("", ".", "..") for segment in key.split("/"))


def _metadata_component(bom: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The upload's own component (``metadata.component``) when it has an identity."""
    metadata = bom.get("metadata")
    if not isinstance(metadata, Mapping):
        return None
    component = metadata.get("component")
    if not isinstance(component, Mapping) or _key(component) is None:
        return None
    return component


def _with_metadata_root(bom: Mapping[str, Any]) -> tuple[Mapping[str, Any], str | None]:
    """The upload with its ``metadata.component`` present as a component that
    depends on the upload's top-level components, and that component's ref.
    Returns the upload unchanged (and no ref) when it names no component."""
    meta = _metadata_component(bom)
    if meta is None:
        return bom, None
    components = [*(bom.get("components") or []), *(meta.get("components") or [])]
    own = [str(c["bom-ref"]) for c, _depth in _flatten(components) if c.get("bom-ref")]
    meta_ref = str(meta.get("bom-ref") or "") or f"mosa-metadata:{_key(meta)}"
    if meta_ref in own:
        dependencies = list(bom.get("dependencies") or [])
        children = [
            str(child["bom-ref"]) for child in meta.get("components") or [] if child.get("bom-ref")
        ]
        if children and not any(str(entry.get("ref")) == meta_ref for entry in dependencies):
            dependencies.append({"ref": meta_ref, "dependsOn": children})
        return {**bom, "components": components, "dependencies": dependencies}, meta_ref
    dependencies = [entry for entry in bom.get("dependencies") or [] if isinstance(entry, Mapping)]
    # The upload's own entry for its metadata component says what that component
    # depends on, so it is not a reason to treat those components as targeted.
    # Without such an entry, the metadata component depends on the top-level ones.
    has_entry = any(str(entry.get("ref")) == meta_ref for entry in dependencies)
    targeted = {
        str(child)
        for entry in dependencies
        if str(entry.get("ref")) != meta_ref
        for child in entry.get("dependsOn") or []
    }
    tops = [ref for ref in own if ref not in targeted] or own
    injected = {
        **{k: v for k, v in meta.items() if k != "components"},
        "type": meta.get("type") or "application",
        "bom-ref": meta_ref,
    }
    extended = {
        **bom,
        "components": [injected, *components],
        "dependencies": [
            *(bom.get("dependencies") or []),
            *([] if has_entry else [{"ref": meta_ref, "dependsOn": tops}]),
        ],
    }
    return extended, meta_ref


def unnamed_root_name(source: str) -> str:
    """The name of a created root for a source that names no root itself. It is
    an opaque label: the source key is not used as the name."""
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:8]
    return f"Unnamed SBOM {digest}"


def _values(component: Mapping[str, Any]) -> dict[str, Any]:
    licenses = []
    for entry in component.get("licenses") or []:
        if isinstance(entry, dict):
            lic = entry.get("license") or {}
            value = lic.get("id") or lic.get("name") or entry.get("expression")
            if value:
                licenses.append(str(value))
    hashes = {}
    for entry in component.get("hashes") or []:
        if isinstance(entry, dict) and entry.get("alg") and entry.get("content"):
            hashes[str(entry["alg"]).upper()] = str(entry["content"]).lower()
    return {
        "purl": (component.get("purl") or "").strip() or None,
        "licenses": tuple(sorted(set(licenses))),
        "hashes": dict(sorted(hashes.items())),
    }


def assemble(
    uploads: Iterable[tuple[str, Mapping[str, Any]]],
    *,
    project_name: str,
    project_version: str,
    root_overrides: Mapping[str, Mapping[str, Any]] | None = None,
) -> Assembly:
    """Combine ``(source_key, bom)`` pairs into one CycloneDX 1.6 BOM.

    Sources are processed in sorted key order, so the result does not
    depend on upload order. Components with the same key merge. A field
    that differs between sources for one key is reported as a conflict,
    and the first source's value stays. A component with neither a purl
    nor a name is skipped and reported.

    Each source contributes one root. Its root is the upload's
    ``metadata.component`` when it names one; that component is added,
    depending on the upload's top-level components, when the upload does
    not list it. Without one, the root is the single root of the
    source's dependency graph. Otherwise (several roots, or none because
    of a cycle) mosa creates a root component for the source, named
    ``unnamed_root_name(source)`` unless ``root_overrides[source]``
    gives a ``name``, and makes it depend on the source's roots, or on all
    its components when there are none. A created root takes
    ``root_overrides[source]``: ``name``, ``version`` and ``children``
    (component keys). The version's root (``metadata``)
    depends on every source root.
    """
    overrides = root_overrides or {}
    ordered = sorted(uploads, key=lambda pair: pair[0])
    # Name and version of every component that has a purl. A component
    # without a purl (another tool's output of the same package) joins
    # the purl key when exactly one purl key has its name and version.
    purl_keys_by_name: dict[tuple[str, str], set[str]] = {}
    for _source, bom in ordered:
        for component, _depth in _flatten(bom.get("components") or []):
            key = _key(component)
            name = (component.get("name") or "").strip().lower()
            if key and name and (component.get("purl") or "").strip():
                version = (component.get("version") or "").strip()
                purl_keys_by_name.setdefault((name, version), set()).add(key)
    merged: dict[str, dict[str, Any]] = {}
    sources_of: dict[str, set[str]] = {}
    occurrences: dict[str, int] = {}
    values_of: dict[str, dict[str, dict[str, Any]]] = {}
    deps_of: dict[str, set[str]] = {}
    skipped: list[dict[str, Any]] = []
    conflicts: list[Conflict] = []
    unresolved = 0
    roots: list[dict[str, Any]] = []
    source_roots: list[str] = []
    # The roots that are the software an upload describes: the upload's own
    # component, or the root mosa creates. A root found in the dependency
    # graph is a listed package like any other.
    described: set[str] = set()
    pending: list[tuple[dict[str, Any], list[str]]] = []

    for source, upload in ordered:
        bom, meta_ref = _with_metadata_root(upload)
        ref_to_key: dict[str, str] = {}
        source_keys: set[str] = set()
        targeted: set[str] = set()
        flat = list(_flatten(bom.get("components") or []))
        for component, _depth in flat:
            key = _key(component)
            if key is not None and not (component.get("purl") or "").strip():
                candidates = purl_keys_by_name.get(
                    ((component.get("name") or "").strip().lower(),
                     (component.get("version") or "").strip()),
                    set(),
                )
                if len(candidates) == 1:
                    key = next(iter(candidates))
            if key is None:
                skipped.append({"source": source, "bom-ref": component.get("bom-ref"), "reason": "no purl or name"})
                continue
            ref = component.get("bom-ref")
            if ref:
                ref_to_key[str(ref)] = key
            source_keys.add(key)
            sources_of.setdefault(key, set()).add(source)
            occurrences[key] = occurrences.get(key, 0) + 1
            values_of.setdefault(key, {})[source] = _values(component)
            if key not in merged:
                merged[key] = {
                    "type": component.get("type") or "library",
                    "name": component.get("name") or "",
                    "version": (component.get("version") or "").strip(),
                    "bom-ref": key,
                    **{k: v for k, v in {
                        "purl": component.get("purl"),
                        "licenses": component.get("licenses"),
                        "hashes": component.get("hashes"),
                    }.items() if v},
                }
        for entry in bom.get("dependencies") or []:
            if not isinstance(entry, dict):
                continue
            ref = str(entry.get("ref") or "")
            if ref not in ref_to_key:
                unresolved += 1
                continue
            target = deps_of.setdefault(ref_to_key[ref], set())
            for child in entry.get("dependsOn") or []:
                child_key = ref_to_key.get(str(child))
                if child_key is None:
                    unresolved += 1
                else:
                    target.add(child_key)
                    if child_key != ref_to_key[ref]:
                        targeted.add(child_key)

        # The source's roots: its components that nothing in the source depends on.
        # The upload's own component, when it names one, is the source's root.
        meta_root = ref_to_key.get(meta_ref) if meta_ref else None
        root_keys = [meta_root] if meta_root is not None else sorted(source_keys - targeted)
        if meta_root is not None:
            described.add(meta_root)
        if len(root_keys) == 1:
            roots.append({
                "source": source, "key": root_keys[0], "created": False,
                "name": merged[root_keys[0]]["name"], "version": merged[root_keys[0]]["version"],
                "children": [], "default_children": [], "edited": False, "dropped_children": [],
            })
            source_roots.append(root_keys[0])
            continue

        # No single root: mosa creates one for this source.
        default_children = root_keys or sorted(source_keys)
        override = overrides.get(source) or {}
        key = f"{CREATED_ROOT_PREFIX}{source}"
        name = str(override.get("name") or unnamed_root_name(source))
        version = str(override.get("version") or project_version)
        merged[key] = {
            "type": "application",
            "name": name,
            "version": version,
            "bom-ref": key,
        }
        sources_of[key] = {source}
        occurrences[key] = 1
        wanted = override.get("children")
        children = list(default_children) if wanted is None else [str(c) for c in wanted]
        entry = {
            "source": source, "key": key, "created": True, "name": name, "version": version,
            "children": [], "default_children": default_children,
            "edited": wanted is not None, "dropped_children": [],
        }
        roots.append(entry)
        pending.append((entry, children))
        source_roots.append(key)
        described.add(key)

    # Children are checked once every source is merged, so a child from a
    # later source is kept. A child that no longer exists is reported.
    for entry, children in pending:
        present = sorted({c for c in children if c in merged and c != entry["key"]})
        entry["children"] = present
        entry["dropped_children"] = sorted(set(children) - set(present))
        deps_of[entry["key"]] = set(present)

    for key, per_source in values_of.items():
        for name in CONFLICT_FIELDS:
            seen = {src: vals[name] for src, vals in sorted(per_source.items())}
            distinct = {repr(v) for v in seen.values() if v not in (None, (), {})}
            if len(distinct) > 1:
                conflicts.append(Conflict(key=key, field=name, sources=seen))

    components = []
    for key in sorted(merged):
        component = dict(merged[key])
        count = occurrences[key]
        properties = [
            # One property per upload the component came from. An upload key may hold any
            # character, so a joined list could not be split again.
            *({"name": "mosa:source", "value": source} for source in sorted(sources_of[key])),
            {"name": "mosa:occurrences", "value": str(count)},
        ]
        if key in described:
            properties.append({"name": DESCRIBED_SOFTWARE_PROPERTY, "value": "true"})
        if key.startswith(CREATED_ROOT_PREFIX):
            properties.append({"name": "mosa:created-root", "value": "true"})
        if count > 1:
            # Merged from several uploads or several entries: say so explicitly.
            properties.append({"name": "mosa:deduplicated", "value": "true"})
        component["properties"] = properties
        components.append(component)

    project_ref = f"{PROJECT_REF_PREFIX}{project_name}@{project_version}"
    dependencies = [
        {"ref": project_ref, "dependsOn": sorted(set(source_roots))},
    ] + [
        {"ref": key, "dependsOn": sorted(deps_of.get(key, set()))}
        for key in sorted(merged)
    ]
    bom = {
        "bomFormat": BOM_FORMAT,
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": project_name,
                "version": project_version,
                "bom-ref": project_ref,
            }
        },
        "components": components,
        "dependencies": dependencies,
    }
    return Assembly(
        bom=bom, conflicts=conflicts, skipped=skipped,
        unresolved_refs=unresolved, roots=roots,
    )
