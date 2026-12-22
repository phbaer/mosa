"""The rules for project names.

Two rules have their home here, because several places apply each of them.

1. What a direct project or a version may be called (``is_valid_name``). The
   upload store creates the names, and an ``sbom:upload:<project>`` token
   scope names one project.

2. How a project is identified across backends (ADR 0026, ADR 0027). A
   project has an *ID*, a *label* and a *type*.

   The ID is internal. mosa's general surface (the project list, routes,
   stores, events, MCP) keys a project by it. Today it is the *full name*
   ``<namespace>:<name>`` of the project in its backend, where the
   Dependency-Track namespace is the default and is left out: ``Shop API``
   is the Dependency-Track project and ``direct:Shop API`` the direct
   project of the same name, and the two never collide. An ID may become a
   UUID later, so only this module reads what an ID is made of.

   The label is the name people see: the project's name in its backend,
   without a namespace (``project_label``). Two projects may share a label.
   The type says who holds the project and tells such two apart: ``managed``
   for a project another system holds (Dependency-Track, later others),
   ``direct`` for a project mosa holds itself.

   The direct project API, the upload store and the ``sbom:upload`` scopes
   key a direct project by its name in the store, the *local name*.
"""

from collections.abc import Iterable

MAX_NAME_LENGTH = 200
NAME_RULE = (
    f"1 to {MAX_NAME_LENGTH} characters, without '/' or control characters, and not '.' or '..'"
)

# The namespace of each backend. A further backend adds its own here.
DEFAULT_NAMESPACE = "dt"  # Dependency-Track
DIRECT_NAMESPACE = "direct"

NAMESPACE_SEPARATOR = ":"

# The types of a project (``ProjectBackend.project_type``).
PROJECT_TYPE_MANAGED = "managed"  # held by another system
PROJECT_TYPE_DIRECT = "direct"  # held by mosa, from uploaded SBOMs

# The namespaces that appear in a project ID. The default one never does.
_ID_NAMESPACES = (DIRECT_NAMESPACE,)


def is_valid_name(text: str) -> bool:
    """Whether ``text`` can name a project or a version.

    A name is one URL path segment, so it holds no '/'. Clients and proxies
    resolve the segments '.' and '..', so such a name would address its parent
    instead of itself. Spaces inside a name are fine; around it they are not.
    """
    return (
        bool(text)
        and text == text.strip()
        and len(text) <= MAX_NAME_LENGTH
        and "/" not in text
        and text not in (".", "..")
        and not any(ord(character) < 32 for character in text)
    )


def full_name(namespace: str, name: str) -> str:
    """The full name of the project ``name`` of the backend ``namespace``.

    The default namespace is left out, so the full name of a Dependency-Track
    project is its name as Dependency-Track spells it. No name that an
    installation stored before namespaces existed changes.
    """
    if namespace == DEFAULT_NAMESPACE:
        return name
    return f"{namespace}{NAMESPACE_SEPARATOR}{name}"


def parse_project_ref(text: str, namespaces: Iterable[str]) -> tuple[str, str]:
    """The namespace and the local name that ``text`` refers to.

    The text before the first ':' is a namespace only when it is one of
    ``namespaces``. Any other text is a Dependency-Track name as a whole,
    because Dependency-Track names may contain colons: ``acme:shop`` is the
    Dependency-Track project of that name unless ``acme`` is a namespace.
    """
    prefix, separator, local_name = text.partition(NAMESPACE_SEPARATOR)
    if separator and prefix in namespaces:
        return prefix, local_name
    return DEFAULT_NAMESPACE, text


def canonical_project_name(text: str) -> str:
    """The full name that a project name from outside means.

    ``dt:Shop API`` is another spelling of ``Shop API``; every other text is
    a full name already. Stores, routes and events compare full names, so a
    name from a request is passed through here first.

    Call it once, where the name comes in. A second call would shorten the
    name of a Dependency-Track project that itself begins with ``dt:``, which
    is written ``dt:dt:<rest>``.
    """
    return full_name(*parse_project_ref(text, (DEFAULT_NAMESPACE,)))


def project_label(project_id: str) -> str:
    """The name people see for the project with this ID: its name in its
    backend, without the namespace.

    Use it wherever a project is named to a person or in a file name and
    only the ID is at hand. A project list entry carries its label already
    (``mosaProjectLabel``).
    """
    return parse_project_ref(project_id, _ID_NAMESPACES)[1]


def project_type_of(project_id: str) -> str:
    """The type of the project with this ID, where no backend is at hand."""
    namespace = parse_project_ref(project_id, _ID_NAMESPACES)[0]
    return PROJECT_TYPE_DIRECT if namespace == DIRECT_NAMESPACE else PROJECT_TYPE_MANAGED


def project_text(project_id: str) -> str:
    """The project with this ID in a sentence for a person: its label, and
    its type where the type is not the usual one, because two projects may
    share a label. ``Shop API`` and ``Shop API (direct)``."""
    if project_type_of(project_id) == PROJECT_TYPE_DIRECT:
        return f"{project_label(project_id)} ({PROJECT_TYPE_DIRECT})"
    return project_id
