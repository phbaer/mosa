# ADR 0026: A project's full name carries the namespace of its backend

[Project overview](../../README.md) · [ADR index](README.md)

| | |
| :--- | :--- |
| Decision status | Accepted (2026-12-14, product owner direction) |
| Implementation status | Implemented on the direct-projects branch, not deployed. Done: the two name functions and the `dt:` alias (`mosa/project_names.py`); the namespace of each backend, full names in the project list with `mosaNamespace` and `mosaLocalName`, and the clash check (`mosa/project_backends.py`, `mosa/ports.py`); the creation rule (`mosa/direct_project_routes.py`); the `dt:` alias at the entry points listed in decision 4. Checked on 2026-12-14 by the tests under [Confirmation](#confirmation); the full backend suite passed. Done: the frontend takes the full name from the project list and the local name from `mosaLocalName` for the direct project page (`frontend/src/lib/projectNames.ts`), and shows the clash note from `mosaNameConflict`; its unit suite and type check passed on 2026-12-14 against simulated list entries. Not checked: the frontend against a running backend, any browser. Not verified by a person |
| Amended by | [ADR 0027](0027-project-id-label-type.md) (2026-12-15): the full name is an internal ID. Views, messages and file names show the name without the namespace, with the project's type. Decisions 5 and 6 and the consequences below describe where the full name is the *key*; it is no longer what a person is shown |
| Related | [ADR 0024](0024-managed-backend-abstraction.md) (the backend interface; this ADR replaces its decision 7), [ADR 0023](0023-project-sbom-modes.md) (direct projects; this ADR replaces its rule that a direct project's name must be free in every backend), [ADR 0012](0012-team-centric-mapping.md) (team mapping, which names projects), [ADR 0015](0015-saved-views-cutoff-and-short-links.md) (saved views, which name projects) |

## Context

mosa keys a project by its name: the route `/project/:name`, the team mapping, code evidence, saved views, product interest, events, the MCP tools and the sync state. Two backends hold projects today, Dependency-Track and the direct projects mosa owns ([ADR 0024](0024-managed-backend-abstraction.md)). A third, CyBeats, is planned.

ADR 0024 decided that a project name belongs to one backend. mosa refused to create a direct project under a name that Dependency-Track held. mosa cannot refuse a name in Dependency-Track. When somebody created the same name there later, mosa could only detect it: both list entries were marked, and the export by name answered 409. Every further backend would have added names that could collide with every other backend.

## Decision

1. **Every backend has a namespace.** Dependency-Track has `dt`, direct projects have `direct`. A later backend gets its own, for example `cy`. The namespace is the attribute `namespace` of a `ProjectBackend`, next to its `key`. The `key` (`dependency-track`, `direct`) is unchanged, and the project list still sends it as `mosaSource`. Namespaces are lower case and are compared exactly.
2. **The full name is `<namespace>:<name>`, and `dt` is the default namespace.** `full_name(namespace, name)` in [`mosa/project_names.py`](../../mosa/project_names.py) builds it. The full name of a Dependency-Track project is its plain name, as an image name without a registry means the default registry. The full name of the direct project `Shop API` is `direct:Shop API`. The name inside a namespace is the *local name*.
3. **One parsing rule.** `parse_project_ref(text, namespaces)` returns the namespace and the local name. The text before the first `:` is a namespace only when it is one of the known namespaces. Any other text is a Dependency-Track name as a whole, because Dependency-Track names may contain colons: `acme:shop` is the Dependency-Track project of that name.
4. **`dt:<name>` is accepted on input and means `<name>`.** `canonical_project_name(text)` takes the prefix off. It is called once where an exact project name comes in from outside:
   - `POST /api/tasks/group-vulns` (`name`), `GET /api/statistics` (`name`), `GET /api/cyclonedx` (`name`), `GET /api/gone-findings` (`name`);
   - `GET /api/projects/{project_name}/vulnerabilities/{vuln_id}/code-evidence`;
   - `GET /api/views` (`project`), `POST /api/views`, `PATCH /api/views/{code}` and `PUT /api/views/defaults` (`project`);
   - `POST /api/sync/requests` and `POST /api/sync/analysis-requests` (`product`), `GET /api/sync/versions` (`product`);
   - `PUT /api/events/interest` (`products`);
   - `POST /api/project-archives/exports` (`project_name`) and each name of `MOSA_PROJECT_ARCHIVE_INCLUDE`;
   - `POST /api/settings/mapping/preview` (`projects`);
   - every MCP tool that takes `project` (`McpToolService._resolve_project`).

   A filter text is not a project reference and is not changed: `GET /api/projects?name=` and the MCP tool `list_projects` search for the text as given.
5. **The project list names every project by its full name.** Each entry carries `name` (the full name), `mosaNamespace` and `mosaLocalName`. For a Dependency-Track entry these are the plain name, `dt` and the plain name. For a direct entry they are `direct:Shop API`, `direct` and `Shop API`. The entries of the Dependency-Track list that mosa stores are not changed; the two fields are added when the list is sent.
6. **mosa's general surface keys a project by its full name.** That is every route that takes a project name, the team mapping, code evidence, saved views and their short links, product interest, events and the MCP tools. A direct project is `direct:Shop API` in all of them.
7. **The direct project API keeps the local name.** `/api/direct/projects/{project}/...`, the upload store, the `sbom:upload:<project>` scope, the instance dump and the version UUID (a version 5 UUID of local name and version) use `Shop API`. No stored row and no UUID changes. Where the general surface hands a project to the upload store, it takes the local name from `parse_project_ref` (the export by name does this) or from `mosaLocalName`.
8. **A direct project may have the name of a Dependency-Track project.** `Shop API` and `direct:Shop API` are two projects. Inside the direct namespace a name is unique, compared without case. The upload store checks that in the transaction that inserts the project.
9. **One clash is left, and mosa detects it.** A Dependency-Track project can itself be named like another namespace's full name, for example a Dependency-Track project literally named `direct:Shop API` beside the direct project `Shop API`. mosa compares full names without case (`find_name_clashes`). For such a name the project list marks both entries with `mosaNameConflict`, mosa logs one warning for each read that finds it, and the CycloneDX export by name answers 409 and names both backends. Creating a direct project is refused when Dependency-Track already holds its full name, and fails closed when the Dependency-Track project list is unavailable. Reading by UUID is never blocked.
10. **One listing rule.** A project list filtered by name holds the projects whose full name contains the text, compared without case (`project_name_matches`). So `shop` finds `Shop API` and `direct:Shop API`, and `direct:` finds every direct project.

## Drivers

- A further backend must not add names that can collide with the names of the others.
- An installation that uses only Dependency-Track must not change: no stored name, link, MCP call or archive.
- One rule, in one place, that a person can read.

## Alternatives

- **A project name belongs to one backend** (ADR 0024, decision 7, before this ADR). Rejected: mosa can enforce the rule only for the names it creates. A name created later in Dependency-Track produced a conflict that mosa could detect and not prevent, and each further backend would have multiplied the cases.
- **Qualify Dependency-Track names as well** (`dt:` stored and shown everywhere). Rejected: every stored name, link, MCP call and archive of an existing installation would have to migrate. Safety would not improve, because the direct namespace already keeps the two apart.
- **A hash or a UUID as the project key.** Rejected: routes, the team mapping and MCP calls would no longer be readable or writable by a person, and every store keyed by name would have to migrate. A direct version already has a UUID; a project across its versions has none in Dependency-Track.

## Consequences

- An existing Dependency-Track installation changes nothing. Its project names are full names already.
- A direct project is `direct:<name>` wherever mosa names it outside the direct project API: in links (`/project/direct:Shop API`), in the team mapping (`"projects": ["direct:Shop API"]`, `project:direct:Shop API::<selector>`), in saved views and in MCP calls. Its local name alone means the Dependency-Track project of that name.
- Records that an installation stored for a direct project under its local name, before this change, now belong to the Dependency-Track name: saved views, defaults and code evidence. Direct projects were not released before this change, so mosa has no migration for them.
- A Dependency-Track project whose own name begins with `dt:` is written with the prefix twice (`dt:dt:legacy`), because `dt:legacy` now means `legacy`. The project list shows its name unchanged. A link or call that used its plain name reaches the project `legacy` instead, or none.
- `canonical_project_name` must run once for a name. Shared functions behind the entry points (`start_grouped_vuln_task`, the stores) take full names and do not call it again.
- The team mapping compares a key as written. `dt:` is not taken off a mapping key.
- A name-based CycloneDX download of a direct project is named after the full name and the variant (`direct_Shop_API-1.inventory.cdx.json`).

## Limits

- **The clash of decision 9 is found from stored lists.** The export by name compares with the stored Dependency-Track project list, so a clash is not seen before that list was read once. The check when a direct project is created reads Dependency-Track at that moment; a project created there afterwards is found by the list and the export only.
- **Namespaces of two backends must differ.** Nothing checks it. The constants are in one file (`mosa/project_names.py`).
- **`projects.changed` does not announce direct projects** ([ADR 0024, Limits](0024-managed-backend-abstraction.md#limits)). Their sync state and their project archive are decisions 11 and 13 of that record. The project archive takes a direct project by its full name.
- **A Dependency-Track project whose own name is `direct:<name>` cannot be archived by name.** The archive reads the name as the direct project `<name>` (decision 9).

## Confirmation

- `tests/test_project_backend_names.py`: `full_name` and `parse_project_ref` with a Dependency-Track name that contains a colon, an unknown prefix and `dt:`; the `dt:` alias; the listing rule against full names; a direct project and a Dependency-Track project of one local name are both listed, unmarked, each with its own UUID; the clash of decision 9 is marked and logged; the export by name answers 409 for it, serves each namespace its own project and knows no direct project under its local name; creation under a Dependency-Track name succeeds and is refused when Dependency-Track holds the full name; the team mapping selects a direct project by its full name.
- `tests/test_project_backends.py`: each backend's namespace; a direct version is listed with its full name and the UUID of its local name, and that UUID has the value it had before this change.
- `tests/test_direct_projects.py`: the direct project API, the upload scope and the store work with the local name and refuse the full name.
- `tests/test_direct_project_views.py`: the grouped task, the statistics, the gone-findings route and the export by name read a direct project by its full name; a direct and a Dependency-Track project of one local name each resolve to their own versions; `dt:<name>` resolves like `<name>`.
- `tests/test_mcp_server.py`: `list_projects` lists both projects of one local name; `dt:Name`, `Name` and `direct:Name` resolve to their own project and versions.
- The `dt:` alias at the other entry points: `tests/test_saved_views.py`, `tests/test_code_evidence_routes.py`, `tests/test_source_sync_state.py`, `tests/test_sync_requests.py`, `tests/test_product_interest.py`, `tests/test_project_archive_routes.py`, `tests/test_project_archive_direct.py` (the snapshot list), `tests/test_team_mapping_report.py`.
