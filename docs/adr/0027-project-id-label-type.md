# ADR 0027: A project has an internal ID, a label and a type

[Project overview](../../README.md) · [ADR index](README.md)

| | |
| :--- | :--- |
| Decision status | Accepted (2026-12-15, product owner direction) |
| Implementation status | In progress on the direct-projects branch, not deployed. See [Status of the surfaces](#status-of-the-surfaces) for what shows the label and what does not yet. Not verified by a person |
| Related | [ADR 0026](0026-project-namespaces.md) (namespaces; this ADR keeps its full name as the ID and replaces its rule that the full name is shown), [ADR 0024](0024-managed-backend-abstraction.md) (the backend interface), [ADR 0023](0023-project-sbom-modes.md) (direct projects) |

## Context

[ADR 0026](0026-project-namespaces.md) gave every backend a namespace and named a direct project `direct:<name>` everywhere outside the direct project pages: in the project list, the header, links, the team mapping and MCP calls. That keeps a direct project and a Dependency-Track project of one name apart.

Seen in the running application, the prefix read as part of the project's name. The product owner's direction of 2026-12-15:

- A project's name shall not contain `direct:`. The namespace is internal.
- Names are unimportant for identity. A project has an internal ID, a visible name and a type.
- The type is *managed* (held by another system: Dependency-Track, later CyBeats or others) or *direct*. Views show the visible name with the type as an icon or colour tint.
- The ID can be the name as it is today, or a UUID later. The visible name is a label for it.

## Decision

1. **A project has an ID, a label and a type.**
   - The **ID** identifies the project inside mosa. Routes, stores, events, the team mapping and MCP calls key a project by it. It is never shown as the project's name.
   - The **label** is the name people see. It is the project's name in its backend, without a namespace. Two projects may have the same label.
   - The **type** says who holds the project: `managed` for a project another system holds, `direct` for a project mosa holds itself from uploaded SBOMs. It tells two projects of one label apart.
2. **The ID is today the full name of ADR 0026.** `Shop API` for a Dependency-Track project and `direct:Shop API` for a direct project. No stored record, link or call changes. Only `mosa/project_names.py` and `frontend/src/lib/projectNames.ts` read what an ID is made of (`project_label`, `project_type_of`, `projectLabelOfId`, `projectTypeOfId`). Every other place treats an ID as opaque, so an ID can become a UUID later without changing them.
3. **The project list states all three.** Each entry carries `mosaProjectId`, `mosaProjectLabel` and `mosaProjectType`. `name` stays and equals the ID, because the stored Dependency-Track entries and every consumer key by it. `mosaSource` and `mosaExternalSystem` still name the backend and the system that holds a managed project. `mosaLocalName` and `mosaNamespace` stay for the direct project API.
4. **Every view shows the label with the type.** The type is an icon with a tint and a text for screen readers (`frontend/src/components/ProjectTypeIcon.vue`): one shape and colour for direct, another for managed. The meaning is not in the colour alone. Where only an ID is at hand (the address of the page, an event, a stored record), the view takes the label and the type from the ID through the two functions of decision 2.
5. **Texts and files for people use the label.** That covers messages, confirmation dialogs, accessible names and the names of downloaded files.
6. **An ID is still what a person writes where a project must be identified exactly.** The address of a project page, a project entry of the team mapping file, the `project` argument of an MCP tool and the project of an archive export take the ID. `list_projects` and the project list give it. A project picker shows labels and types and submits IDs.
7. **A search text matches IDs.** `GET /api/projects?name=` keeps the listing rule of ADR 0026, decision 10. A label is part of its ID, so a search for a label finds the project in every backend.
8. **The clash of ADR 0026, decision 9, stays.** A Dependency-Track project literally named `direct:Shop API` has the ID of the direct project `Shop API`. mosa detects it as before.

## Drivers

- People read and compare names. A prefix that is there for mosa's bookkeeping is noise to them, and it suggests that the project is called that.
- Two backends must be able to hold a project of one name without a collision in mosa's records. ADR 0026 achieved that and must not be undone.
- A later change of the ID's form, to a UUID, must not need another sweep through every view.

## Alternatives

- **Names unique across backends, no namespace** (ADR 0024, decision 7, before ADR 0026). Rejected again: mosa cannot keep Dependency-Track from using a name, and the product owner wants the name to be unimportant for identity.
- **Hide the prefix in views only, without the ID and label terms.** Rejected: the next person would again take the key for the name. Naming the three things makes the rule checkable.
- **A UUID as the ID now.** Not now: Dependency-Track has no ID for a project across its versions, so mosa would have to assign and store one for every name, and every record keyed by name would migrate. The decision keeps that step possible.

## Consequences

- A direct project and a Dependency-Track project of one name show the same label. Their type icon tells them apart, and they sort next to each other.
- The address bar, the team mapping file and MCP arguments still contain `direct:<name>` for a direct project. There it is an ID, as a UUID would be.
- A component that prints a project must take the label, not `name`. `name` on a project list entry is the ID.
- A text built by the backend that names a project to a person must use `project_label`.

## Status of the surfaces

The state on 2026-12-15. Checked by the tests under [Confirmation](#confirmation); the header was also looked at in a Chromium screenshot. Not checked in a browser by a person.

| Surface | Shows |
| :--- | :--- |
| Project list: cards, search, confirmation and accessible texts | label and type icon |
| Header button of the open project; headings of the SBOM page and the statistics page | label and type icon |
| Archive tab in Settings: the snapshot list, and the project to export, which is picked from a list | label and type |
| Team mapping editor: project lists, project chips of a team, the coverage tree, checks and messages | label and type icon, or the label with "(direct)" in a plain text |
| Sync menu (running and queued versions), export queue, conflict dialog, the change log of access tokens | label |
| Messages of the archive export and import, from the backend | label, with "(direct)" for a direct project |
| Name of a downloaded CycloneDX file | label |
| MCP `list_projects` | `name` (the ID), `label` and `type` |

Still showing or taking the ID:

- An entry of the team mapping as it is written (`project::direct:Shop API`), in the editor's entry fields, its suggested keys and the raw JSON view. They are the keys of the mapping file.
- The file name of a project archive (`direct_Shop_API-<time>.zip`) and the names inside it. The snapshot store finds a project's snapshots by that name.
- The appendix of an evidence package ("Project: …"), written by `mosa/code_evidence_services.py`.
- The 409 answer of the CycloneDX export by name for the clash of decision 8, which is about IDs.
- MCP tool results, which repeat the `project` argument, and the argument itself.

## Confirmation

- `tests/test_project_backend_names.py`: `project_label`, `project_type_of` and `project_text` for a Dependency-Track name, a name with a colon and a direct ID; each project list entry carries ID, label and type; a CycloneDX download is named after the label.
- `tests/test_mcp_server.py`: `list_projects` gives `name`, `label` and `type`; two projects of one label are both listed.
- `tests/test_project_archive_routes.py`, `tests/test_project_archive_direct.py`: the archive messages name a direct project by its label with "(direct)".
- `frontend/src/lib/__tests__/projectNames.spec.ts`: label and type from an entry and from an ID.
- `frontend/src/components/__tests__/ProjectTypeIcon.spec.ts`: the two types differ in shape and text.
- `frontend/src/pages/__tests__/Dashboard.spec.ts`: a card shows the label and the type, links to the ID and never prints it; two projects of one label are two cards next to each other.
- `frontend/src/pages/__tests__/Statistics.spec.ts`: the heading shows the label and the type.
- `frontend/e2e/direct-project.spec.ts` (Chromium): the header of a direct project shows its label and type, and the page prints the ID nowhere.
