// How a project is identified and named (ADR 0026, ADR 0027).
//
// A project has an ID, a label and a type.
//
// - The ID is internal. Routes, stores and events key a project by it, and
//   the project list gives it as `name` and `mosaProjectId`. Today it is the
//   project's name in its backend with the backend's namespace in front
//   (`direct:Shop API`), where the namespace of Dependency-Track is left out.
//   It may become a UUID. A page never shows an ID as a name.
// - The label is the name people see (`mosaProjectLabel`). Two projects may
//   share a label.
// - The type says who holds the project and tells two such projects apart:
//   "managed" for a project another system holds (Dependency-Track), "direct"
//   for a project mosa holds itself. Pages show it as an icon with a tint
//   (components/ProjectTypeIcon.vue).
//
// Only this file reads what an ID is made of. Where a project list entry is
// at hand, take the label and the type from it; `projectLabelOfId` and
// `projectTypeOfId` are for the places that have the ID alone (the address
// of the page, an event, a stored record).
//
// The direct project API, its page and the scopes of upload tokens use the
// name of a direct project in the upload store, the local name.

const DIRECT_NAMESPACE = 'direct'
const DIRECT_PREFIX = `${DIRECT_NAMESPACE}:`

export type ProjectType = 'managed' | 'direct'

type Identified = { name: string; mosaProjectLabel?: string; mosaLocalName?: string; mosaProjectType?: ProjectType }

/** The name people see for the project with this ID. */
export const projectLabelOfId = (projectId: string): string =>
    projectId.startsWith(DIRECT_PREFIX) ? projectId.slice(DIRECT_PREFIX.length) : projectId

/** The type of the project with this ID. */
export const projectTypeOfId = (projectId: string): ProjectType =>
    projectId.startsWith(DIRECT_PREFIX) ? 'direct' : 'managed'

/**
 * The project with this ID in a plain text: its label, and its type where the
 * type is not the usual one. For the places that cannot show the type icon
 * (an option of a list, an accessible name, a sentence).
 */
export const projectTextOfId = (projectId: string): string =>
    projectTypeOfId(projectId) === 'direct' ? `${projectLabelOfId(projectId)} (direct)` : projectId

/** The name people see for a project, from its project list entry. */
export const projectLabel = (project: Identified): string =>
    project.mosaProjectLabel ?? project.mosaLocalName ?? projectLabelOfId(project.name)

/** The type of a project, from its project list entry. */
export const projectTypeOf = (project: Identified): ProjectType =>
    project.mosaProjectType ?? projectTypeOfId(project.name)

/** The name of a direct project in the upload store, as its project list entry states it. */
export const localProjectName = (project: { name: string; mosaLocalName?: string }): string =>
    project.mosaLocalName ?? project.name

/** The ID of the direct project with this local name. */
export const directProjectFullName = (localName: string): string => `${DIRECT_PREFIX}${localName}`

/** The address of the project page; it takes the project's ID. */
export const projectPagePath = (projectId: string): string => `/project/${encodeURIComponent(projectId)}`

/** The address of the page that manages a direct project; it takes the local name. */
export const directProjectPagePath = (localName: string): string =>
    `/direct-projects/${encodeURIComponent(localName)}`
