// The external system that holds a project and receives its assessments.
// Every entry of the project list names it (`mosaExternalSystem`):
//
// - a name ("Dependency-Track"): the texts about the project name this system.
// - null: mosa holds the project itself (a direct project). No assessment or
//   other data of it leaves mosa, so the texts name no system.
//
// Views read the name from here, never from the backend that serves the
// project or from its namespace.
import { inject, ref, type Ref } from 'vue'

export type ExternalSystemCarrier = { mosaExternalSystem?: string | null }

// Only a fallback, for a project that is not known (a lookup that failed) or
// an entry without the field, like the remote defaults in
// projectCapabilities.ts.
const UNKNOWN_PROJECT_SYSTEM = 'Dependency-Track'

/** The name of the project's external system; null when mosa holds the project itself. */
export function externalSystemOf(project: ExternalSystemCarrier | null | undefined): string | null {
    const system = project?.mosaExternalSystem
    return system === undefined ? UNKNOWN_PROJECT_SYSTEM : system
}

// What a text says where projects of several systems are listed together.
const SEVERAL_SYSTEMS = 'the source'

/**
 * The system to name where all these projects are listed together: the one
 * they all have (null when mosa holds them all), or a neutral name when they
 * differ or no project is known.
 */
export function sharedExternalSystem(projects: readonly ExternalSystemCarrier[]): string | null {
    const systems = new Set(projects.map(externalSystemOf))
    return systems.size === 1 ? [...systems][0]! : SEVERAL_SYSTEMS
}

/**
 * The external system of the page's project, for the components below the
 * project view, which provides it. Outside of it no project is known.
 */
export const usePageExternalSystem = (): Ref<string | null> =>
    inject<Ref<string | null>>('externalSystem', ref(externalSystemOf(null)))
