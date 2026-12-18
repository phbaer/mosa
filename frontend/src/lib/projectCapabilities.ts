// What a project version supports (ADR 0024). Every entry of the project
// list carries these flags (`mosaCapabilities`). Views read the flags, never
// the backend that serves the project or its namespace.
export type ProjectCapability = 'sync' | 'archive' | 'assessments' | 'sbomUpload' | 'checkReport'
export type ProjectCapabilities = Partial<Record<ProjectCapability, boolean>>
/** Anything that can carry the flags: a project version from the project list. */
export type CapabilityCarrier = { mosaCapabilities?: ProjectCapabilities }

// Only a fallback, for a project that is not known (the list of all
// projects, or a lookup that failed) or an answer without flags. Nothing is
// hidden then that a project usually has; the server still refuses what the
// project does not support, and the views show its reason.
const REMOTE_DEFAULTS: Record<ProjectCapability, boolean> = {
    sync: true,
    archive: true,
    assessments: true,
    sbomUpload: false,
    // A report of what the vulnerability check covered is asked for only
    // where the project says it has one.
    checkReport: false,
}

export function projectSupports(
    project: CapabilityCarrier | null | undefined,
    capability: ProjectCapability,
): boolean {
    return project?.mosaCapabilities?.[capability] ?? REMOTE_DEFAULTS[capability]
}
