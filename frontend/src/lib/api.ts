import { sourceWritesDisabled, ticketRequiredStates } from './sourceWritePolicy'
import type { Release } from './whatsNew';
import type { TeamDocument } from './team-config';
import type {
    MappingPreview,
    MappingTreeLevel,
    TeamMappingReportResponse,
    TeamMappingTeamsResponse,
} from './team-mapping-insights';
import axios from 'axios';
import type {
    GoneFindingsOfProject,
    Project,
    GroupedVuln,
    AssessmentPayload,
    Statistics,
    CacheStatus,
    ProjectArchiveApplyResult,
    ProjectArchivePreview,
    ProjectArchiveSnapshot,
    ProjectArchiveTask,
    BackendPerformanceStatus,
    MOSAVersionInfo,
} from '../types';
import { API_BASE, AUTH_BASE, BASE_WITH_CONTEXT } from './apiBase';
import { notifyAccessLost, notifyAuthExpired } from './authSession';
import { readStreamLines } from './streamLines';
import type { SsvcEnrichment, SsvcModel } from './ssvc';
import { EVIDENCE_UPDATED_EVENT, evidenceSourcesFromLookup, type EvidenceUpdate } from './evidence';
import type { SbomHierarchy } from './sbom-hierarchy';

export async function getSsvcExploitation(cves: string[], refresh = false): Promise<SsvcEnrichment> {
    const params = new URLSearchParams();
    cves.forEach(cve => params.append('cve', cve));
    if (refresh) params.set('refresh', 'true');
    const result = (await api.get<SsvcEnrichment>('/ssvc/exploitation', { params })).data;
    // The lookup may have fetched new evidence. The project list decides
    // from the flags whether it shows anything different (an opened
    // vulnerability looks its evidence up every time).
    if (result?.enabled && result.sources?.length && typeof CustomEvent !== 'undefined') {
        const detail: EvidenceUpdate = {
            cves: [...new Set(cves.map(cve => cve.trim().toUpperCase()))].sort(),
            sources: evidenceSourcesFromLookup(result.sources as any),
        };
        globalThis.dispatchEvent?.(new CustomEvent(EVIDENCE_UPDATED_EVENT, { detail }));
    }
    return result;
}

export async function getSsvcModels(): Promise<SsvcModel[]> {
    return (await api.get<{ models: SsvcModel[] }>('/ssvc/models')).data.models;
}

const api = axios.create({
    baseURL: API_BASE,
    withCredentials: true, // For cookies
    paramsSerializer: {
        indexes: null,
    },
});

api.interceptors.response.use(
    response => response,
    error => {
        if (error?.response?.status === 401) {
            notifyAuthExpired();
        } else if (error?.response?.status === 403 && error.response.headers?.['x-mosa-access']) {
            // Access was taken away while the page was open (ADR 0042).
            notifyAccessLost();
        }
        return Promise.reject(error);
    },
);

function requireFetchResponse(
    response: Response,
    message: string,
): asserts response is Response & { body: ReadableStream<Uint8Array> } {
    if (response.status === 401) notifyAuthExpired();
    if (!response.ok || !response.body) throw new Error(message);
}

export const getProjects = async (name?: string): Promise<Project[]> => {
    // If the caller provides an empty string or only whitespace, avoid sending `?name=`.
    // Some backends (and our mock servers) treat an empty name parameter as a filters-for-nothing
    // request, which can return 422 or empty results.
    const normalized = name?.trim() || '';
    const params: Record<string, string> = {};
    if (normalized) params.name = normalized;

    const res = await api.get('/projects', { params });
    return res.data;
};

export type DirectProjectVersion = {
    version: string;
    sources: number;
    last_uploaded_at: string;
};

// Direct projects are owned by mosa and assembled from CI uploads (ADR 0038).
export const getDirectProjects = async (): Promise<string[]> => {
    const res = await api.get('/direct/projects');
    return res.data.projects;
};

export const createDirectProject = async (name: string): Promise<{ name: string }> => {
    const res = await api.post('/direct/projects', { name });
    return res.data;
};

export const deleteDirectProject = async (name: string): Promise<{ name: string; uploads_removed: number }> => {
    const res = await api.delete(`/direct/projects/${encodeURIComponent(name)}`);
    return res.data;
};

export const getDirectProjectVersions = async (name: string): Promise<DirectProjectVersion[]> => {
    const res = await api.get(`/direct/projects/${encodeURIComponent(name)}/versions`);
    return res.data.versions;
};

// An upload is identified by `key`, the root of its SBOM (ADR 0038); `source`
// is only the label its uploader sent.
export type DirectProjectSource = {
    key: string;
    source: string;
    upload_id: string;
    digest: string;
    size_bytes: number;
    components: number;
    uploaded_at: string;
    uploader: string;
};

// A source key may contain '/', which the path keeps as a separator. The key
// comes from the uploaded SBOM. The browser resolves '.' and '..' segments before
// it sends a request, so such a key would address another version or project:
// it is refused here. The backend hashes such keys, so none is expected.
export const pathSegments = (value: string): string => {
    const segments = value.split('/');
    if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
        throw new Error('This key cannot be addressed in a URL');
    }
    return segments.map(encodeURIComponent).join('/');
};

export const getDirectProjectSources = async (name: string, version: string): Promise<DirectProjectSource[]> => {
    const res = await api.get(`/direct/projects/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}/sources`);
    return res.data.sources;
};

// What the server answers to an upload: the stored upload, with the project
// and version it went to. The uploader is not part of the answer.
export type DirectProjectUpload = Omit<DirectProjectSource, 'uploader'> & {
    project: string;
    version: string;
};

export const uploadDirectProjectSbom = async (
    name: string, version: string, source: string, file: File,
): Promise<DirectProjectUpload> => {
    const form = new FormData();
    form.append('source', source);
    form.append('file', file);
    const res = await api.post(
        `/direct/projects/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}/uploads`,
        form,
    );
    return res.data;
};

export const deleteDirectProjectSource = async (name: string, version: string, key: string): Promise<{ removed: number }> => {
    const res = await api.delete(
        `/direct/projects/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}/sources/${pathSegments(key)}`,
    );
    return res.data;
};

export const deleteDirectProjectVersion = async (name: string, version: string): Promise<{ removed: number }> => {
    const res = await api.delete(`/direct/projects/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}`);
    return res.data;
};

// The root of each upload of a version. `created` marks a root mosa made
// for an upload without a single root; only those can be edited (ADR 0038).
export type DirectProjectRoot = {
    /** The key of the upload this is the root of. */
    uploadKey: string;
    /** The root component's own key in the assembled SBOM. */
    key: string;
    created: boolean;
    name: string;
    version: string;
    children: string[];
    default_children: string[];
    edited: boolean;
    dropped_children: string[];
};

export type DirectProjectRootEdit = {
    name: string;
    version: string;
    children: string[];
};

// The server calls a root's upload key `source`. Everywhere else `source` is
// the label an uploader chose, so the field is renamed where the data comes in.
type DirectProjectRootWire = Omit<DirectProjectRoot, 'uploadKey'> & { source: string };
const rootFromWire = ({ source, ...root }: DirectProjectRootWire): DirectProjectRoot => ({ uploadKey: source, ...root });

const rootsUrl = (name: string, version: string) =>
    `/direct/projects/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}/roots`;

export type DirectProjectComponent = {
    'bom-ref'?: string;
    name: string;
    version?: string;
    type?: string;
    purl?: string;
    licenses?: unknown[];
    properties?: Array<{ name: string; value: string }>;
};

// The assembled SBOM of one version with its conflicts, skipped entries and
// the roots of its sources (ADR 0038). The component keys are the choices
// for a created root's children.
export type DirectProjectAssembly = {
    project: string;
    version: string;
    sources: number;
    bom: {
        metadata?: { component?: { 'bom-ref'?: string; name?: string; version?: string } };
        components: DirectProjectComponent[];
        dependencies?: Array<{ ref: string; dependsOn?: string[] }>;
    };
    conflicts: Array<{ component: string; field: string; sources: Record<string, unknown> }>;
    skipped: Array<{ source: string; 'bom-ref'?: string; reason: string }>;
    unresolved_refs: number;
    roots: DirectProjectRoot[];
};

export const getDirectProjectAssembly = async (name: string, version: string): Promise<DirectProjectAssembly> => {
    const res = await api.get(`/direct/projects/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}/sbom`);
    return { ...res.data, roots: (res.data.roots as DirectProjectRootWire[]).map(rootFromWire) };
};

// Advisory feeds (ADR 0009): the local mirror's state, for sysadmins.
export type AdvisoryFeedStatus = {
    key: string;
    name: string;
    role: string;
    licence: string;
    attribution: string;
    enabled: boolean;
    delta: boolean;
    // The store the records are kept in; units with the same store share one count.
    store?: string;
    records: number;
    status: 'never' | 'ok' | 'failed';
    mode: 'delta' | 'bulk' | null;
    last_attempt: string | null;
    last_success: string | null;
    last_error: string | null;
    note: string | null;
    stored: number;
    rejected: number;
};

export type AdvisoryFeeds = {
    feeds: AdvisoryFeedStatus[];
    running: boolean;
    interval_hours: number;
};

export const getAdvisoryFeeds = async (): Promise<AdvisoryFeeds> => {
    const res = await api.get('/settings/advisory-feeds');
    return res.data;
};

// Starts a sync in the background: all enabled feeds, or one by key.
export const runAdvisoryFeeds = async (key?: string): Promise<void> => {
    const url = key ? `/settings/advisory-feeds/${encodeURIComponent(key)}/run` : '/settings/advisory-feeds/run';
    await api.post(url);
};

export type RecheckResult = { requested: number; already_requested: number };

// Asks mosa to match every version of the projects from uploaded SBOMs
// against the mirror again, now. The reads run in the background.
export const recheckUploadedProjects = async (): Promise<RecheckResult> => {
    const res = await api.post('/settings/advisory-feeds/recheck');
    return res.data;
};

export const updateDirectProjectRoot = async (
    name: string, version: string, uploadKey: string, edit: DirectProjectRootEdit,
): Promise<DirectProjectRoot> => {
    const res = await api.put(`${rootsUrl(name, version)}/${pathSegments(uploadKey)}`, edit);
    return rootFromWire(res.data);
};

export const resetDirectProjectRoot = async (name: string, version: string, uploadKey: string): Promise<{ reset: boolean }> => {
    const res = await api.delete(`${rootsUrl(name, version)}/${pathSegments(uploadKey)}`);
    return res.data;
};

export const getStatistics = async (name?: string, cve?: string): Promise<Statistics> => {
    const res = await api.get('/statistics', { params: { name, cve } });
    return res.data;
};

export const getTaskStatistics = async (taskId: string): Promise<Statistics> => {
    const res = await api.get(`/tasks/${encodeURIComponent(taskId)}/statistics`);
    return res.data;
};

export const getVersion = async (): Promise<MOSAVersionInfo> => {
    const res = await api.get<MOSAVersionInfo>('/version');
    sourceWritesDisabled.value = res.data.export_mode === 'disabled';
    ticketRequiredStates.value = res.data.ticket_required_states ?? [];
    return res.data;
};

export const getPerformanceStatus = async (): Promise<BackendPerformanceStatus> => {
    const res = await api.get('/performance-status');
    return res.data;
};

export const getChangelog = async (): Promise<{ content: string; releases?: Release[] }> => {
    const res = await api.get('/changelog');
    return res.data;
};

export const getCacheStatus = async (): Promise<CacheStatus> => {
    const res = await api.get('/cache-status');
    return res.data;
};

export interface ProjectArchiveExportOptions {
    project_name: string;
    versions?: string[];
    refresh?: boolean;
}

export const startProjectArchiveExport = async (
    options: ProjectArchiveExportOptions,
): Promise<{ task_id: string }> => {
    const res = await api.post('/project-archives/exports', options);
    return res.data;
};

export const getProjectArchiveTask = async (
    taskId: string,
): Promise<ProjectArchiveTask> => {
    const res = await api.get(`/project-archives/tasks/${encodeURIComponent(taskId)}`);
    return res.data;
};

export const streamProjectArchiveTaskEvents = async (
    taskId: string,
    onStatus: (status: ProjectArchiveTask) => void | Promise<void>,
): Promise<void> => {
    if (typeof fetch !== 'function' || typeof TextDecoder === 'undefined') {
        throw new Error('Archive task event stream unavailable');
    }

    const response = await fetch(`${API_BASE}/project-archives/tasks/${encodeURIComponent(taskId)}/events`, {
        credentials: 'include',
    });
    requireFetchResponse(response, 'Archive task event stream unavailable');

    await readStreamLines(response.body, async line => {
        const trimmed = line.trim();
        if (!trimmed) return;
        await onStatus(JSON.parse(trimmed));
    });
};

export const uploadProjectArchiveImport = async (
    file: File,
): Promise<{ task_id: string }> => {
    const formData = new FormData();
    formData.append('file', file);
    const res = await api.post('/project-archives/imports', formData);
    return res.data;
};

export const applyProjectArchiveImport = async (
    taskId: string,
    mode: 'create_missing' | 'update',
): Promise<{ task_id: string }> => {
    const res = await api.post(`/project-archives/imports/${encodeURIComponent(taskId)}/apply`, { mode });
    return res.data;
};

export const listProjectArchiveSnapshots = async (): Promise<ProjectArchiveSnapshot[]> => {
    const res = await api.get('/project-archives/snapshots');
    return res.data;
};

/** One assessment mosa still holds for a gone finding of a vulnerability. */
export interface EarlierAssessment {
    component_uuid: string;
    component_name: string | null;
    component_version: string | null;
    component_purl: string | null;
    vulnerability_uuid: string;
    vuln_id: string | null;
    /** On an alias of the vulnerability, not the same id. */
    alias: boolean;
    gone_at: string | null;
    state: string;
    justification: string;
    response: string;
    suppressed: boolean;
    date: string | null;
    teams: { team: string; state: string; justification: string; details: string }[];
    details: string;
    preview: string;
}

/** The assessments of gone findings of a vulnerability (and its aliases) in
 * a project version: a starting point for a finding that has none. */
export const getEarlierAssessments = async (
    projectUuid: string,
    vulnerabilityUuid: string,
): Promise<EarlierAssessment[]> => {
    const res = await api.get(`/project/${projectUuid}/earlier-assessments`, {
        params: { vulnerability_uuid: vulnerabilityUuid },
    });
    return res.data.earlier || [];
};

/** Findings Dependency-Track no longer reports, per version of a project. */
export const getGoneFindings = async (name: string): Promise<GoneFindingsOfProject> => {
    const res = await api.get('/gone-findings', { params: { name } });
    return res.data;
};

/** Acknowledge gone findings of a project version for everyone, or withdraw it. */
/** Apply a gone finding's assessment to its vulnerability under another id,
 * still reported on the same component (reviewers; saved pending review). */
export const applyGoneFindingToAlias = async (
    projectUuid: string,
    componentUuid: string,
    vulnerabilityUuid: string,
    aliasVulnerabilityUuid: string,
    aliasComponentUuid?: string,
): Promise<{ kind: 'copy' | 'blocks' }> => {
    const res = await api.post('/gone-findings/apply-to-alias', {
        project_uuid: projectUuid,
        component_uuid: componentUuid,
        vulnerability_uuid: vulnerabilityUuid,
        alias_vulnerability_uuid: aliasVulnerabilityUuid,
        // Only when the alias is on the recreated component.
        ...(aliasComponentUuid && aliasComponentUuid !== componentUuid
            ? { alias_component_uuid: aliasComponentUuid }
            : {}),
    });
    return res.data;
};

/** Confirm (or withdraw) that a gone finding is the same issue as the
 * reported one mosa proposed for it, although no source links them. */
export const confirmGoneFindingSameIssue = async (
    projectUuid: string,
    componentUuid: string,
    vulnerabilityUuid: string,
    otherComponentUuid: string,
    otherVulnerabilityUuid: string,
    confirmed = true,
): Promise<{ changed: boolean; reason: string | null }> => {
    const res = await api.post('/gone-findings/same-issue', {
        project_uuid: projectUuid,
        component_uuid: componentUuid,
        vulnerability_uuid: vulnerabilityUuid,
        other_component_uuid: otherComponentUuid,
        other_vulnerability_uuid: otherVulnerabilityUuid,
        confirmed,
    });
    return res.data;
};

export const acknowledgeGoneFindings = async (
    projectUuid: string,
    findings: { component_uuid: string; vulnerability_uuid: string }[],
    acknowledged = true,
): Promise<{ changed: number }> => {
    const res = await api.post('/gone-findings/acknowledge', {
        project_uuid: projectUuid,
        findings,
        acknowledged,
    });
    return res.data;
};

export type CycloneDxVariant = 'inventory' | 'vdr';

/** Download address of a project version's CycloneDX inventory or VDR. */
export const getCycloneDxDownloadUrl = (projectUuid: string, variant: CycloneDxVariant): string =>
    `${API_BASE}/project/${encodeURIComponent(projectUuid)}/cyclonedx?variant=${variant}&download=true`;

/** The same download, for a page that knows the project's full name and the version, not the version's UUID. */
export const getNamedCycloneDxDownloadUrl = (fullName: string, version: string, variant: CycloneDxVariant): string =>
    `${API_BASE}/cyclonedx?name=${encodeURIComponent(fullName)}&version=${encodeURIComponent(version)}&variant=${variant}&download=true`;

export const getProjectArchiveTaskDownloadUrl = (taskId: string): string =>
    `${API_BASE}/project-archives/tasks/${encodeURIComponent(taskId)}/download`;

export const getProjectArchiveSnapshotDownloadUrl = (filename: string): string =>
    `${API_BASE}/project-archives/snapshots/${encodeURIComponent(filename)}/download`;

export interface ProjectArchiveWaitOptions {
    useEventStream?: boolean;
    pollIntervalMs?: number;
}

export const waitForProjectArchiveTask = async (
    taskId: string,
    onProgress?: (status: ProjectArchiveTask) => void | Promise<void>,
    options: ProjectArchiveWaitOptions = {},
): Promise<ProjectArchiveTask> => {
    let latest: ProjectArchiveTask | null = null;
    const pollIntervalMs = Math.max(250, options.pollIntervalMs ?? 1000);
    const handleStatus = async (status: ProjectArchiveTask) => {
        latest = status;
        await onProgress?.(status);
        if (status.status === 'failed') {
            throw new Error(status.error || status.message || 'Archive task failed');
        }
    };

    if (options.useEventStream) {
        try {
            await streamProjectArchiveTaskEvents(taskId, handleStatus);
            const streamed = latest as ProjectArchiveTask | null;
            if (streamed?.status === 'completed') return streamed;
            if (streamed?.status === 'failed') throw new Error(streamed.error || streamed.message || 'Archive task failed');
            if (streamed?.status === 'not_found') throw new Error('Archive task not found');
        } catch (err: any) {
            const streamed = latest as ProjectArchiveTask | null;
            if (streamed?.status === 'failed') throw err;
            if (streamed?.status === 'not_found') throw err;
            console.warn('Archive task event stream failed; falling back to polling.', err);
        }
    }

    while (true) {
        const status = await getProjectArchiveTask(taskId);
        await handleStatus(status);
        if (status.status === 'completed') return status;
        if (status.status === 'not_found') throw new Error('Archive task not found');
        await delay(pollIntervalMs);
    }
};

export type { ProjectArchiveApplyResult, ProjectArchivePreview };

export interface TaskResponse {
    task_id: string;
    status: 'pending' | 'running' | 'completed' | 'failed';
    message: string;
    progress: number;
    result?: GroupedVuln[];
    result_mode?: 'full' | 'summary';
    partial_result_available?: boolean;
    partial_versions_completed?: number;
    partial_total_versions?: number;
    partial_publish_in_progress?: boolean;
    versions_completed?: number;
    versions_total?: number;
    log?: string[];
}

export interface TaskNotFoundResponse {
    status: 'not_found';
}

export type TaskStatusResponse = TaskResponse | TaskNotFoundResponse;

export interface TaskStatusOptions {
    includeResult?: boolean;
}

export interface GroupedVulnRequestOptions {
    responseMode?: 'full' | 'summary';
    onTaskId?: (taskId: string) => void;
    onPartialResultAvailable?: (taskId: string, status: TaskResponse) => void | Promise<void>;
    onTaskCompleted?: (taskId: string, status: TaskResponse) => void | Promise<void>;
    useEventStream?: boolean;
    deferResult?: boolean;
    skipResultDownload?: boolean;
    taskWindowLimit?: number;
}

export interface TaskVulnGroupListQuery {
    original_severity?: string[];
    ssvc?: string[];
    evidence?: string[];
    flags?: string[];
    q?: string;
    lifecycle?: string[];
    inconsistency_reason?: string[];
    found_by?: string[];
    analysis?: string[];
    tag?: string;
    team?: string;
    teams?: string[];
    team_assessment?: string;
    id?: string;
    product_component?: string;
    component?: string;
    assignee?: string;
    dependency?: string[];
    versions?: string[];
    version_ranges?: string[];
    cvss_mismatch?: boolean;
    not_rescored?: boolean;
    new_findings?: boolean;
    reopen_reason?: string;
    reopened?: boolean;
    awaiting_review?: boolean;
    changes_requested?: boolean;
    mcp_assessments?: boolean;
    non_compliant?: boolean;
    cutoff?: string;
    cutoff_mode?: 'before' | 'after' | 'between';
    cutoff_start?: string;
    cutoff_end?: string;
    cutoff_basis?: 'published' | 'attributed';
    sort?: string;
    order?: 'asc' | 'desc';
    offset?: number;
    cursor?: string | null;
    limit?: number;
    include_counts?: boolean;
    generation?: number;
    view_id?: string;
}

export type BulkWorkflowFilters = Omit<
    TaskVulnGroupListQuery,
    'sort' | 'order' | 'offset' | 'cursor' | 'limit' | 'include_counts' | 'generation' | 'view_id'
> & {
    /** One vulnerability group by its exact id (the card's Repair…). */
    group_id?: string;
};

export interface BulkWorkflowMetadata {
    id: string;
    label: string;
    description: string;
    supports_apply: boolean;
    supports_document: boolean;
    /** The workflow reads an uploaded file (see uploadBulkWorkflowSource). */
    requires_source?: boolean;
    source_kind?: string | null;
    version: number;
}

export interface BulkWorkflowSummaryItem extends BulkWorkflowMetadata {
    candidate_count: number | null;
    summary: Record<string, number>;
    unavailable_reason?: string;
}

export interface BulkWorkflowSourceSummary {
    tool: string;
    tool_version: string;
    spec_version: string;
    project_uuid: string;
    project_name: string;
    project_version: string;
    timestamp: string;
    sha256: string;
    warnings: string[];
    [key: string]: unknown;
}

export interface BulkWorkflowSourceUpload {
    source_id: string;
    summary: BulkWorkflowSourceSummary;
    entries: number;
    team_blocks: number;
}

export interface BulkWorkflowSummaryResponse {
    task_id: string;
    workflows: BulkWorkflowSummaryItem[];
}

export interface BulkWorkflowPreviewItem extends Record<string, any> {
    group_id: string;
    title?: string | null;
    severity?: string | null;
    /** Left unselected by default: needs a human decision first. */
    requires_review?: boolean;
}

export interface BulkWorkflowPreviewResponse {
    task_id: string;
    workflow: BulkWorkflowMetadata;
    preview_token: string;
    /** Per selectable group, the fingerprint of its item (checked on apply). */
    group_fingerprints?: Record<string, string>;
    selectable_group_ids: string[];
    items: BulkWorkflowPreviewItem[];
    summary: Record<string, any>;
    /** Stages the workflow had to leave out, with the reason. */
    notes?: string[];
    /** Repair topics present in the preview, for per-topic selection. */
    topics?: Array<{ id: string; label: string; groups: number }>;
}

export interface BulkWorkflowApplyResponse {
    task_id: string;
    workflow: BulkWorkflowMetadata;
    summary: Record<string, number>;
    results: Array<Record<string, any>>;
}

export interface BulkWorkflowTaskStatus<T = unknown> {
    id: string;
    kind: string;
    source_task_id: string;
    workflow_id: string;
    status: 'pending' | 'running' | 'completed' | 'failed';
    message: string;
    progress: number;
    result?: T | null;
    error?: string;
    /** The structured part of the error, e.g. the groups that changed since the preview. */
    error_detail?: BulkWorkflowErrorDetail | null;
}

export interface BulkWorkflowFieldChange {
    path: string;
    before: string;
    after: string;
}

export interface BulkWorkflowErrorDetail {
    code?: string;
    message?: string;
    changed_groups?: string[];
    /** Per changed group, the fields that differ from the preview as shown. */
    changes?: Record<string, BulkWorkflowFieldChange[]>;
}

/** A failed bulk task; ``detail`` is its structured error, when it has one. */
export class BulkWorkflowTaskError extends Error {
    detail: BulkWorkflowErrorDetail | null;

    constructor(message: string, detail: BulkWorkflowErrorDetail | null = null) {
        super(message);
        this.name = 'BulkWorkflowTaskError';
        this.detail = detail;
    }
}

export type BulkWorkflowProgressHandler = (
    status: BulkWorkflowTaskStatus,
) => void | Promise<void>;

export interface TaskVulnGroupListCounts {
    original_severity?: Record<string, number>;
    ssvc?: Record<string, number>;
    evidence?: Record<string, number>;
    flags?: Record<string, number>;
    total: number;
    lifecycle: Record<string, number>;
    inconsistency_reason?: Record<string, number>;
    found_by_counts?: Record<string, number>;
    team_assessment?: Record<string, number>;
    analysis: Record<string, number>;
    dependency_relationship: {
        direct: number;
        transitive: number;
        unknown: number;
    };
    cvss_version_mismatch: number;
    not_rescored?: number;
    new_findings?: number;
    reopen_reason?: Record<string, number>;
    reopened?: number;
    awaiting_review?: number;
    changes_requested?: number;
    mcp_assessments?: number;
    non_compliant?: number;
    ids?: Record<string, number>;
    versions: Record<string, number>;
    tags: Record<string, number>;
    assignees: Record<string, number>;
    components: Record<string, number>;
    team_tags?: Record<string, { open: number; assessed: number }>;
    canonical_team_tags?: Record<string, { open: number; assessed: number }>;
    team_groups?: Record<string, { open: number; assessed: number }>;
    team_group_structure?: Record<string, {
        teams: string[];
        groups: string[];
    }>;
    assessment_restore?: {
        WITH_RESTORE: number;
        RECOVERABLE: number;
        AMBIGUOUS: number;
        NO_HISTORY: number;
    };
    cutoff?: number;
    cutoff_unknown?: number;
}

export interface TaskVulnGroupListResponse {
    items: GroupedVuln[];
    total: number;
    filtered: number;
    counts?: {
        facets?: TaskVulnGroupListCounts;
        all: TaskVulnGroupListCounts;
        filtered: TaskVulnGroupListCounts;
    };
    offset: number;
    limit: number;
    cursor?: string | null;
    next_cursor?: string | null;
    has_more?: boolean;
    /** The date the cutoff compared (ADR 0015). */
    cutoff_basis?: 'published' | 'attributed';
    sort: string;
    order: 'asc' | 'desc';
    result_mode?: 'full' | 'summary';
    source_result_mode?: 'full' | 'summary';
    partial?: boolean;
    partial_versions_completed?: number | null;
    partial_total_versions?: number | null;
    partial_publish_in_progress?: boolean | null;
    versions_completed?: number | null;
    versions_total?: number | null;
}

export const startGroupVulnTask = async (
    name: string,
    cve?: string,
    responseMode: 'full' | 'summary' = 'full',
    includeCompleted = false,
): Promise<{ task_id: string; reused: boolean; completed?: TaskResponse }> => {
    const params: any = { name, response_mode: responseMode };
    if (includeCompleted) params.include_completed = true;
    if (cve) {
        params.cve = cve;
    }
    const res = await api.post('/tasks/group-vulns', null, { params });
    return res.data;
};

export const getTaskStatus = async (
    taskId: string,
    options: TaskStatusOptions = {},
): Promise<TaskStatusResponse> => {
    if (options.includeResult === false) {
        const res = await api.get(`/tasks/${taskId}`, { params: { include_result: false } });
        return res.data;
    }
    const res = await api.get(`/tasks/${taskId}`);
    return res.data;
};

export const streamTaskEvents = async (
    taskId: string,
    onStatus: (status: TaskStatusResponse) => void | Promise<void>,
): Promise<void> => {
    if (typeof fetch !== 'function' || typeof TextDecoder === 'undefined') {
        throw new Error('Task event stream unavailable');
    }

    const abortController = new AbortController();
    const response = await fetch(`${API_BASE}/tasks/${encodeURIComponent(taskId)}/events`, {
        credentials: 'include',
        signal: abortController.signal,
    });
    requireFetchResponse(response, 'Task event stream unavailable');

    try {
        await readStreamLines(
            response.body,
            async line => {
                const trimmed = line.trim();
                if (!trimmed) return;
                await onStatus(JSON.parse(trimmed));
            },
            { idleTimeoutMs: 35_000, idleMessage: 'Task event stream became idle' },
        );
    } finally {
        abortController.abort();
    }
};

export const getTaskVulnGroup = async (taskId: string, groupId: string): Promise<GroupedVuln> => {
    const res = await api.get(`/tasks/${encodeURIComponent(taskId)}/groups/${encodeURIComponent(groupId)}`);
    return res.data;
};

const taskGroupListParams = (query: TaskVulnGroupListQuery = {}) => {
    const params: Record<string, any> = {};
    Object.entries(query).forEach(([key, value]) => {
        if (value == null || value === '' || (Array.isArray(value) && value.length === 0)) return;
        params[key] = value;
    });
    return params;
};

export const getTaskVulnGroups = async (
    taskId: string,
    query: TaskVulnGroupListQuery = {},
    options: { signal?: AbortSignal } = {},
): Promise<TaskVulnGroupListResponse> => {
    const params = taskGroupListParams(query);
    const config: { params: Record<string, any>; signal?: AbortSignal } = { params };
    if (options.signal) config.signal = options.signal;
    const res = await api.get(`/tasks/${encodeURIComponent(taskId)}/groups`, config);
    return res.data;
};

export const bulkWorkflowFilters = (
    query: TaskVulnGroupListQuery = {},
): BulkWorkflowFilters => {
    const {
        sort: _sort,
        order: _order,
        offset: _offset,
        cursor: _cursor,
        limit: _limit,
        include_counts: _includeCounts,
        generation: _generation,
        view_id: _viewId,
        ...filters
    } = query;
    return filters;
};

export const getBulkWorkflowSummary = async (
    taskId: string,
    filters: BulkWorkflowFilters = {},
): Promise<BulkWorkflowSummaryResponse> => {
    const res = await api.post('/bulk-workflows/summary', {
        task_id: taskId,
        filters,
    });
    return res.data;
};

export const getBulkWorkflowTask = async <T = unknown>(
    operationId: string,
): Promise<BulkWorkflowTaskStatus<T>> => {
    const res = await api.get(`/bulk-workflows/tasks/${encodeURIComponent(operationId)}`);
    return res.data;
};

export const waitForBulkWorkflowTask = async <T>(
    operationId: string,
    onProgress?: BulkWorkflowProgressHandler,
    pollIntervalMs = 1000,
): Promise<T> => {
    const interval = Math.max(250, pollIntervalMs);
    while (true) {
        const status = await getBulkWorkflowTask<T>(operationId);
        await onProgress?.(status);
        if (status.status === 'failed') {
            throw new BulkWorkflowTaskError(
            status.error || status.message || 'Bulk workflow task failed.',
            status.error_detail ?? null,
        );
        }
        if (status.status === 'completed') {
            if (status.result == null) {
                throw new Error('Bulk workflow task completed without a result.');
            }
            return status.result;
        }
        await new Promise(resolve => window.setTimeout(resolve, interval));
    }
};

const startBulkWorkflowTask = async (
    workflowId: string,
    operation: 'preview' | 'apply' | 'document',
    payload: Record<string, unknown>,
): Promise<string> => {
    const res = await api.post(
        `/bulk-workflows/${encodeURIComponent(workflowId)}/${operation}-task`,
        payload,
    );
    return res.data.task_id;
};

/** Upload the file a workflow reads; it is held in server memory only. */
export const uploadBulkWorkflowSource = async (
    file: File,
): Promise<BulkWorkflowSourceUpload> => {
    const form = new FormData();
    form.append('file', file);
    const res = await api.post('/bulk-workflows/sources', form);
    return res.data;
};

/**
 * Read the assessment history of every finding in view from the source
 * (Dependency-Track: its audit trail) as the input of a restore; a polled
 * task with the same result as an upload.
 */
export const readBulkWorkflowSourceHistory = async (
    taskId: string,
    filters: BulkWorkflowFilters = {},
    onProgress?: BulkWorkflowProgressHandler,
): Promise<BulkWorkflowSourceUpload> => {
    const res = await api.post('/bulk-workflows/sources/history-task', { task_id: taskId, filters });
    return waitForBulkWorkflowTask<BulkWorkflowSourceUpload>(res.data.task_id, onProgress);
};

// Only workflows that read an upload send one; other payloads stay as they were.
const withSource = (payload: Record<string, unknown>, sourceId?: string) =>
    sourceId ? { ...payload, source_id: sourceId } : payload;

export const previewBulkWorkflow = async (
    workflowId: string,
    taskId: string,
    filters: BulkWorkflowFilters = {},
    onProgress?: BulkWorkflowProgressHandler,
    sourceId?: string,
): Promise<BulkWorkflowPreviewResponse> => {
    const operationId = await startBulkWorkflowTask(workflowId, 'preview', withSource({
        task_id: taskId,
        filters,
    }, sourceId));
    return waitForBulkWorkflowTask<BulkWorkflowPreviewResponse>(operationId, onProgress);
};

/**
 * The Repair Assessments preview of one vulnerability, answered directly
 * (not as a polled task): whether a repair applies, and which.
 */
export const previewGroupRepair = async (
    taskId: string,
    groupId: string,
): Promise<BulkWorkflowPreviewResponse> => {
    const res = await api.post('/bulk-workflows/assessment-repair/preview', {
        task_id: taskId,
        filters: { group_id: groupId },
    });
    return res.data;
};

export const applyBulkWorkflow = async (
    workflowId: string,
    taskId: string,
    filters: BulkWorkflowFilters,
    groupIds: string[],
    previewToken: string,
    onProgress?: BulkWorkflowProgressHandler,
    sourceId?: string,
    /** Vulnerabilities whose new findings are to be synchronized as well. */
    includeNewFindings: string[] = [],
    /** Per selected group, its fingerprint in the preview shown. */
    groupFingerprints: Record<string, string> = {},
    /** Per selected group, the preview item shown (for the diff of a refused apply). */
    groupItems: Record<string, BulkWorkflowPreviewItem> = {},
): Promise<BulkWorkflowApplyResponse> => {
    const operationId = await startBulkWorkflowTask(workflowId, 'apply', withSource({
        task_id: taskId,
        filters,
        group_ids: groupIds,
        preview_token: previewToken,
        group_fingerprints: groupFingerprints,
        group_items: groupItems,
        ...(includeNewFindings.length ? { include_new_findings: includeNewFindings } : {}),
    }, sourceId));
    return waitForBulkWorkflowTask<BulkWorkflowApplyResponse>(operationId, onProgress);
};

export const buildBulkWorkflowDocument = async (
    workflowId: string,
    taskId: string,
    filters: BulkWorkflowFilters,
    groupIds: string[],
    previewToken: string,
    onProgress?: BulkWorkflowProgressHandler,
    sourceId?: string,
    groupFingerprints: Record<string, string> = {},
    groupItems: Record<string, BulkWorkflowPreviewItem> = {},
): Promise<string> => {
    const operationId = await startBulkWorkflowTask(workflowId, 'document', withSource({
        task_id: taskId,
        filters,
        group_ids: groupIds,
        preview_token: previewToken,
        group_fingerprints: groupFingerprints,
        group_items: groupItems,
    }, sourceId));
    return waitForBulkWorkflowTask<string>(operationId, onProgress);
};

export const getTaskVulnGroupDetailsWindow = async (
    taskId: string,
    query: TaskVulnGroupListQuery = {},
): Promise<TaskVulnGroupListResponse> => {
    const params = taskGroupListParams(query);
    const res = await api.get(`/tasks/${encodeURIComponent(taskId)}/group-details`, { params });
    return res.data;
};

const normalizeTaskWindowLimit = (value: unknown): number => {
    const parsed = Number(value);
    if (!Number.isFinite(parsed) || parsed <= 0) return 1000;
    return Math.min(1000, Math.max(1, Math.floor(parsed)));
};

export interface DrainTaskVulnGroupOptions {
    limit?: number;
    onProgress?: (loaded: number, total: number, log?: string[]) => void;
    log?: string[];
}

export const drainTaskVulnGroups = async (
    taskId: string,
    query: TaskVulnGroupListQuery = {},
    options: DrainTaskVulnGroupOptions = {},
): Promise<GroupedVuln[]> => {
    const groups: GroupedVuln[] = [];
    let offset = 0;
    let cursor: string | null = null;
    let expectedTotal: number | null = null;
    const limit = normalizeTaskWindowLimit(options.limit);

    do {
        const pageQuery: TaskVulnGroupListQuery = {
            ...query,
            limit,
            include_counts: false,
            sort: query.sort || 'id',
            order: query.order || 'asc',
        };
        if (cursor) {
            pageQuery.cursor = cursor;
        } else {
            pageQuery.offset = offset;
        }
        const window = await getTaskVulnGroups(taskId, {
            ...pageQuery,
        });
        groups.push(...(window.items || []));
        expectedTotal = window.filtered;
        cursor = window.next_cursor || null;
        if (!cursor) {
            offset += window.items?.length || 0;
        }

        if (options.onProgress) {
            const total = expectedTotal ?? groups.length;
            options.onProgress(groups.length, total, options.log);
        }

        if (!window.items || window.items.length === 0) break;
    } while (cursor || expectedTotal == null || groups.length < expectedTotal);

    return groups;
};

export const drainTaskVulnGroupDetails = async (
    taskId: string,
    query: TaskVulnGroupListQuery = {},
    options: DrainTaskVulnGroupOptions = {},
): Promise<GroupedVuln[]> => {
    const groups: GroupedVuln[] = [];
    let offset = 0;
    let cursor: string | null = null;
    let expectedTotal: number | null = null;
    const limit = normalizeTaskWindowLimit(options.limit);

    do {
        const pageQuery: TaskVulnGroupListQuery = {
            ...query,
            limit,
            include_counts: false,
            sort: query.sort || 'id',
            order: query.order || 'asc',
        };
        if (cursor) {
            pageQuery.cursor = cursor;
        } else {
            pageQuery.offset = offset;
        }
        const window = await getTaskVulnGroupDetailsWindow(taskId, {
            ...pageQuery,
        });
        groups.push(...(window.items || []));
        expectedTotal = window.filtered;
        cursor = window.next_cursor || null;
        if (!cursor) {
            offset += window.items?.length || 0;
        }

        if (options.onProgress) {
            const total = expectedTotal ?? groups.length;
            options.onProgress(groups.length, total, options.log);
        }

        if (!window.items || window.items.length === 0) break;
    } while (cursor || expectedTotal == null || groups.length < expectedTotal);

    return groups;
};

export interface AssessmentRestorePreviewFinding {
    finding_uuid?: string;
    project_uuid?: string;
    project_name?: string;
    project_version?: string;
    component_uuid?: string;
    component_name?: string;
    component_version?: string;
    vulnerability_uuid?: string;
    status: string;
    reason: string;
    current_score?: number | null;
    restored_score?: number | null;
    restored_vector?: string | null;
    candidate_vectors: string[];
    source?: {
        timestamp?: string | number | null;
        commenter?: string | null;
        comment_index?: number | null;
    } | null;
}

export interface AssessmentRestorePreviewGroup {
    group_id: string;
    title?: string | null;
    severity?: string | null;
    status?: string | null;
    reason?: string | null;
    finding_count: number;
    recoverable_finding_count: number;
    findings: AssessmentRestorePreviewFinding[];
}

export interface AssessmentRestoreSummary {
    groups?: number;
    findings?: number;
    recoverable_findings?: number;
    ambiguous_findings?: number;
    no_history_findings?: number;
    attempted?: number;
    succeeded?: number;
    queued?: number;
    failed?: number;
    not_recoverable?: number;
    unchanged?: number;
    missing_identity?: number;
}

export interface AssessmentRestorePreviewResponse {
    task_id: string;
    items: AssessmentRestorePreviewGroup[];
    summary: AssessmentRestoreSummary;
}

export interface AssessmentRestoreApplyResponse {
    task_id: string;
    summary: AssessmentRestoreSummary;
    results: Array<Record<string, any>>;
}

export const previewAssessmentRestore = async (
    taskId: string,
    groupIds?: string[],
): Promise<AssessmentRestorePreviewResponse> => {
    const res = await api.post('/assessments/restore-preview', {
        task_id: taskId,
        group_ids: groupIds,
    });
    return res.data;
};

export const applyAssessmentRestore = async (
    taskId: string,
    groupIds?: string[],
): Promise<AssessmentRestoreApplyResponse> => {
    const res = await api.post('/assessments/restore-apply', {
        task_id: taskId,
        group_ids: groupIds,
    });
    return res.data;
};

export interface RescoreRuleSyncPreviewFinding {
    finding_uuid?: string;
    project_uuid?: string;
    project_name?: string;
    project_version?: string;
    component_uuid?: string;
    component_name?: string;
    component_version?: string;
    vulnerability_uuid?: string;
    state: string;
    cvss_version?: string | null;
    status: 'ready' | 'review';
    issue_type?: 'missing_rescore' | 'incomplete_rescore' | 'incorrect_rescore' | 'manual_review';
    reasons: string[];
    current_vector?: string | null;
    current_score?: number | null;
    proposed_vector?: string | null;
    proposed_score?: number | null;
}

export interface RescoreRuleSyncPreviewGroup {
    group_id: string;
    title?: string | null;
    severity?: string | null;
    finding_count: number;
    syncable_finding_count: number;
    review_finding_count: number;
    missing_rescore_finding_count?: number;
    incomplete_rescore_finding_count?: number;
    incorrect_rescore_finding_count?: number;
    findings: RescoreRuleSyncPreviewFinding[];
}

export interface RescoreRuleSyncSummary {
    groups?: number;
    findings?: number;
    syncable_groups?: number;
    syncable_findings?: number;
    review_findings?: number;
    compliant_findings?: number;
    missing_rescore_findings?: number;
    incomplete_rescore_findings?: number;
    incorrect_rescore_findings?: number;
    attempted?: number;
    succeeded?: number;
    queued?: number;
    failed?: number;
    review_required?: number;
    unchanged?: number;
}

export interface RescoreRuleSyncPreviewResponse {
    task_id: string;
    items: RescoreRuleSyncPreviewGroup[];
    summary: RescoreRuleSyncSummary;
}

export interface RescoreRuleSyncApplyResponse {
    task_id: string;
    summary: RescoreRuleSyncSummary;
    results: Array<Record<string, any>>;
}

export const previewRescoreRuleSync = async (
    taskId: string,
    groupIds?: string[],
): Promise<RescoreRuleSyncPreviewResponse> => {
    const res = await api.post('/assessments/rescore-rule-preview', {
        task_id: taskId,
        group_ids: groupIds,
    });
    return res.data;
};

export const applyRescoreRuleSync = async (
    taskId: string,
    groupIds?: string[],
): Promise<RescoreRuleSyncApplyResponse> => {
    const res = await api.post('/assessments/rescore-rule-apply', {
        task_id: taskId,
        group_ids: groupIds,
    });
    return res.data;
};

// Start a task and poll until completion
export const getGroupedVulns = async (
    name: string,
    cve?: string,
    onProgress?: (msg: string, progress: number, log?: string[]) => void,
    options: GroupedVulnRequestOptions = {},
): Promise<GroupedVuln[]> => {
    // 1. Start Task
    if (onProgress) {
        onProgress('Submitting search request...', 0);
    }
    const { task_id, completed } = await startGroupVulnTask(
        name, cve, options.responseMode || 'full',
        options.responseMode === 'summary' && options.deferResult && options.skipResultDownload,
    );
    options.onTaskId?.(task_id);

    // 2. Poll — do an immediate first poll, then continue on interval
    if (onProgress) {
        onProgress('Waiting for results...', 1);
    }

    const buildTaskFailure = (message: string) => {
        const error = new Error(message);
        (error as any).taskFailed = true;
        return error;
    };

    const handleStatus = async (status: TaskStatusResponse): Promise<GroupedVuln[] | null> => {
        if (status.status === 'not_found') {
            throw buildTaskFailure('Task not found');
        }
        if (onProgress) {
            onProgress(status.message, status.progress, status.log);
        }

        if (status.status === 'running' && status.partial_result_available && options.onPartialResultAvailable) {
            await options.onPartialResultAvailable(task_id, status);
        }

        if (status.status === 'completed') {
            if (options.onTaskCompleted) {
                await options.onTaskCompleted(task_id, status);
            }
            if (options.deferResult) {
                if (options.skipResultDownload) {
                    return [];
                }
                return drainTaskVulnGroups(
                    task_id,
                    {},
                    {
                        limit: options.taskWindowLimit,
                        log: status.log,
                        onProgress: (loaded, total, log) => {
                            const progress = total > 0 ? 90 + Math.round(Math.min(loaded / total, 1) * 10) : 100;
                            onProgress?.(`Loading vulnerability list (${loaded}/${total})...`, progress, log);
                        },
                    },
                );
            }
            return status.result || [];
        }
        if (status.status === 'failed') {
            throw buildTaskFailure(status.message);
        }
        return null;
    };

    if (completed?.status === 'completed' && options.deferResult) {
        return (await handleStatus(completed))!;
    }

    if (options.useEventStream) {
        try {
            let streamedResult: GroupedVuln[] | null = null;
            await streamTaskEvents(task_id, async (status) => {
                const result = await handleStatus(status);
                if (result) streamedResult = result;
            });
            if (streamedResult) return streamedResult;
        } catch (err: any) {
            if (err?.taskFailed) throw err;
            console.warn('Task event stream failed; falling back to polling.', err);
        }
    }

    const poll = async (): Promise<GroupedVuln[]> => {
        const status = await getTaskStatus(task_id, { includeResult: !options.deferResult });
        const result = await handleStatus(status);
        if (result) return result;
        // Continue polling if pending or running
        return new Promise((resolve, reject) => {
            setTimeout(() => poll().then(resolve, reject), 1000);
        });
    };

    return poll();
};

export const updateAssessment = async (payload: AssessmentPayload) => {
    const res = await api.post('/assessment', payload);
    return res.data;
};

export interface AssessmentChangesTarget {
    task_id: string;
    group_id: string;
    team: string;
    revisions: Record<string, number>;
}

export type AssessmentChangesRequest = AssessmentChangesTarget & (
    { action?: 'request'; rationale: string } | { action: 'withdraw' }
);

export const requestAssessmentChanges = async (payload: AssessmentChangesRequest) => {
    const res = await api.post('/assessments/request-changes', payload);
    return res.data;
};

/**
 * Clears one team's assessment ("General" for the Global one), or all of it
 * with `null`; `decidesVersions` names a dedicated one. Exported like a save.
 */
export const deleteAssessment = async (instances: any[], team: string | null, decidesVersions?: string) => {
    const res = await api.post('/assessment/delete', {
        instances,
        team,
        ...(decidesVersions ? { decides_versions: decidesVersions } : {}),
    });
    return res.data;
};

export interface AssessmentCleanupRequest {
    /** The findings to change. */
    instances: any[];
    /** `apply`: give them the assessment of `source`; `clear`: remove theirs. */
    action: 'apply' | 'clear';
    /** A team, "General", or `null` for the whole assessment. */
    team: string | null;
    /** The finding whose stored assessment is kept (for `apply`). */
    source?: { project_uuid: string; component_uuid: string; vulnerability_uuid: string } | null;
    /** `project|component|vulnerability` to the revision the preview showed. */
    revisions?: Record<string, number>;
}

export interface AssessmentCleanupValue {
    state: string;
    details: string;
    suppressed: boolean;
}

/** One finding of a cleanup preview: what it holds and what it would hold. */
export interface AssessmentCleanupPreview {
    finding_uuid: string | null;
    project_uuid: string;
    component_uuid: string;
    vulnerability_uuid: string;
    revision: number;
    /** The kept finding's revision, sent back on confirm; `null` for `clear`. */
    source_revision: number | null;
    changed: boolean;
    before: AssessmentCleanupValue;
    after: AssessmentCleanupValue | null;
}

/** What a cleanup would change, per finding; nothing is written. */
export const previewAssessmentCleanup = async (request: AssessmentCleanupRequest): Promise<AssessmentCleanupPreview[]> => {
    const res = await api.post('/assessment/cleanup', { ...request, dry_run: true });
    return res.data;
};

/** Makes the findings agree as previewed; a change in between is a 409. */
export const applyAssessmentCleanup = async (request: AssessmentCleanupRequest) => {
    const res = await api.post('/assessment/cleanup', request);
    return res.data;
};

export interface AssessmentApproval {
    team: string;
    reviewer: string;
    reviewed_at_ms: number | null;
}

export interface AssessmentRevision {
    evidence_provenance_incomplete?: boolean;
    new_approvals?: AssessmentApproval[];
    approvals?: AssessmentApproval[];
    withdrawn_approvals?: (AssessmentApproval & { reason: string })[];
    revision: number;
    analysisState: string;
    analysisDetails: string;
    isSuppressed: boolean;
    origin: string;
    author: string | null;
    created_at: string;
}

export const getAssessmentHistory = async (instance: {
    project_uuid: string;
    component_uuid: string;
    vulnerability_uuid: string;
}): Promise<AssessmentRevision[]> => {
    const res = await api.get('/assessments/history', {
        params: {
            project_uuid: instance.project_uuid,
            component_uuid: instance.component_uuid,
            vulnerability_uuid: instance.vulnerability_uuid,
        },
    });
    return res.data;
};


export const getDependencyChains = async (
    project_uuid: string,
    component_uuid: string,
): Promise<{ paths: string[], truncated: boolean }> => {
    const res = await api.get(`/project/${project_uuid}/component/${component_uuid}/dependency-chains`);
    return { paths: res.data, truncated: res.headers?.['x-mosa-paths-truncated'] === 'true' };
};

export const getSbomHierarchy = async (
    project_uuid: string,
    maxNodes?: number,
): Promise<SbomHierarchy> => {
    const res = await api.get(`/project/${encodeURIComponent(project_uuid)}/sbom-hierarchy`, {
        params: maxNodes === undefined ? undefined : { max_nodes: maxNodes },
    });
    return res.data;
};

/** A component and an advisory for its package where the check could not decide whether the version is affected. */
export interface UnknownVerdict {
    ref: string;
    name: string;
    version: string;
    purl: string;
    /** The id of the advisory. */
    advisory: string;
    /** A reason code of the check, such as `version_not_comparable`. */
    reason: string;
    /** What the reason rests on, as text: for a commit range, its repository and commits. */
    evidence?: string[];
}

/** One finding that only the vulnerability feeds or only the other system gives. */
export interface ComparedFinding {
    name: string;
    version: string;
    purl: string | null;
    /** The id of the vulnerability, as its side lists it. */
    vulnerability: string;
    severity: string | null;
    /** A reason code of the comparison, such as `not_in_feeds`. */
    reason: string;
    /** Feeds only: how the advisory matched, its sources and the fixed version. */
    rule?: string | null;
    sources?: string[];
    fixed_in?: string | null;
}

/**
 * The vulnerability feeds compared with the findings of the system that
 * holds the version, before merging any managed feed findings.
 * The lists name at most `listed` findings; the counts are complete.
 */
export interface FeedComparison {
    /** The name of the other system, for example "Dependency-Track". */
    system: string | null;
    /** How many findings the other system and the feeds give. */
    remote: number;
    feeds: number;
    /** Findings of the other system that the feeds give as well. */
    agreement: number;
    feed_only_count: number;
    feed_only_reasons: Record<string, number>;
    feed_only: ComparedFinding[];
    remote_only_count: number;
    remote_only_reasons: Record<string, number>;
    remote_only: ComparedFinding[];
    listed: number;
}

/**
 * What the vulnerability check of a project version covered, and what it
 * could not check. An ecosystem in `coverage.unchecked` has no vulnerability
 * data: no finding there means "not checked", not "clean".
 */
export interface VulnerabilityCheckReport {
    /**
     * Set when another system gives the version's findings: the feeds are
     * matched as well and compared with them. Absent or null when this check
     * gives the findings.
     */
    comparison?: FeedComparison | null;
    assembly?: { conflicts: number; skipped: number; unresolved_refs: number };
    coverage: { checked: string[]; unchecked: string[] };
    /** BOM entries that could not be compared with the vulnerability data at all, counted by reason. */
    uncomparable: { no_purl: number; unsupported_ecosystem: number; no_version: number; too_many_results?: number };
    /** Undecided is not clean: an advisory exists for the package of each of these. */
    unknown: UnknownVerdict[];
}

/** The report of one project version; null when its backend reports nothing about its check. */
export const getVulnerabilityCheckReport = async (project_uuid: string, signal?: AbortSignal): Promise<VulnerabilityCheckReport | null> => {
    const res = await api.get(`/project/${encodeURIComponent(project_uuid)}/vulnerability-check`, { signal });
    return res.data.report;
};

export const getAssessmentDetails = async (instances: any[]) => {
    const res = await api.post('/assessments/details', { instances });
    return res.data;
};

export const getKnownUsers = async (): Promise<string[]> => {
    const res = await api.get('/known-users');
    return res.data;
};

export const login = (username?: string) => {
    let url = AUTH_BASE + '/login';
    if (username) {
        url += '?username=' + encodeURIComponent(username);
    }
    window.location.href = url;
};

export const logout = () => {
    window.location.href = AUTH_BASE + '/logout';
};

export const checkSession = async () => {
    try {
        await axios.get(AUTH_BASE + '/me', { withCredentials: true });
        return true;
    } catch {
        return false;
    }
};

/** Whether the signed-in user may use mosa (ADR 0042). Absent means granted. */
export type AccessState = 'granted' | 'pending' | 'blocked'

interface AccountIdentity {
    show_assessment_emails?: boolean
    username: string
    access?: AccessState
    role?: string
    sysadmin?: boolean
    teams?: string[]
    backlog_teams?: string[] | null
    picture_png?: string | null
}
export interface AccountProfile extends AccountIdentity {
    available_teams: string[]
    email: string | null
}
const profileUrl = AUTH_BASE + '/profile'
export const getAccountProfile = async (): Promise<AccountProfile> =>
    (await axios.get(profileUrl, { withCredentials: true })).data
export const setBacklogTeams = async (teams: string[] | null) =>
    axios.put(profileUrl + '/teams', { teams }, { withCredentials: true })
export const setAccountPicture = async (pixels: ArrayBuffer): Promise<string> =>
    (await axios.put(profileUrl + '/picture', pixels, { withCredentials: true, headers: { 'Content-Type': 'application/octet-stream' } })).data.picture_png
export const deleteAccountPicture = async () =>
    axios.delete(profileUrl + '/picture', { withCredentials: true })

export const getUserInfo = async (): Promise<AccountIdentity> => {
    const res = await axios.get(AUTH_BASE + '/me', { withCredentials: true });
    return res.data;
};

export interface AssessmentEmailSettings { display: boolean; export: boolean; export_agent_label: boolean }
export const getAssessmentEmailSettings = async () => {
    const response = await api.get<AssessmentEmailSettings>('/settings/assessment-emails')
    return { settings: response.data, revision: response.headers.etag }
}
export const saveAssessmentEmailSettings = async (value: AssessmentEmailSettings, revision?: string) => {
    const response = await api.put<AssessmentEmailSettings>('/settings/assessment-emails', value, {
        headers: revision ? { 'If-Match': revision } : {},
    })
    return { settings: response.data, revision: response.headers.etag }
}

// Admin-managed behaviour settings use the same revision checks.
export type BehaviourSetting = { states: string[] }
function behaviourSetting(path: string) {
    return {
        async read() {
            const response = await api.get<BehaviourSetting>(path)
            return { settings: response.data, revision: response.headers.etag }
        },
        async save(value: BehaviourSetting, revision?: string) {
            const response = await api.put<BehaviourSetting>(path, value, {
                headers: revision ? { 'If-Match': revision } : {},
            })
            return { settings: response.data, revision: response.headers.etag }
        },
    }
}
export const { read: getTicketSettings, save: saveTicketSettings } =
    behaviourSetting('/settings/ticket-required-states')
// The sysadmin setting that shows the feed findings of managed projects (ADR 0038, decision 15).
export interface ManagedFeedFindingsSettings { enabled: boolean }
export const getManagedFeedFindingsSettings = async () => {
    const response = await api.get<ManagedFeedFindingsSettings>('/settings/managed-feed-findings')
    return { settings: response.data, revision: response.headers.etag }
}
export const saveManagedFeedFindingsSettings = async (value: ManagedFeedFindingsSettings, revision?: string) => {
    const response = await api.put<ManagedFeedFindingsSettings>('/settings/managed-feed-findings', value, {
        headers: revision ? { 'If-Match': revision } : {},
    })
    return { settings: response.data, revision: response.headers.etag }
}

export const getAssessmentEmails = async (usernames: string[]): Promise<Record<string, string>> =>
    (await axios.post(AUTH_BASE + '/assessment-emails', { usernames }, { withCredentials: true })).data

export interface SignInIdentity {
    username: string
    email: string | null
    first_login_at: string
    last_login_at: string
}
export const getSignInDirectory = async (signal?: AbortSignal): Promise<{ users: SignInIdentity[]; connected_users?: string[]; bootstrap_sysadmin: string | null }> =>
    (await api.get('/settings/sso-users', { signal })).data

export interface AccessBlock { blocked_by: string; blocked_at: string; reason: string }
export type AccessRole = 'ANALYST' | 'REVIEWER'
/** A group from the identity provider granted a role (ADR 0042 step 2). */
export interface GroupGrant {
    group: string
    role: AccessRole
    granted_by: string
    granted_at: string
    /** Users who had the group at their last sign-in. */
    members: string[]
}
export interface AccessGroups {
    /** The claim named by MOSA_OIDC_GROUPS_CLAIM; null while groups grant nothing. */
    claim: string | null
    grants: GroupGrant[]
    /** Every group seen at sign-in, with its number of users. */
    seen: { group: string; members: number }[]
    /** Users a granted group admits: their highest group role and the granting groups. */
    by_user: Record<string, { role: AccessRole; groups: string[] }>
}
export interface AccessOverview {
    mode: 'assigned' | 'open'
    pending: (SignInIdentity & { groups?: string[] })[]
    blocked: Record<string, AccessBlock>
    bootstrap_sysadmin: string | null
    groups: AccessGroups
}
export interface AccessAuditEntry {
    id: number
    occurred_at: string
    actor: string
    action: string
    subject: string
    detail: Record<string, unknown>
}
/** The overview as the Users tab reads it, whatever shape arrived. */
const accessOverview = (data: any): AccessOverview => ({
    mode: data?.mode === 'open' ? 'open' : 'assigned',
    pending: Array.isArray(data?.pending) ? data.pending : [],
    blocked: data?.blocked && typeof data.blocked === 'object' && !Array.isArray(data.blocked) ? data.blocked : {},
    bootstrap_sysadmin: typeof data?.bootstrap_sysadmin === 'string' ? data.bootstrap_sysadmin : null,
    groups: accessGroups(data?.groups),
})
const plainObject = (value: any) => value && typeof value === 'object' && !Array.isArray(value)
const accessGroups = (data: any): AccessGroups => ({
    claim: typeof data?.claim === 'string' && data.claim ? data.claim : null,
    grants: Array.isArray(data?.grants) ? data.grants : [],
    seen: Array.isArray(data?.seen) ? data.seen : [],
    by_user: plainObject(data?.by_user) ? data.by_user : {},
})
export const getAccessOverview = async (signal?: AbortSignal): Promise<AccessOverview> =>
    accessOverview((await api.get('/settings/access', { signal })).data)
export const grantAccess = async (username: string, role: 'ANALYST' | 'REVIEWER'): Promise<AccessOverview> =>
    accessOverview((await api.post('/settings/access/grant', { username, role })).data)
export const dismissPendingUser = async (username: string): Promise<AccessOverview> =>
    accessOverview((await api.post('/settings/access/dismiss', { username })).data)
export const blockUser = async (username: string, reason: string): Promise<AccessOverview> =>
    accessOverview((await api.post('/settings/access/block', { username, reason })).data)
export const unblockUser = async (username: string): Promise<AccessOverview> =>
    accessOverview((await api.post('/settings/access/unblock', { username })).data)
export const grantGroupAccess = async (group: string, role: AccessRole): Promise<AccessOverview> =>
    accessOverview((await api.post('/settings/access/groups/grant', { group, role })).data)
export const removeGroupAccess = async (group: string): Promise<AccessOverview> =>
    accessOverview((await api.post('/settings/access/groups/remove', { group })).data)
/** The access record names a group as its subject with this prefix. */
export const groupSubject = (group: string) => `group:${group}`
export const getAccessAudit = async (subject?: string): Promise<AccessAuditEntry[]> =>
    (await api.get('/settings/access/audit', { params: subject ? { subject } : {} })).data.entries

export interface UserProfile {
    role?: string
    teams?: string[]
    sysadmin?: boolean
    /** An account for a machine: it cannot sign in and holds SBOM upload tokens (ADR 0025). */
    automation?: boolean
}
export type UserDirectory = Record<string, string | UserProfile>

export const getRoles = async (onRevision?: (revision: string) => void): Promise<UserDirectory | null> => {
    const res = await api.get('/settings/roles');
    if (res.headers.etag) onRevision?.(res.headers.etag);
    return res.data;
};

export const uploadRoles = async (file: File): Promise<{ status: string; message: string }> => {
    const formData = new FormData();
    formData.append('file', file);
    const res = await api.post('/settings/roles', formData);
    return res.data;
};

export const getTeamMapping = async (): Promise<Record<string, string | string[]>> => {
    const res = await api.get('/settings/mapping');
    return res.data;
};

export interface TeamGroupDefinition {
    teams: string[];
    groups: string[];
}

export type TeamGroupConfig = Record<string, TeamGroupDefinition>;

export const getTeamGroups = async (): Promise<TeamGroupConfig> => {
    const res = await api.get('/settings/team-groups');
    return res.data;
};

export const updateTeamGroups = async (
    groups: TeamGroupConfig,
): Promise<{ status: string; message: string }> => {
    const res = await api.put('/settings/team-groups', groups);
    return res.data;
};

export const uploadTeamMapping = async (file: File): Promise<{ status: string; message: string }> => {
    const formData = new FormData();
    formData.append('file', file);
    const res = await api.post('/settings/mapping', formData);
    return res.data;
};

/** Saves the mapping: organised by team (``TeamDocument``) or, from older
 * callers, the selector mapping; the server writes the team format. */
export const updateTeamMapping = async (
    mapping: Record<string, string | string[]> | TeamDocument,
): Promise<{ status: string; message: string }> => {
    const res = await api.put('/settings/mapping', mapping);
    return res.data;
};

/** The mapping organised by team; ``format`` says how the file is stored. */
export const getTeamMappingTeams = async (): Promise<TeamMappingTeamsResponse> => {
    const res = await api.get('/settings/mapping/teams');
    return res.data;
};

/** The mapping report, built in the background (status building/ready/failed). */
export const getTeamMappingReport = async (refresh = false): Promise<TeamMappingReportResponse> => {
    const res = await api.get('/settings/mapping/report', { params: refresh ? { refresh: true } : {} });
    return res.data;
};

/** One level of a version's BOM tree: the root, or the children of ``ref``.
 * With ``draft`` (a mapping not saved yet) the owners are the draft's, and
 * a node whose owner changes names the saved one (``saved_owner``). */
export const getTeamMappingTree = async (
    projectUuid: string,
    ref?: string,
    draft?: TeamDocument,
): Promise<MappingTreeLevel> => {
    if (draft) {
        const res = await api.post('/settings/mapping/tree', {
            project_uuid: projectUuid,
            ...(ref === undefined ? {} : { ref }),
            mapping: draft,
        });
        return res.data;
    }
    const res = await api.get('/settings/mapping/tree', {
        params: ref === undefined ? { project_uuid: projectUuid } : { project_uuid: projectUuid, ref },
    });
    return res.data;
};

/** Findings that would change owner if ``mapping`` replaced the saved one. */
export const previewTeamMapping = async (
    mapping: TeamDocument | Record<string, string | string[]>,
    projects?: string[],
): Promise<MappingPreview> => {
    const res = await api.post('/settings/mapping/preview', projects ? { mapping, projects } : { mapping });
    return res.data;
};

export const updateRoles = async (roles: UserDirectory, revision?: string): Promise<{ status: string; message: string }> => {
    const res = await api.put('/settings/roles', roles, { headers: revision ? { 'If-Match': revision } : {} });
    return res.data;
};

export interface RescoreMetricRules {
    metric_order: string[]
    base_metrics: string[]
    undefined_values: string[]
    relationships: { base: string; modified?: string; requirement?: string }[]
}
export type RescoreCatalog = Record<string, {
    metrics: Record<string, { name: string; values: Record<string, string> }>
    defaults: RescoreMetricRules
}>
export const getRescoreCatalog = async (): Promise<RescoreCatalog> =>
    (await api.get('/settings/rescore-rules/catalog')).data

export const getRescoreRules = async (): Promise<any> => {
    const res = await api.get('/settings/rescore-rules');
    return res.data;
};

export const uploadRescoreRules = async (file: File): Promise<{ status: string; message: string }> => {
    const formData = new FormData();
    formData.append('file', file);
    const res = await api.post('/settings/rescore-rules', formData);
    return res.data;
};

export const updateRescoreRules = async (rules: Record<string, any>): Promise<{ status: string; message: string }> => {
    const res = await api.put('/settings/rescore-rules', rules);
    return res.data;
};

const delay = async (ms: number): Promise<void> => new Promise((resolve) => {
    window.setTimeout(resolve, ms);
});

export interface CodeEvidenceTarget {
    component?: string | null;
    component_version?: string | null;
    component_purl?: string | null;
    project_version?: string | null;
    finding_uuid?: string | null;
    project_uuid?: string | null;
    component_uuid?: string | null;
    vulnerability_uuid?: string | null;
}

export interface CodeEvidenceAttachment {
    attachment_id: string; filename: string; description: string; media_type: string;
    size: number; sha256: string; uploaded_by: string; uploaded_at: string;
    version: number; replaces_attachment_id?: string | null;
}

export interface CodeEvidenceApplication {
    team?: string; assessment_revision?: number; selected?: boolean;
    finding_uuid: string;
    status?: string;
    applied_by: string;
    applied_at: string;
}

/** Code evidence an AI agent added through MCP; see docs/ai-access.md. */
export interface CodeEvidence {
    kind: 'agent';
    evidence_id: string;
    project_name: string;
    vuln_id: string;
    vuln_ids?: string[];
    scope: 'vulnerability' | 'components' | 'findings';
    targets: CodeEvidenceTarget[];
    title: string;
    body_markdown: string;
    assessment_summary?: string | null;
    attachments?: CodeEvidenceAttachment[];
    references: string[];
    suggested_state?: string | null;
    suggested_justification?: string | null;
    confidence?: 'low' | 'medium' | 'high' | null;
    author: {
        username: string;
        agent_label: string;
        token_id: string;
        authority: string;
    };
    created_at: string;
    withdrawn?: { at: string; by: string; reason: string } | null;
    applications?: CodeEvidenceApplication[];
}

export interface CodeEvidenceList {
    items: CodeEvidence[];
    withdrawn_count: number;
}

export const listCodeEvidence = async (
    projectName: string,
    vulnId: string,
    params: { vuln_alias?: string[]; component_name?: string[]; include_withdrawn?: boolean } = {},
): Promise<CodeEvidenceList> => {
    const res = await api.get(
        `/projects/${encodeURIComponent(projectName)}/vulnerabilities/${encodeURIComponent(vulnId)}/code-evidence`,
        { params },
    );
    return res.data;
};

export const withdrawCodeEvidence = async (evidenceId: string, reason: string): Promise<CodeEvidence> => {
    const res = await api.post(`/code-evidence/${encodeURIComponent(evidenceId)}/withdraw`, { reason });
    return res.data;
};

export interface AccessTokenInfo {
    id: string;
    name: string;
    scopes: string[];
    sbom_grants?: { project: string; root_key: string }[];
    created_at: string;
    expires_at: string;
    last_used_at: string | null;
    revoked_at: string | null;
}

export interface AccessTokenListing {
    enabled: boolean;
    scopes: string[];
    default_expiry_days: number;
    max_expiry_days: number;
    tokens: AccessTokenInfo[];
}

export interface AccessTokenAuditEntry {
    id: number;
    occurred_at: string;
    username: string;
    token_id: string;
    agent: string;
    action: string;
    outcome: string;
    target: Record<string, unknown>;
    detail: string;
}

/** URL an MCP client connects to with an access token. */
export const getMcpEndpointUrl = (): string =>
    new URL(`${BASE_WITH_CONTEXT}/mcp`, window.location.origin).toString();

export const listAccessTokens = async (): Promise<AccessTokenListing> => {
    const res = await api.get('/settings/tokens');
    return res.data;
};

/** The returned `token` is the only time the secret value is available. */
export const createAccessToken = async (request: {
    name: string;
    scopes: string[];
    expires_in_days: number;
}): Promise<AccessTokenInfo & { token: string }> => {
    const res = await api.post('/settings/tokens', request);
    return res.data;
};

export const revokeAccessToken = async (tokenId: string): Promise<void> => {
    await api.delete(`/settings/tokens/${encodeURIComponent(tokenId)}`);
};

export const listAccessTokenAudit = async (limit = 50): Promise<AccessTokenAuditEntry[]> => {
    const res = await api.get('/settings/tokens/audit', { params: { limit } });
    return res.data;
};

/** An automation user with its SBOM upload tokens (ADR 0025). */
export interface AutomationUserTokens {
    username: string;
    tokens: AccessTokenInfo[];
}

export interface AutomationTokenListing {
    enabled: boolean;
    default_expiry_days: number;
    max_expiry_days: number;
    /** Every automation user of the directory, also one without tokens. */
    users: AutomationUserTokens[];
}

export interface AutomationTokenRequest {
    username: string;
    name: string;
    /** Names of the direct projects the token may upload SBOMs to. */
    projects: string[];
    root_key: string;
    expires_in_days: number;
}

/** The answer to creating a token. `token` is the plain value and is given only here. */
export type CreatedAutomationToken = AccessTokenInfo & { username: string; token: string };

export const listAutomationTokens = async (): Promise<AutomationTokenListing> => {
    const res = await api.get('/settings/automation-tokens');
    return res.data;
};

export const createAutomationToken = async (request: AutomationTokenRequest): Promise<CreatedAutomationToken> => {
    const res = await api.post('/settings/automation-tokens', request);
    return res.data;
};

export const revokeAutomationToken = async (tokenId: string): Promise<void> => {
    await api.delete(`/settings/automation-tokens/${encodeURIComponent(tokenId)}`);
};

export interface ExportQueueItem {
    update_id: string;
    project_uuid: string;
    component_uuid: string;
    vulnerability_uuid: string;
    /** False when the project is no longer in Dependency-Track's project list. */
    project_known: boolean;
    /** When Dependency-Track last listed a project it no longer has. */
    project_last_seen_at?: string | null;
    project_name: string | null;
    project_version: string | null;
    component_name: string | null;
    component_version: string | null;
    vulnerability_id: string | null;
    revision: number;
    status: string;
    queued_at: string;
    updated_at: string;
    attempts: number;
    last_error: string | null;
    author: string | null;
    origin: string | null;
    /** Without the texts; see `getExportTexts`. */
    local: { analysisState: string; isSuppressed: boolean };
    source: { analysisState: string; isSuppressed: boolean } | null;
}

export interface ExportQueue {
    mode: 'auto' | 'manual' | 'disabled';
    pending: ExportQueueItem[];
}

export interface ExportResult {
    exported: number;
    /** The finding no longer exists in Dependency-Track; its assessment is kept. */
    dropped: number;
    remaining: number;
    failed: Array<{ update_id: string; status: string; error: string | null }>;
    /** Still queued without a source write; project synchronization is busy. */
    deferred?: string[];
}

/** Local assessments that have not reached Dependency-Track yet. */
export const getExportQueue = async (): Promise<ExportQueue> => {
    const res = await api.get('/export');
    return res.data;
};

export interface ExportTexts {
    update_id: string;
    local: { analysisState: string; analysisDetails?: string; isSuppressed: boolean };
    source: { analysisState: string; analysisDetails?: string; isSuppressed: boolean } | null;
}

/** The text a queued export would write and the text it replaces. */
export const getExportTexts = async (updateId: string): Promise<ExportTexts> => {
    const res = await api.get('/export/texts', { params: { update_id: updateId } });
    return res.data;
};

/**
 * Drop queued exports so they are never sent. Where the value last agreed
 * with Dependency-Track is known, the assessment goes back to it.
 */
export const discardExports = async (updateIds: string[]): Promise<{ discarded: number; remaining: number }> => {
    const res = await api.post('/export/discard', { update_ids: updateIds });
    return res.data;
};

/** Export everything that is due, or only the given queue entries. */
export const exportAssessments = async (updateIds?: string[]): Promise<ExportResult> => {
    const res = await api.post('/export', updateIds ? { update_ids: updateIds } : {});
    return res.data;
};

// -- manual sync requests (ADR 0004 step 8) -----------------------------------

export interface SyncRequestTarget { project_uuid?: string; product?: string }
export interface SyncSourceInfo { name: string; can_request_analysis: boolean }

/** The sync's status: the source, the queue with the reasons, the newest
 * successful read of any version. */
export interface SyncQueueEntry {
    uuid: string
    product: string | null
    version: string | null
    priority: number
    kinds: string[]
    reason: string | null
    requested: boolean
}

export interface SyncStatus {
    source: SyncSourceInfo | null
    queue: { total: number; items: SyncQueueEntry[] } | null
    last_success_at: string | null
}

export const getSyncStatus = async (): Promise<SyncStatus> => {
    const res = await api.get('/sync/status')
    return {
        source: res.data?.scheduler_state?.source ?? null,
        queue: res.data?.scheduler_state?.queue ?? null,
        last_success_at: res.data?.last_success_at ?? null,
    }
}

/** What the background sync does right now (``source.sync_progress``). */
export interface SyncProgress {
    pass: { phase: string; versions: number; pages_read: number; pages_total: number | null } | null
    running: Array<{ uuid: string; product: string | null; version: string | null; phase: string | null; seconds: number | null }>
    queued: number
    requested: number
    ranges: { versions: number; checked: number; reads: number } | null
    paused?: { by: string | null; until: string } | null
    /** False without users: the sync reads only for exports and requests. */
    active?: boolean
}

export const getSyncProgress = async (): Promise<SyncProgress | null> => {
    const res = await api.get('/sync/status')
    return res.data?.scheduler_state?.progress ?? null
}

export type SyncCancelScope = 'pass' | 'requests' | 'running'

/** Stop the portfolio pass, withdraw waiting requests, cancel running syncs. */
export const cancelSync = async (
    scope?: SyncCancelScope[],
): Promise<{ pass: boolean; requests: string[]; running: string[]; waiting?: number; paused?: boolean }> => {
    const res = await api.post('/sync/cancel', scope ? { scope } : {})
    return res.data
}

/** End the pause a cancel left. */
export const resumeSync = async (): Promise<void> => {
    await api.post('/sync/resume', {})
}

export interface SyncRequestProgress {
    id: string
    by: string | null
    at: string
    state: 'requested' | 'running' | 'done' | 'failed' | 'cancelled'
    read_at?: string
    error?: string | null
}

/** The sync state of a product's versions, with each one's last request. */
export const getSyncVersions = async (
    product: string,
): Promise<Array<{ project_uuid: string; request: SyncRequestProgress | null }>> => {
    const res = await api.get('/sync/versions', { params: { product } })
    return res.data?.versions ?? []
}

/** Read a version, or every version of a product, from the source now. */
export const requestSyncRead = async (
    target: SyncRequestTarget,
): Promise<{ requested: string[]; already_requested: string[] }> => {
    const res = await api.post('/sync/requests', target)
    return res.data
}

/** Ask the source to analyse a version, or a product, again. */
export const requestSourceAnalysis = async (
    target: SyncRequestTarget,
): Promise<{ requested: string[]; already_running: string[] }> => {
    const res = await api.post('/sync/analysis-requests', target)
    return res.data
}

export const uploadCodeEvidenceAttachment = async (evidenceId: string, file: File, description: string, replacesAttachmentId?: string): Promise<CodeEvidenceAttachment> => {
    const res = await api.post(`/code-evidence/${encodeURIComponent(evidenceId)}/attachments`, file, {
        params: { filename: file.name, description, media_type: file.type || 'application/octet-stream', replaces_attachment_id: replacesAttachmentId },
        headers: { 'Content-Type': 'application/octet-stream' },
    });
    return res.data;
};

export const downloadCodeEvidenceMaterial = async (evidenceId: string, attachment?: CodeEvidenceAttachment): Promise<void> => {
    const path = attachment ? `attachments/${encodeURIComponent(attachment.attachment_id)}` : 'package';
    const res = await api.get(`/code-evidence/${encodeURIComponent(evidenceId)}/${path}`, { responseType: 'blob' });
    const url = URL.createObjectURL(res.data);
    const link = document.createElement('a');
    link.href = url;
    link.download = attachment?.filename || 'evidence-package.zip';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
};



// Saved views and short links (ADR 0015).
export type SavedViewScope = 'personal' | 'global';

export interface SavedView {
    code: string;
    scope: SavedViewScope;
    name: string;
    project: string | null;
    query: string;
    owner: string;
    created_at: string;
    updated_at: string;
    updated_by: string;
    editable: boolean;
}

export interface SavedViewDefaults {
    user_project: string | null;
    user_all: string | null;
    role_project: string | null;
    role_all: string | null;
    roles: Record<string, { project: string | null; all: string | null }>;
    effective: {
        source: 'user' | 'role' | 'builtin';
        code: string | null;
        query: string | null;
        name?: string | null;
    };
}

export interface SavedViewList {
    views: SavedView[];
    defaults: SavedViewDefaults;
    role: string;
    can_manage_global: boolean;
    limits: Record<string, number>;
}

export async function listSavedViews(project: string): Promise<SavedViewList> {
    return (await api.get<SavedViewList>('/views', { params: { project } })).data;
}

export async function getSavedView(code: string): Promise<SavedView> {
    return (await api.get<SavedView>(`/views/${encodeURIComponent(code)}`)).data;
}

export async function createSavedView(request: {
    name: string;
    scope: 'personal' | 'global';
    project: string | null;
    query: string;
}): Promise<SavedView> {
    return (await api.post<SavedView>('/views', request)).data;
}

export async function updateSavedView(
    code: string,
    changes: Partial<Pick<SavedView, 'name' | 'project' | 'query'>> & { scope?: 'personal' | 'global' },
): Promise<SavedView> {
    return (await api.patch<SavedView>(`/views/${encodeURIComponent(code)}`, changes)).data;
}

export async function deleteSavedView(code: string): Promise<void> {
    await api.delete(`/views/${encodeURIComponent(code)}`);
}

export async function setDefaultView(request: {
    target: 'user' | 'role';
    role?: string | null;
    project: string | null;
    code: string | null;
}): Promise<SavedViewDefaults> {
    return (await api.put<SavedViewDefaults>('/views/defaults', request)).data;
}

export interface CleanupArtifact {
    /** The file name in the workspace data directory. */
    id: string;
    path: string;
    bytes: number;
    revision: string;
}

export async function listCleanupArtifacts(): Promise<CleanupArtifact[]> {
    return (await api.get<{ files: CleanupArtifact[] }>('/settings/workspace-cleanup')).data.files;
}

export async function removeCleanupArtifact(file: CleanupArtifact): Promise<void> {
    await api.delete(`/settings/workspace-cleanup/${file.id}`, { params: { revision: file.revision } });
}

const backupPath = '/settings/instance-backups'
type EvidenceIssueReason = 'possible_gap' | 'unmatched_revision' | 'pending'

export interface InstanceCheck {
    evidence?: {
        counts: Record<EvidenceIssueReason, number>
        revision_links: number
        unversioned_links: number
        issues: Array<{
            reason: EvidenceIssueReason
            finding_uuid: string
            revision: number
            team?: string
            evidence_id?: string
        }>
    }
    at: string
    integrity: string
    completeness: string
    differences: string[]
    errors: string[]
    warnings: string[]
    stores: Record<string, string>
    baseline_at?: string
    excluded?: string[]
}
export interface BackupInventory {
    files: string[]
    automated: boolean
    job: { filename: string; state: string; message: string } | null
    check: InstanceCheck | null
}
export interface RestorePreview {
    filename: string
    revision: string
    records: number
    warnings: string[]
    refusals: string[]
}
export const getInstanceBackups = async () => (await api.get<BackupInventory>(backupPath)).data
export const createInstanceBackup = async () => (await api.post<{ warnings: string[] }>(backupPath)).data
export const checkInstance = async (filename?: string) =>
    (await api.post<InstanceCheck>(backupPath + '/check', { filename })).data
export const previewInstanceRestore = async (filename: string) =>
    (await api.post<RestorePreview>(backupPath + '/preview', { filename })).data
export const confirmInstanceRestore = async ({ filename, revision }: RestorePreview) =>
    (await api.post(backupPath + '/restore', { filename, revision })).data

export interface SystemTimer {
    name: string
    label: string
    description: string
    owner: string
    minimum_seconds: number
    maximum_seconds: number
    default_seconds: number
    override_seconds: number | null
    effective_seconds: number
    configurable: boolean
    runs: number
    failures: number
    last_status: 'never' | 'ok' | 'error' | 'cancelled'
    last_error: string | null
    last_started_at: string | null
    last_finished_at: string | null
    last_duration_ms: number | null
    next_due_at: string | null
}
export interface VacuumPolicy {
    enabled: boolean
    interval_hours: number
    min_free_ratio: number
    max_size_mb: number
}
export interface RebuildResult {
    key: string
    status: 'ok' | 'busy' | 'failed' | 'skipped' | 'missing'
    reason: string
    error: string | null
    started_at: string
    finished_at?: string
    duration_ms?: number
    bytes_before?: number
    bytes_after?: number
}
export interface ManagedDatabaseStats {
    key: string
    label: string
    file: string
    exists: boolean
    size_bytes: number
    wal_bytes: number
    shm_bytes: number
    page_size?: number
    page_count?: number
    free_pages?: number
    reclaimable_bytes?: number
    free_ratio?: number
    journal_mode?: string
    auto_vacuum?: string
    tables: { name: string; rows: number }[]
    entries?: number
    error: string | null
    state: RebuildResult | null
}
export interface SystemOverview {
    process: {
        version: string
        python: string
        pid: number
        started_at: string
        uptime_seconds: number
    }
    timers: SystemTimer[]
    databases: ManagedDatabaseStats[]
    unmanaged_files: { path: string; size_bytes: number; modified_at: string }[]
    vacuum_policy: VacuumPolicy
    /** ADR 0042: `open` lets everyone the identity provider admits read all data. */
    access_mode?: 'assigned' | 'open'
}
const systemPath = '/settings/system'
export const getSystemOverview = async () => (await api.get<SystemOverview>(systemPath)).data
export const setTimerInterval = async (name: string, seconds: number | null) =>
    (await api.put<SystemTimer>(`${systemPath}/timers/${encodeURIComponent(name)}`, { seconds })).data
export const saveVacuumPolicy = async (policy: VacuumPolicy) =>
    (await api.put<VacuumPolicy>(`${systemPath}/vacuum-policy`, policy)).data
export const vacuumDatabase = async (key: string) =>
    (await api.post<RebuildResult>(`${systemPath}/databases/${encodeURIComponent(key)}/vacuum`)).data
