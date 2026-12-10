import { createI18n } from 'vue-i18n'
import { teamMappingMessages } from './teamMappingMessages'
import { projectListMessages } from './projectListMessages'
import { statisticsMessages } from './statisticsMessages'

export const supportedLocales = ['en-GB', 'de', 'fr', 'es'] as const
export type SupportedLocale = typeof supportedLocales[number]

export const localeOptions: ReadonlyArray<{ value: SupportedLocale; label: string }> = [
    { value: 'en-GB', label: 'English (UK)' },
    { value: 'de', label: 'Deutsch' },
    { value: 'fr', label: 'Français' },
    { value: 'es', label: 'Español' },
]

const storageKey = 'mosa_locale'

const normaliseLocale = (locale: string | undefined): SupportedLocale | null => {
    const language = locale?.toLowerCase().split(/[-_]/, 1)[0]
    if (language === 'en') return 'en-GB'
    if (language === 'de' || language === 'fr' || language === 'es') return language
    return null
}

export const resolveLocale = (
    savedLocale: string | null,
    browserLanguages: readonly string[],
): SupportedLocale => {
    if (savedLocale && supportedLocales.includes(savedLocale as SupportedLocale)) {
        return savedLocale as SupportedLocale
    }

    for (const language of browserLanguages) {
        const detected = normaliseLocale(language)
        if (detected) return detected
    }

    return 'en-GB'
}

const initialLocale = (): SupportedLocale => {
    let saved: string | null = null
    try {
        saved = localStorage.getItem(storageKey)
    } catch {
        // Continue with the browser language when storage is unavailable.
    }

    const browserLanguages = typeof navigator === 'undefined'
        ? []
        : navigator.languages?.length ? navigator.languages : [navigator.language]
    return resolveLocale(saved, browserLanguages)
}

export const i18n = createI18n({
    legacy: false,
    locale: initialLocale(),
    fallbackLocale: 'en-GB',
    messages: {
        'en-GB': {
            common: {
                retry: 'Retry',
                loading: 'Loading…',
                search: 'Search',
                save: 'Save',
                cancel: 'Cancel',
                close: 'Close',
                reset: 'Reset',
                refresh: 'Refresh',
            },
            language: { label: 'Language' },
            teamMapping: teamMappingMessages['en-GB'],
            projectList: projectListMessages['en-GB'],
            statistics: statisticsMessages['en-GB'],
            nav: {
                allProjects: 'All Projects',
                codeAnalysis: 'Code Analysis',
                findings: 'Findings',
                account: 'Account',
                signedOut: 'Signed out',
                analystView: 'Analyst view',
                analystRole: 'Analyst',
                reviewerRole: 'Reviewer',
                returnReviewer: 'Return to reviewer view',
                switchAnalyst: 'Switch to analyst view',
                openMenu: 'Open application and account menu',
                menuLabel: 'Application and account menu',
                statistics: 'Statistics',
                projectStatistics: 'Project Statistics',
                bulkChanges: 'Bulk Changes',
                bulkChangesTitle: 'Apply downstream assessment changes in bulk',
                settings: 'Settings',
                about: 'About mosa',
                signOut: 'Sign out',
            },
            appearance: {
                title: 'Appearance',
                colourTheme: 'Colour theme',
                system: 'System',
                light: 'Light',
                dark: 'Dark',
                backgroundImage: 'Background image',
                switchToDark: 'Switch to dark mode',
                switchToLight: 'Switch to light mode',
            },
            tokens: {
                title: 'Access Tokens',
                description: 'Let an AI agent or script read vulnerabilities and draft team assessments as you. Drafts stay pending until a reviewer approves them.',
                refresh: 'Refresh',
                loading: 'Loading access tokens…',
                disabled: 'Access tokens are turned off on this server. An administrator can enable them with',
                endpoint: 'MCP endpoint',
                endpointHelp: 'Configure your MCP client with this URL and the header',
                tokenCreated: 'Token “{name}” created',
                copyNow: 'Copy it now. It is not stored in readable form and cannot be shown again.',
                copied: 'Copied', copy: 'Copy', newToken: 'New token', name: 'Name',
                nameExample: 'e.g. triage agent on my laptop',
                nameHelp: 'Shown next to your name on every assessment written with this token.',
                expiresAfter: 'Expires after (days)', expiryRange: '1 to {days}',
                allowWriting: 'Allow writing: team assessment drafts and code evidence',
                writeHelp: 'Without this the token can only read. It can never approve, change CVSS or SSVC, or edit settings.',
                creating: 'Creating…', create: 'Create token', yourTokens: 'Your tokens', noTokens: 'You have no tokens yet.',
                access: 'Access', status: 'Status', lastUsed: 'Last used', expires: 'Expires', actions: 'Actions',
                readAndDraft: 'Read and draft', readOnly: 'Read only', active: 'Active', revoked: 'Revoked', expired: 'Expired',
                revoking: 'Revoking…', revoke: 'Revoke', revokeAria: 'Revoke {name}',
                confirmRevoke: 'Revoke “{name}”? Clients using it lose access immediately.',
                recentAll: 'Recent changes made with tokens (all users)', recentMine: 'Recent changes made with your tokens',
                noAudit: 'No changes have been made with a token yet.', when: 'When', user: 'User', token: 'Token', change: 'Change', result: 'Result',
                success: 'Success', failure: 'Failure',
                never: 'Never', copyFailed: 'Copying failed. Select the token and copy it manually.',
                loadFailed: 'Failed to load access tokens', createFailed: 'Failed to create the token', revokeFailed: 'Failed to revoke the token',
            },
            exportQueue: {
                deferredCount: '{count} waiting for project synchronization',
                sourceActions: 'Source actions', lastAttemptFailed: 'Last export failed',
                readOnlyNotice: 'Dependency-Track is read-only. Assessment changes stay in mosa.',
                title: 'Export to Dependency-Track',
                manualMode: 'Manual export is on: assessments stay in mosa until a reviewer exports them here.',
                disabledMode: 'Assessment export to Dependency-Track is disabled by the server. Changes stay local and queued.',
                automaticMode: 'Assessments are exported automatically shortly after they are saved. What is listed here is still waiting or failed.',
                refresh: 'Refresh', discardFailing: 'Discard failing ({count})', exportDisabled: 'Export disabled',
                exporting: 'Exporting…', exportAll: 'Export all ({count})', loading: 'Loading the export queue…',
                empty: 'No assessments are queued for export.',
                vulnerability: 'Vulnerability', finding: 'Finding', change: 'Change', by: 'By', status: 'Status', actions: 'Actions',
                projectDeleted: 'Project deleted in Dependency-Track', unknownProjectDeleted: 'Unknown project, deleted in Dependency-Track',
                lastSeen: 'last seen {date}', unknown: 'unknown', attempt: 'attempt', attempts: 'attempts',
                waitingLessThanHour: 'waiting less than an hour', waitingHours: 'waiting {hours} h', waitingDays: 'waiting {days} days',
                stuck: 'Stuck', failedRetry: 'Failed, will retry', waiting: 'Waiting',
                failedAttempts: 'Failed {count} times. Check the error; discard the export if it cannot succeed.',
                projectGoneHint: 'This project is no longer in Dependency-Track. The export cannot succeed; discard it.',
                hideText: 'Hide text', showText: 'Show text', disabled: 'Disabled', export: 'Export',
                discarding: 'Discarding…', discard: 'Discard',
                confirmDiscardSingle: 'Discard the export for {finding}? The change will not be sent to Dependency-Track. Where the previous value is known, the assessment in mosa goes back to it; the discarded version stays in the history.',
                confirmDiscardMultiple: 'Discard {count} exports? The changes will not be sent to Dependency-Track. Where the previous value is known, assessments in mosa go back to those values; discarded versions stay in the history.',
                discardedCount: '{count} discarded.', couldNotDiscard: 'The exports could not be discarded',
                exportedCount: '{count} exported', droppedCount: '{count} no longer in Dependency-Track', failedCount: '{count} failed',
                queueLoadFailed: 'Failed to load the export queue', exportFailed: 'The export failed',
                textLoading: 'Loading…', textLoadFailed: 'The text could not be loaded.', notKnown: 'Not known', noDetails: '(No details)',
                projectNoLongerExists: 'This project is no longer in Dependency-Track. The export cannot succeed; discard it.',
                sourceValue: 'Last known in Dependency-Track', localValue: 'Will be exported',
            },
            login: {
                welcome: 'Findings, evidence, and team decisions—together.',
                sessionExpired: 'Your mosa session ended. Sign in again to return to your previous screen.',
                signIn: 'Sign in with SSO',
                connected: 'Connected to Dependency-Track Instance',
            },
            settings: {
                backDashboard: 'Back to Dashboard',
                title: 'Settings',
                sections: 'Settings sections',
                teamMapping: 'Team Mapping',
                teamGroups: 'Team Groups',
                userRoles: 'User Roles',
                rescoreRules: 'Rescore Rules',
                config: 'Config',
                archives: 'Archives',
                export: 'Export',
                accessTokens: 'Access Tokens',
                runtime: 'Runtime',
                leaveMapping: 'Leave Team Mapping without saving? Your unsaved changes will be lost.',
                panels: {
                    runtimeTitle: 'Backend Runtime',
                    runtimeDescription: 'Live Python, worker-pool, retained-task, and cache-pressure information for this backend process.',
                    runtimeLoading: 'Loading backend runtime information…',
                    runtimeUnavailable: 'Unable to load backend runtime information.',
                    pythonRuntime: 'Python runtime',
                    gilFreeThreaded: 'Free-threaded · GIL disabled',
                    gilEnabledFallback: 'GIL enabled fallback',
                    gilInactive: 'Free-threading inactive',
                    freeThreadedBuild: 'Free-threaded build',
                    freeThreadingRequired: 'Free threading required',
                    gilEnabled: 'GIL enabled',
                    yes: 'Yes',
                    no: 'No',
                    unknown: 'Unknown',
                    workerCapacity: 'Worker capacity',
                    active: 'Active',
                    queued: 'Queued',
                    capacity: 'Capacity',
                    workers: 'Workers',
                    workersCount: 'Workers {count}',
                    peak: 'Peak',
                    peakCount: 'Peak {count}',
                    failed: 'Failed',
                    failedCount: 'Failed {count}',
                    rejected: 'Rejected',
                    rejectedCount: 'Rejected {count}',
                    retainedTasks: 'Retained grouped tasks',
                    processCache: 'Process cache',
                    memoryEntries: 'Memory entries',
                    watchedVersions: 'Watched versions',
                    namedQueries: 'Named queries',
                    dirtyErrors: 'Dirty / errors',
                    executorQueries: 'Search queries',
                    executorBuilds: 'Snapshot builds',
                    executorPostprocess: 'Snapshot post-processing',
                    executorDetails: 'Detail hydration',
                    groupsTitle: 'Team Group Configuration',
                    groupsDescription: 'Build reporting groups from canonical teams in Team Mapping. A group can share a team’s name: for example, group {group} can contain teams {team} and {thirdParty}. Nested groups are expanded for statistics, and each vulnerability is counted only once per group.',
                    groupName: 'Group name',
                    directTeams: 'Direct teams',
                    multiSelectHelp: 'Use Ctrl/⌘ to select multiple teams.',
                    nestedGroups: 'Nested groups',
                    nestedGroupsHelp: 'Groups may contain other groups.',
                    removeTeamGroup: 'Remove team group',
                    addTeamGroup: 'Add team group',
                    rawJsonEditor: 'Raw JSON Editor',
                    groupsJsonHelp: 'Use explicit teams and groups arrays to distinguish a team from a nested group with the same name.',
                    saving: 'Saving…',
                    saveChanges: 'Save Changes',
                    userRolesTitle: 'User Roles Configuration',
                    import: 'Import',
                    exportHeading: 'Export',
                    editor: 'Editor',
                    jsonUploadHelp: 'Edit the JSON below directly or upload a file. Allowed roles:',
                    uploadRolesFile: 'Or Upload Roles File (JSON)',
                    uploading: 'Uploading…',
                    uploadRoles: 'Upload Roles',
                    rolesSaved: 'Roles saved successfully!',
                    invalidJson: 'Invalid JSON format.',
                    teamGroupsJsonObject: 'Team groups JSON must be an object.',
                    rolesJsonObject: 'Roles JSON must be an object.',
                    teamGroupsSaveFailed: 'Failed to save team groups.',
                    rescoreJsonObject: 'Rescore rules JSON must be an object.',
                    guidanceJsonObject: 'Auto-analysis guidance JSON must be an object.',
                    teamGroupsSaved: 'Team groups saved successfully!',
                    rolesSaveFailed: 'Failed to save roles.',
                    rescoreSaved: 'Rescore rules saved successfully!',
                    rescoreSaveFailed: 'Failed to save rescore rules.',
                    guidanceSaved: 'Auto-analysis guidance saved successfully!',
                    guidanceSaveFailed: 'Failed to save auto-analysis guidance.',
                    rescoreTitle: 'CVSS Rescore Rules Configuration',
                    rescoreDescription: 'Edit the JSON below directly or upload a file. This controls automated vector changes when analysis states trigger. Define each version’s base, modified, and requirement relationships in metric_rules; transition actions are evaluated through those relationships by both individual and bulk rule sync.',
                    uploadRescoreFile: 'Or Upload Rescore Rules File (JSON)',
                    uploadRules: 'Upload Rules',
                    configTitle: 'Configuration',
                    codeAnalysisGuidance: 'Code Analysis Guidance',
                    guidanceDescription: 'Configure static prompt additions for automatic scans and manual vulnerability-card analyses. Use a default entry for all scan targets and component-specific entries under components; component keys use the same name, group:name, group/name, and purl:: selectors as team mapping.',
                    uploadGuidanceFile: 'Or Upload Guidance File (JSON)',
                    uploadGuidance: 'Upload Guidance',
                    archivesTitle: 'Project Archives',
                    projectName: 'Project name',
                    vulnerableProject: 'Vulnerable Project',
                    exporting: 'Exporting…',
                    exportArchive: 'Export Archive',
                    download: 'Download',
                    importing: 'Previewing…',
                    uploadPreview: 'Upload Preview',
                    createMissing: 'Create Missing',
                    updateExisting: 'Update Existing',
                    includesEvidence: 'Includes {records} evidence records and {versions} supporting file versions.',
                    version: 'Version',
                    target: 'Target',
                    findings: 'Findings',
                    assessments: 'Assessments',
                    empty: '(empty)',
                    exists: 'Exists',
                    missing: 'Missing',
                    archiveApplied: 'Created {created}, updated {updated}, restored {restored} assessments.',
                    supportingEvidence: 'Supporting evidence: {count} records added; history and files preserved.',
                    unmatchedEvidence: '{count} evidence targets could not be matched. Their source identities were retained for review.',
                    storedArchives: 'Stored Archives',
                    noStoredArchives: 'No stored archives found.',
                    project: 'Project',
                    created: 'Created',
                    versions: 'Versions',
                    size: 'Size',
                    kilobytes: 'KB',
                    projectNameRequired: 'Project name is required.',
                    archiveRequired: 'Choose a project archive first.',
                    archiveExportFailed: 'Project archive export failed.',
                    archivePreviewFailed: 'Project archive preview failed.',
                    archiveImportFailed: 'Project archive import failed.',
                },
            },
        },
        de: {
            common: {
                retry: 'Erneut versuchen', loading: 'Wird geladen…', search: 'Suchen', save: 'Speichern',
                cancel: 'Abbrechen', close: 'Schließen', reset: 'Zurücksetzen', refresh: 'Aktualisieren',
            },
            language: { label: 'Sprache' },
            teamMapping: teamMappingMessages.de,
            projectList: projectListMessages.de,
            statistics: statisticsMessages.de,
            nav: {
                allProjects: 'Alle Projekte', codeAnalysis: 'Codeanalyse', findings: 'Befunde', account: 'Konto',
                signedOut: 'Abgemeldet', analystView: 'Analystenansicht', analystRole: 'Analyst', reviewerRole: 'Prüfer', returnReviewer: 'Zurück zur Prüferansicht',
                switchAnalyst: 'Zur Analystenansicht wechseln', openMenu: 'Anwendungs- und Kontomenü öffnen',
                menuLabel: 'Anwendungs- und Kontomenü', statistics: 'Statistik', projectStatistics: 'Projektstatistik',
                bulkChanges: 'Massenänderungen', bulkChangesTitle: 'Nachgelagerte Bewertungsänderungen gesammelt anwenden',
                settings: 'Einstellungen', about: 'Über mosa', signOut: 'Abmelden',
            },
            appearance: {
                title: 'Darstellung', colourTheme: 'Farbschema', system: 'System', light: 'Hell', dark: 'Dunkel',
                backgroundImage: 'Hintergrundbild', switchToDark: 'Zum dunklen Modus wechseln', switchToLight: 'Zum hellen Modus wechseln',
            },
            tokens: {
                title: 'Zugriffstoken', description: 'Erlaube einem KI-Agenten oder Skript, Schwachstellen zu lesen und Team-Bewertungen in deinem Namen zu erstellen. Entwürfe bleiben offen, bis ein Prüfer sie freigibt.', refresh: 'Aktualisieren', loading: 'Zugriffstoken werden geladen…',
                disabled: 'Zugriffstoken sind auf diesem Server deaktiviert. Ein Administrator kann sie aktivieren mit', endpoint: 'MCP-Endpunkt', endpointHelp: 'Konfiguriere deinen MCP-Client mit dieser URL und dem Header', tokenCreated: 'Token „{name}“ erstellt', copyNow: 'Kopiere es jetzt. Es wird nicht lesbar gespeichert und kann später nicht erneut angezeigt werden.', copied: 'Kopiert', copy: 'Kopieren',
                success: 'Erfolgreich', failure: 'Fehlgeschlagen',
                newToken: 'Neues Token', name: 'Name', nameExample: 'z. B. Triage-Agent auf meinem Laptop', nameHelp: 'Wird neben deinem Namen bei jeder mit diesem Token erstellten Bewertung angezeigt.', expiresAfter: 'Läuft ab nach (Tagen)', expiryRange: '1 bis {days}', allowWriting: 'Schreiben erlauben: Team-Bewertungsentwürfe und Code-Nachweise', writeHelp: 'Ohne diese Berechtigung kann das Token nur lesen. Es kann keine Bewertungen freigeben, CVSS oder SSVC ändern oder Einstellungen bearbeiten.', creating: 'Wird erstellt…', create: 'Token erstellen', yourTokens: 'Deine Token', noTokens: 'Du hast noch keine Token.', access: 'Zugriff', status: 'Status', lastUsed: 'Zuletzt verwendet', expires: 'Läuft ab', actions: 'Aktionen', readAndDraft: 'Lesen und Entwürfe erstellen', readOnly: 'Nur lesen', active: 'Aktiv', revoked: 'Widerrufen', expired: 'Abgelaufen', revoking: 'Wird widerrufen…', revoke: 'Widerrufen', revokeAria: '{name} widerrufen', confirmRevoke: '„{name}“ widerrufen? Clients verlieren sofort den Zugriff.', recentAll: 'Letzte Änderungen mit Token (alle Benutzer)', recentMine: 'Letzte Änderungen mit deinen Token', noAudit: 'Bisher wurden keine Änderungen mit einem Token vorgenommen.', when: 'Zeitpunkt', user: 'Benutzer', token: 'Token', change: 'Änderung', result: 'Ergebnis', never: 'Nie', copyFailed: 'Kopieren fehlgeschlagen. Wähle das Token aus und kopiere es manuell.', loadFailed: 'Zugriffstoken konnten nicht geladen werden', createFailed: 'Token konnte nicht erstellt werden', revokeFailed: 'Token konnte nicht widerrufen werden',
            },
            exportQueue: {
                deferredCount: '{count} warten auf die Projektsynchronisierung',
                sourceActions: 'Quellenaktionen', lastAttemptFailed: 'Letzter Export fehlgeschlagen',
                readOnlyNotice: 'Dependency-Track ist schreibgeschützt. Bewertungsänderungen bleiben in mosa.',
                title: 'Export nach Dependency-Track', manualMode: 'Manueller Export ist aktiviert: Bewertungen bleiben in mosa, bis ein Prüfer sie hier exportiert.', disabledMode: 'Der Server hat den Bewertungsexport nach Dependency-Track deaktiviert. Änderungen bleiben lokal in der Warteschlange.', automaticMode: 'Bewertungen werden kurz nach dem Speichern automatisch exportiert. Hier stehen noch ausstehende oder fehlgeschlagene Exporte.', refresh: 'Aktualisieren', discardFailing: 'Fehlgeschlagene verwerfen ({count})', exportDisabled: 'Export deaktiviert', exporting: 'Wird exportiert…', exportAll: 'Alle exportieren ({count})', loading: 'Exportwarteschlange wird geladen…', empty: 'Keine Bewertungen zum Export vorgemerkt.', vulnerability: 'Schwachstelle', finding: 'Befund', change: 'Änderung', by: 'Von', status: 'Status', actions: 'Aktionen', projectDeleted: 'Projekt in Dependency-Track gelöscht', unknownProjectDeleted: 'Unbekanntes Projekt, in Dependency-Track gelöscht', lastSeen: 'zuletzt gesehen: {date}', unknown: 'unbekannt', attempt: 'Versuch', attempts: 'Versuche', waitingLessThanHour: 'wartet seit weniger als einer Stunde', waitingHours: 'wartet seit {hours} Std.', waitingDays: 'wartet seit {days} Tagen', stuck: 'Festgefahren', failedRetry: 'Fehlgeschlagen, erneuter Versuch folgt', waiting: 'Wartet', failedAttempts: '{count} Versuche fehlgeschlagen. Prüfe den Fehler; verwerfe den Export, wenn er nicht mehr gelingen kann.', projectGoneHint: 'Dieses Projekt ist nicht mehr in Dependency-Track. Der Export kann nicht gelingen; verwerfe ihn.', hideText: 'Text ausblenden', showText: 'Text anzeigen', disabled: 'Deaktiviert', export: 'Exportieren', discarding: 'Wird verworfen…', discard: 'Verwerfen', confirmDiscardSingle: 'Export für {finding} verwerfen? Die Änderung wird nicht an Dependency-Track gesendet. Wenn der vorherige Wert bekannt ist, wird die Bewertung in mosa darauf zurückgesetzt; die verworfene Version bleibt im Verlauf.', confirmDiscardMultiple: '{count} Exporte verwerfen? Die Änderungen werden nicht an Dependency-Track gesendet. Wenn die vorherigen Werte bekannt sind, werden die Bewertungen in mosa darauf zurückgesetzt; die verworfenen Versionen bleiben im Verlauf.', discardedCount: '{count} verworfen.', couldNotDiscard: 'Exporte konnten nicht verworfen werden', exportedCount: '{count} exportiert', droppedCount: '{count} nicht mehr in Dependency-Track', failedCount: '{count} fehlgeschlagen', queueLoadFailed: 'Exportwarteschlange konnte nicht geladen werden', exportFailed: 'Export fehlgeschlagen', textLoading: 'Wird geladen…', textLoadFailed: 'Text konnte nicht geladen werden.', notKnown: 'Nicht bekannt', noDetails: '(Keine Details)', projectNoLongerExists: 'Dieses Projekt ist nicht mehr in Dependency-Track. Der Export kann nicht gelingen; verwerfe ihn.', sourceValue: 'Zuletzt in Dependency-Track bekannt', localValue: 'Wird exportiert',
            },
            login: {
                welcome: 'Befunde, Nachweise und Teamentscheidungen – gemeinsam.',
                sessionExpired: 'Ihre mosa-Sitzung ist abgelaufen. Melden Sie sich erneut an, um zum vorherigen Bildschirm zurückzukehren.',
                signIn: 'Mit SSO anmelden', connected: 'Mit einer Dependency-Track-Instanz verbunden',
            },
            settings: {
                backDashboard: 'Zur Projektübersicht', title: 'Einstellungen', sections: 'Einstellungsbereiche',
                teamMapping: 'Teamzuordnung', teamGroups: 'Teamgruppen', userRoles: 'Benutzerrollen',
                rescoreRules: 'Neubewertungsregeln', config: 'Konfiguration', archives: 'Archive', export: 'Export',
                accessTokens: 'Zugriffstoken', runtime: 'Laufzeit',
                leaveMapping: 'Teamzuordnung ohne Speichern verlassen? Nicht gespeicherte Änderungen gehen verloren.',
                panels: {
                    runtimeTitle: 'Backend-Laufzeit', runtimeDescription: 'Aktuelle Informationen zu Python, Worker-Pools, gespeicherten Aufgaben und Cache-Auslastung dieses Backend-Prozesses.',
                    runtimeLoading: 'Backend-Laufzeitinformationen werden geladen…', runtimeUnavailable: 'Backend-Laufzeitinformationen konnten nicht geladen werden.',
                    pythonRuntime: 'Python-Laufzeit', gilFreeThreaded: 'Free-threaded · GIL deaktiviert', gilEnabledFallback: 'Ausweichbetrieb mit aktiviertem GIL', gilInactive: 'Free-threading inaktiv',
                    freeThreadedBuild: 'Free-threaded-Build', freeThreadingRequired: 'Free-threading erforderlich', gilEnabled: 'GIL aktiviert', yes: 'Ja', no: 'Nein', unknown: 'Unbekannt',
                    workerCapacity: 'Worker-Kapazität', active: 'Aktiv', queued: 'In Warteschlange', capacity: 'Kapazität', workers: 'Worker', peak: 'Spitzenwert', failed: 'Fehlgeschlagen', rejected: 'Abgelehnt',
                    retainedTasks: 'Gespeicherte gruppierte Aufgaben', processCache: 'Prozess-Cache', memoryEntries: 'Speichereinträge', watchedVersions: 'Überwachte Versionen', namedQueries: 'Benannte Abfragen', dirtyErrors: 'Ausstehend / Fehler',
                    executorQueries: 'Suchabfragen', executorBuilds: 'Snapshot-Aufbau', executorPostprocess: 'Snapshot-Nachbearbeitung', executorDetails: 'Detail-Ladevorgänge',
                    groupsTitle: 'Konfiguration der Teamgruppen', groupsDescription: 'Erstelle Berichtsgruppen aus den kanonischen Teams der Teamzuordnung. Eine Gruppe kann denselben Namen wie ein Team haben: Die Gruppe {group} kann beispielsweise die Teams {team} und {thirdParty} enthalten. Verschachtelte Gruppen werden für Statistiken aufgelöst. Jede Schwachstelle wird pro Gruppe nur einmal gezählt.',
                    groupName: 'Gruppenname', directTeams: 'Direkte Teams', multiSelectHelp: 'Mit Strg/⌘ mehrere Teams auswählen.', nestedGroups: 'Verschachtelte Gruppen', nestedGroupsHelp: 'Gruppen können andere Gruppen enthalten.', removeTeamGroup: 'Teamgruppe entfernen', addTeamGroup: 'Teamgruppe hinzufügen', rawJsonEditor: 'JSON-Editor', groupsJsonHelp: 'Verwende separate teams- und groups-Listen, um ein Team von einer gleichnamigen verschachtelten Gruppe zu unterscheiden.',
                    workersCount: 'Worker {count}', peakCount: 'Spitzenwert {count}', failedCount: 'Fehlgeschlagen {count}', rejectedCount: 'Abgelehnt {count}',
                    archiveExportFailed: 'Projektarchiv-Export fehlgeschlagen.', archivePreviewFailed: 'Vorschau des Projektarchivs fehlgeschlagen.', archiveImportFailed: 'Import des Projektarchivs fehlgeschlagen.', import: 'Import', exportHeading: 'Export', saving: 'Wird gespeichert…', saveChanges: 'Änderungen speichern', userRolesTitle: 'Konfiguration der Benutzerrollen', editor: 'Editor', jsonUploadHelp: 'Bearbeite das JSON direkt oder lade eine Datei hoch. Zulässige Rollen:', uploadRolesFile: 'Oder eine Rollendatei hochladen (JSON)', uploading: 'Wird hochgeladen…', uploadRoles: 'Rollen hochladen', rolesSaved: 'Rollen erfolgreich gespeichert!', invalidJson: 'Ungültiges JSON-Format.', teamGroupsJsonObject: 'Das Teamgruppen-JSON muss ein Objekt sein.', rolesJsonObject: 'Das Rollen-JSON muss ein Objekt sein.', rescoreJsonObject: 'Das Neubewertungs-JSON muss ein Objekt sein.', guidanceJsonObject: 'Das JSON für Analysehinweise muss ein Objekt sein.', teamGroupsSaved: 'Teamgruppen erfolgreich gespeichert!', teamGroupsSaveFailed: 'Teamgruppen konnten nicht gespeichert werden.', rolesSaveFailed: 'Rollen konnten nicht gespeichert werden.', rescoreSaved: 'Neubewertungsregeln erfolgreich gespeichert!', rescoreSaveFailed: 'Neubewertungsregeln konnten nicht gespeichert werden.', guidanceSaved: 'Analysehinweise erfolgreich gespeichert!', guidanceSaveFailed: 'Analysehinweise konnten nicht gespeichert werden.',
                    rescoreTitle: 'Konfiguration der CVSS-Neubewertungsregeln', rescoreDescription: 'Bearbeite das JSON direkt oder lade eine Datei hoch. Damit werden automatische Vektoränderungen bei Analysezuständen gesteuert. Lege für jede Version Beziehungen zwischen Basis-, modifizierten und erforderlichen Metriken in metric_rules fest. Einzelne und gebündelte Regelsynchronisierungen werten Übergangsaktionen anhand dieser Beziehungen aus.', uploadRescoreFile: 'Oder eine Neubewertungsdatei hochladen (JSON)', uploadRules: 'Regeln hochladen',
                    configTitle: 'Konfiguration', codeAnalysisGuidance: 'Hinweise für die Codeanalyse', guidanceDescription: 'Lege feste Prompt-Ergänzungen für automatische Scans und manuelle Analysen auf Schwachstellenkarten fest. Verwende einen Standardeintrag für alle Scan-Ziele und komponentenspezifische Einträge unter components. Komponentenschlüssel verwenden dieselben name-, group:name-, group/name- und purl::-Selektoren wie die Teamzuordnung.', uploadGuidanceFile: 'Oder eine Hinweisdatei hochladen (JSON)', uploadGuidance: 'Hinweise hochladen',
                    archivesTitle: 'Projektarchive', projectName: 'Projektname', vulnerableProject: 'Vulnerable Project', exporting: 'Wird exportiert…', exportArchive: 'Archiv exportieren', download: 'Herunterladen', importing: 'Vorschau wird erstellt…', uploadPreview: 'Vorschau hochladen', createMissing: 'Fehlende erstellen', updateExisting: 'Vorhandene aktualisieren', includesEvidence: 'Enthält {records} Nachweise und {versions} Versionen unterstützender Dateien.', version: 'Version', target: 'Ziel', findings: 'Befunde', assessments: 'Bewertungen', empty: '(leer)', exists: 'Vorhanden', missing: 'Fehlt', archiveApplied: '{created} erstellt, {updated} aktualisiert, {restored} Bewertungen wiederhergestellt.', supportingEvidence: 'Unterstützende Nachweise: {count} Einträge hinzugefügt; Verlauf und Dateien bleiben erhalten.', unmatchedEvidence: '{count} Nachweisziele konnten nicht zugeordnet werden. Ihre Quellidentitäten bleiben zur Prüfung erhalten.', storedArchives: 'Gespeicherte Archive', noStoredArchives: 'Keine gespeicherten Archive gefunden.', project: 'Projekt', created: 'Erstellt', versions: 'Versionen', size: 'Grösse', kilobytes: 'KB', projectNameRequired: 'Ein Projektname ist erforderlich.', archiveRequired: 'Wähle zuerst ein Projektarchiv aus.',
                },
            },
        },
        fr: {
            common: {
                retry: 'Réessayer', loading: 'Chargement…', search: 'Rechercher', save: 'Enregistrer',
                cancel: 'Annuler', close: 'Fermer', reset: 'Réinitialiser', refresh: 'Actualiser',
            },
            language: { label: 'Langue' },
            teamMapping: teamMappingMessages.fr,
            projectList: projectListMessages.fr,
            statistics: statisticsMessages.fr,
            nav: {
                allProjects: 'Tous les projets', codeAnalysis: 'Analyse du code', findings: 'Vulnérabilités', account: 'Compte',
                signedOut: 'Déconnecté', analystView: 'Vue analyste', analystRole: 'Analyste', reviewerRole: 'Évaluateur', returnReviewer: 'Revenir à la vue évaluateur',
                switchAnalyst: 'Passer à la vue analyste', openMenu: 'Ouvrir le menu de l’application et du compte',
                menuLabel: 'Menu de l’application et du compte', statistics: 'Statistiques', projectStatistics: 'Statistiques du projet',
                bulkChanges: 'Modifications groupées', bulkChangesTitle: 'Appliquer en bloc les modifications d’évaluation en aval',
                settings: 'Paramètres', about: 'À propos de mosa', signOut: 'Se déconnecter',
            },
            appearance: {
                title: 'Apparence', colourTheme: 'Thème de couleur', system: 'Système', light: 'Clair', dark: 'Sombre',
                backgroundImage: 'Image de fond', switchToDark: 'Passer au mode sombre', switchToLight: 'Passer au mode clair',
            },
            tokens: {
                title: 'Jetons d’accès', description: 'Autorisez un agent IA ou un script à lire les vulnérabilités et à rédiger des évaluations d’équipe en votre nom. Les brouillons restent en attente jusqu’à leur approbation par un évaluateur.', refresh: 'Actualiser', loading: 'Chargement des jetons d’accès…',
                disabled: 'Les jetons d’accès sont désactivés sur ce serveur. Un administrateur peut les activer avec', endpoint: 'Point de terminaison MCP', endpointHelp: 'Configurez votre client MCP avec cette URL et l’en-tête', tokenCreated: 'Jeton « {name} » créé', copyNow: 'Copiez-le maintenant. Il n’est pas stocké en clair et ne pourra plus être affiché.', copied: 'Copié', copy: 'Copier',
                success: 'Réussite', failure: 'Échec',
                newToken: 'Nouveau jeton', name: 'Nom', nameExample: 'ex. agent de triage sur mon ordinateur portable', nameHelp: 'Affiché à côté de votre nom pour chaque évaluation créée avec ce jeton.', expiresAfter: 'Expire après (jours)', expiryRange: '1 à {days}', allowWriting: 'Autoriser l’écriture : brouillons d’évaluation d’équipe et éléments de preuve du code', writeHelp: 'Sans cette option, le jeton ne peut que lire. Il ne peut pas approuver, modifier CVSS ou SSVC, ni changer les paramètres.', creating: 'Création…', create: 'Créer le jeton', yourTokens: 'Vos jetons', noTokens: 'Vous n’avez pas encore de jeton.', access: 'Accès', status: 'État', lastUsed: 'Dernière utilisation', expires: 'Expiration', actions: 'Actions', readAndDraft: 'Lecture et rédaction', readOnly: 'Lecture seule', active: 'Actif', revoked: 'Révoqué', expired: 'Expiré', revoking: 'Révocation…', revoke: 'Révoquer', revokeAria: 'Révoquer {name}', confirmRevoke: 'Révoquer « {name} » ? Les clients qui l’utilisent perdront immédiatement leur accès.', recentAll: 'Modifications récentes par jeton (tous les utilisateurs)', recentMine: 'Modifications récentes avec vos jetons', noAudit: 'Aucune modification n’a encore été effectuée avec un jeton.', when: 'Date', user: 'Utilisateur', token: 'Jeton', change: 'Modification', result: 'Résultat', never: 'Jamais', copyFailed: 'Échec de la copie. Sélectionnez le jeton et copiez-le manuellement.', loadFailed: 'Impossible de charger les jetons d’accès', createFailed: 'Impossible de créer le jeton', revokeFailed: 'Impossible de révoquer le jeton',
            },
            exportQueue: {
                deferredCount: '{count} en attente de synchronisation du projet',
                sourceActions: 'Actions sur la source', lastAttemptFailed: 'Échec de la dernière exportation',
                readOnlyNotice: 'Dependency-Track est en lecture seule. Les modifications des évaluations restent dans mosa.',
                title: 'Exporter vers Dependency-Track', manualMode: 'L’exportation manuelle est activée : les évaluations restent dans mosa jusqu’à leur exportation par un évaluateur.', disabledMode: 'Le serveur a désactivé l’exportation des évaluations vers Dependency-Track. Les modifications restent locales et en attente.', automaticMode: 'Les évaluations sont exportées automatiquement peu après leur enregistrement. Cette liste affiche les éléments en attente ou en échec.', refresh: 'Actualiser', discardFailing: 'Ignorer les échecs ({count})', exportDisabled: 'Exportation désactivée', exporting: 'Exportation…', exportAll: 'Tout exporter ({count})', loading: 'Chargement de la file d’exportation…', empty: 'Aucune évaluation en attente d’exportation.', vulnerability: 'Vulnérabilité', finding: 'Élément', change: 'Modification', by: 'Par', status: 'État', actions: 'Actions', projectDeleted: 'Projet supprimé dans Dependency-Track', unknownProjectDeleted: 'Projet inconnu, supprimé dans Dependency-Track', lastSeen: 'vu pour la dernière fois le {date}', unknown: 'inconnu', attempt: 'tentative', attempts: 'tentatives', waitingLessThanHour: 'en attente depuis moins d’une heure', waitingHours: 'en attente depuis {hours} h', waitingDays: 'en attente depuis {days} jours', stuck: 'Bloqué', failedRetry: 'Échec, nouvel essai prévu', waiting: 'En attente', failedAttempts: '{count} échecs. Consultez l’erreur ; ignorez l’exportation si elle ne peut pas aboutir.', projectGoneHint: 'Ce projet n’existe plus dans Dependency-Track. L’exportation ne peut pas aboutir ; ignorez-la.', hideText: 'Masquer le texte', showText: 'Afficher le texte', disabled: 'Désactivé', export: 'Exporter', discarding: 'Suppression…', discard: 'Ignorer', confirmDiscardSingle: 'Ignorer l’exportation de {finding} ? La modification ne sera pas envoyée à Dependency-Track. Si l’ancienne valeur est connue, l’évaluation dans mosa y sera rétablie ; la version ignorée restera dans l’historique.', confirmDiscardMultiple: 'Ignorer {count} exportations ? Les modifications ne seront pas envoyées à Dependency-Track. Si les anciennes valeurs sont connues, les évaluations dans mosa y seront rétablies ; les versions ignorées resteront dans l’historique.', discardedCount: '{count} ignorées.', couldNotDiscard: 'Impossible d’ignorer les exportations', exportedCount: '{count} exportées', droppedCount: '{count} ne sont plus dans Dependency-Track', failedCount: '{count} en échec', queueLoadFailed: 'Impossible de charger la file d’exportation', exportFailed: 'Échec de l’exportation', textLoading: 'Chargement…', textLoadFailed: 'Impossible de charger le texte.', notKnown: 'Inconnu', noDetails: '(Aucun détail)', projectNoLongerExists: 'Ce projet n’existe plus dans Dependency-Track. L’exportation ne peut pas aboutir ; ignorez-la.', sourceValue: 'Dernière valeur connue dans Dependency-Track', localValue: 'Valeur qui sera exportée',
            },
            login: {
                welcome: 'Vulnérabilités, preuves et décisions d’équipe réunies.',
                sessionExpired: 'Votre session mosa a expiré. Reconnectez-vous pour revenir à votre écran précédent.',
                signIn: 'Se connecter avec SSO', connected: 'Connecté à une instance Dependency-Track',
            },
            settings: {
                backDashboard: 'Retour au tableau de bord', title: 'Paramètres', sections: 'Sections des paramètres',
                teamMapping: 'Correspondance des équipes', teamGroups: 'Groupes d’équipes', userRoles: 'Rôles utilisateur',
                rescoreRules: 'Règles de réévaluation', config: 'Configuration', archives: 'Archives', export: 'Exportation',
                accessTokens: 'Jetons d’accès', runtime: 'Exécution',
                leaveMapping: 'Quitter la correspondance des équipes sans enregistrer ? Les modifications non enregistrées seront perdues.',
                panels: {
                    runtimeTitle: 'Exécution du serveur', runtimeDescription: 'Informations en direct sur Python, les pools de travailleurs, les tâches conservées et la pression du cache pour ce processus serveur.',
                    runtimeLoading: 'Chargement des informations d’exécution…', runtimeUnavailable: 'Impossible de charger les informations d’exécution du serveur.',
                    pythonRuntime: 'Exécution Python', gilFreeThreaded: 'Sans GIL · GIL désactivé', gilEnabledFallback: 'Solution de repli avec GIL activé', gilInactive: 'Exécution sans GIL inactive',
                    freeThreadedBuild: 'Version sans GIL', freeThreadingRequired: 'Exécution sans GIL requise', gilEnabled: 'GIL activé', yes: 'Oui', no: 'Non', unknown: 'Inconnu',
                    workerCapacity: 'Capacité des travailleurs', active: 'Actifs', queued: 'En attente', capacity: 'Capacité', workers: 'Travailleurs', peak: 'Pic', failed: 'Échecs', rejected: 'Rejetés',
                    retainedTasks: 'Tâches groupées conservées', processCache: 'Cache du processus', memoryEntries: 'Entrées mémoire', watchedVersions: 'Versions surveillées', namedQueries: 'Requêtes nommées', dirtyErrors: 'Modifications / erreurs',
                    executorQueries: 'Requêtes de recherche', executorBuilds: 'Création des instantanés', executorPostprocess: 'Post-traitement des instantanés', executorDetails: 'Chargement des détails',
                    groupsTitle: 'Configuration des groupes d’équipes', groupsDescription: 'Créez des groupes de rapport à partir des équipes canoniques de la correspondance des équipes. Un groupe peut porter le même nom qu’une équipe : le groupe {group} peut par exemple contenir les équipes {team} et {thirdParty}. Les groupes imbriqués sont développés pour les statistiques ; chaque vulnérabilité n’est comptée qu’une fois par groupe.',
                    groupName: 'Nom du groupe', directTeams: 'Équipes directes', multiSelectHelp: 'Utilisez Ctrl/⌘ pour sélectionner plusieurs équipes.', nestedGroups: 'Groupes imbriqués', nestedGroupsHelp: 'Un groupe peut contenir d’autres groupes.', removeTeamGroup: 'Supprimer le groupe d’équipes', addTeamGroup: 'Ajouter un groupe d’équipes', rawJsonEditor: 'Éditeur JSON brut', groupsJsonHelp: 'Utilisez des tableaux teams et groups distincts pour différencier une équipe d’un groupe imbriqué portant le même nom.',
                    workersCount: 'Travailleurs {count}', peakCount: 'Pic {count}', failedCount: 'Échecs {count}', rejectedCount: 'Rejetés {count}',
                    archiveExportFailed: 'Échec de l’exportation de l’archive du projet.', archivePreviewFailed: 'Échec de l’aperçu de l’archive du projet.', archiveImportFailed: 'Échec de l’importation de l’archive du projet.', import: 'Importation', exportHeading: 'Exportation', saving: 'Enregistrement…', saveChanges: 'Enregistrer les modifications', userRolesTitle: 'Configuration des rôles utilisateur', editor: 'Éditeur', jsonUploadHelp: 'Modifiez directement le JSON ci-dessous ou importez un fichier. Rôles autorisés :', uploadRolesFile: 'Ou importer un fichier de rôles (JSON)', uploading: 'Importation…', uploadRoles: 'Importer les rôles', rolesSaved: 'Rôles enregistrés.', invalidJson: 'Format JSON invalide.', teamGroupsJsonObject: 'Le JSON des groupes d’équipes doit être un objet.', rolesJsonObject: 'Le JSON des rôles doit être un objet.', rescoreJsonObject: 'Le JSON des règles de réévaluation doit être un objet.', guidanceJsonObject: 'Le JSON des consignes d’analyse doit être un objet.', teamGroupsSaved: 'Groupes d’équipes enregistrés.', teamGroupsSaveFailed: 'Impossible d’enregistrer les groupes d’équipes.', rolesSaveFailed: 'Impossible d’enregistrer les rôles.', rescoreSaved: 'Règles de réévaluation enregistrées.', rescoreSaveFailed: 'Impossible d’enregistrer les règles de réévaluation.', guidanceSaved: 'Consignes d’analyse enregistrées.', guidanceSaveFailed: 'Impossible d’enregistrer les consignes d’analyse.',
                    rescoreTitle: 'Configuration des règles de réévaluation CVSS', rescoreDescription: 'Modifiez directement le JSON ci-dessous ou importez un fichier. Ces règles contrôlent les changements automatiques de vecteur déclenchés par les états d’analyse. Définissez pour chaque version les relations entre les métriques de base, modifiées et requises dans metric_rules ; les actions de transition les utilisent pour les synchronisations individuelles et groupées.', uploadRescoreFile: 'Ou importer un fichier de règles (JSON)', uploadRules: 'Importer les règles',
                    configTitle: 'Configuration', codeAnalysisGuidance: 'Consignes d’analyse du code', guidanceDescription: 'Configurez des ajouts statiques aux prompts pour les analyses automatiques et manuelles des vulnérabilités. Utilisez une entrée par défaut pour toutes les cibles et des entrées propres aux composants sous components. Les clés des composants utilisent les mêmes sélecteurs name, group:name, group/name et purl:: que la correspondance des équipes.', uploadGuidanceFile: 'Ou importer un fichier de consignes (JSON)', uploadGuidance: 'Importer les consignes',
                    archivesTitle: 'Archives de projet', projectName: 'Nom du projet', vulnerableProject: 'Projet vulnérable', exporting: 'Exportation…', exportArchive: 'Exporter l’archive', download: 'Télécharger', importing: 'Création de l’aperçu…', uploadPreview: 'Importer l’aperçu', createMissing: 'Créer les éléments manquants', updateExisting: 'Mettre à jour les éléments existants', includesEvidence: 'Contient {records} éléments de preuve et {versions} versions de fichiers associés.', version: 'Version', target: 'Cible', findings: 'Vulnérabilités', assessments: 'Évaluations', empty: '(vide)', exists: 'Existe', missing: 'Manquant', archiveApplied: '{created} créés, {updated} mis à jour, {restored} évaluations restaurées.', supportingEvidence: 'Éléments de preuve associés : {count} ajoutés ; historique et fichiers conservés.', unmatchedEvidence: '{count} cibles de preuve n’ont pas pu être mises en correspondance. Leurs identités sources sont conservées pour examen.', storedArchives: 'Archives stockées', noStoredArchives: 'Aucune archive stockée.', project: 'Projet', created: 'Créée le', versions: 'Versions', size: 'Taille', kilobytes: 'Ko', projectNameRequired: 'Le nom du projet est obligatoire.', archiveRequired: 'Choisissez d’abord une archive de projet.',
                },
            },
        },
        es: {
            common: {
                retry: 'Reintentar', loading: 'Cargando…', search: 'Buscar', save: 'Guardar',
                cancel: 'Cancelar', close: 'Cerrar', reset: 'Restablecer', refresh: 'Actualizar',
            },
            language: { label: 'Idioma' },
            teamMapping: teamMappingMessages.es,
            projectList: projectListMessages.es,
            statistics: statisticsMessages.es,
            nav: {
                allProjects: 'Todos los proyectos', codeAnalysis: 'Análisis de código', findings: 'Hallazgos', account: 'Cuenta',
                signedOut: 'Sesión cerrada', analystView: 'Vista de analista', analystRole: 'Analista', reviewerRole: 'Revisor', returnReviewer: 'Volver a la vista de revisor',
                switchAnalyst: 'Cambiar a la vista de analista', openMenu: 'Abrir menú de aplicación y cuenta',
                menuLabel: 'Menú de aplicación y cuenta', statistics: 'Estadísticas', projectStatistics: 'Estadísticas del proyecto',
                bulkChanges: 'Cambios en bloque', bulkChangesTitle: 'Aplicar en bloque los cambios posteriores de evaluación',
                settings: 'Configuración', about: 'Acerca de mosa', signOut: 'Cerrar sesión',
            },
            appearance: {
                title: 'Apariencia', colourTheme: 'Tema de color', system: 'Sistema', light: 'Claro', dark: 'Oscuro',
                backgroundImage: 'Imagen de fondo', switchToDark: 'Cambiar al modo oscuro', switchToLight: 'Cambiar al modo claro',
            },
            tokens: {
                title: 'Tokens de acceso', description: 'Permite que un agente de IA o un script lea vulnerabilidades y redacte evaluaciones de equipo en tu nombre. Los borradores quedan pendientes hasta que los apruebe un revisor.', refresh: 'Actualizar', loading: 'Cargando tokens de acceso…',
                disabled: 'Los tokens de acceso están desactivados en este servidor. Un administrador puede activarlos con', endpoint: 'Punto de conexión MCP', endpointHelp: 'Configura tu cliente MCP con esta URL y la cabecera', tokenCreated: 'Token «{name}» creado', copyNow: 'Cópialo ahora. No se guarda en formato legible y no se podrá volver a mostrar.', copied: 'Copiado', copy: 'Copiar',
                success: 'Correcto', failure: 'Error',
                newToken: 'Nuevo token', name: 'Nombre', nameExample: 'p. ej., agente de triaje en mi portátil', nameHelp: 'Se muestra junto a tu nombre en cada evaluación creada con este token.', expiresAfter: 'Caduca después de (días)', expiryRange: 'De 1 a {days}', allowWriting: 'Permitir escritura: borradores de evaluación de equipo y evidencias de código', writeHelp: 'Sin esta opción el token solo puede leer. Nunca podrá aprobar, cambiar CVSS o SSVC ni editar la configuración.', creating: 'Creando…', create: 'Crear token', yourTokens: 'Tus tokens', noTokens: 'Aún no tienes tokens.', access: 'Acceso', status: 'Estado', lastUsed: 'Último uso', expires: 'Caduca', actions: 'Acciones', readAndDraft: 'Leer y redactar', readOnly: 'Solo lectura', active: 'Activo', revoked: 'Revocado', expired: 'Caducado', revoking: 'Revocando…', revoke: 'Revocar', revokeAria: 'Revocar {name}', confirmRevoke: '¿Revocar «{name}»? Los clientes que lo usen perderán el acceso inmediatamente.', recentAll: 'Cambios recientes con tokens (todos los usuarios)', recentMine: 'Cambios recientes con tus tokens', noAudit: 'Aún no se han realizado cambios con un token.', when: 'Fecha', user: 'Usuario', token: 'Token', change: 'Cambio', result: 'Resultado', never: 'Nunca', copyFailed: 'No se pudo copiar. Selecciona el token y cópialo manualmente.', loadFailed: 'No se pudieron cargar los tokens de acceso', createFailed: 'No se pudo crear el token', revokeFailed: 'No se pudo revocar el token',
            },
            exportQueue: {
                deferredCount: '{count} en espera de sincronización del proyecto',
                sourceActions: 'Acciones de la fuente', lastAttemptFailed: 'La última exportación falló',
                readOnlyNotice: 'Dependency-Track es de solo lectura. Los cambios en las evaluaciones se guardan en mosa.',
                title: 'Exportar a Dependency-Track', manualMode: 'La exportación manual está activa: las evaluaciones permanecen en mosa hasta que un revisor las exporta aquí.', disabledMode: 'El servidor ha desactivado la exportación de evaluaciones a Dependency-Track. Los cambios permanecen en local y en cola.', automaticMode: 'Las evaluaciones se exportan automáticamente poco después de guardarlas. Aquí aparecen las que siguen pendientes o han fallado.', refresh: 'Actualizar', discardFailing: 'Descartar fallidas ({count})', exportDisabled: 'Exportación desactivada', exporting: 'Exportando…', exportAll: 'Exportar todo ({count})', loading: 'Cargando la cola de exportación…', empty: 'No hay evaluaciones pendientes de exportación.', vulnerability: 'Vulnerabilidad', finding: 'Hallazgo', change: 'Cambio', by: 'Por', status: 'Estado', actions: 'Acciones', projectDeleted: 'Proyecto eliminado en Dependency-Track', unknownProjectDeleted: 'Proyecto desconocido, eliminado en Dependency-Track', lastSeen: 'última vez visto: {date}', unknown: 'desconocido', attempt: 'intento', attempts: 'intentos', waitingLessThanHour: 'en espera desde hace menos de una hora', waitingHours: 'en espera desde hace {hours} h', waitingDays: 'en espera desde hace {days} días', stuck: 'Atascada', failedRetry: 'Fallida; se volverá a intentar', waiting: 'En espera', failedAttempts: 'Ha fallado {count} veces. Comprueba el error; descarta la exportación si no puede completarse.', projectGoneHint: 'El proyecto ya no existe en Dependency-Track. La exportación no puede completarse; descártala.', hideText: 'Ocultar texto', showText: 'Mostrar texto', disabled: 'Desactivada', export: 'Exportar', discarding: 'Descartando…', discard: 'Descartar', confirmDiscardSingle: '¿Descartar la exportación de {finding}? El cambio no se enviará a Dependency-Track. Si se conoce el valor anterior, mosa restaurará esa evaluación; la versión descartada permanecerá en el historial.', confirmDiscardMultiple: '¿Descartar {count} exportaciones? Los cambios no se enviarán a Dependency-Track. Si se conocen los valores anteriores, mosa restaurará esas evaluaciones; las versiones descartadas permanecerán en el historial.', discardedCount: '{count} descartadas.', couldNotDiscard: 'No se pudieron descartar las exportaciones', exportedCount: '{count} exportadas', droppedCount: '{count} ya no están en Dependency-Track', failedCount: '{count} fallidas', queueLoadFailed: 'No se pudo cargar la cola de exportación', exportFailed: 'La exportación ha fallado', textLoading: 'Cargando…', textLoadFailed: 'No se pudo cargar el texto.', notKnown: 'Desconocido', noDetails: '(Sin detalles)', projectNoLongerExists: 'El proyecto ya no existe en Dependency-Track. La exportación no puede completarse; descártala.', sourceValue: 'Último valor conocido en Dependency-Track', localValue: 'Se exportará',
            },
            login: {
                welcome: 'Hallazgos, evidencias y decisiones de equipo, en un mismo lugar.',
                sessionExpired: 'Tu sesión de mosa ha caducado. Inicia sesión de nuevo para volver a la pantalla anterior.',
                signIn: 'Iniciar sesión con SSO', connected: 'Conectado a una instancia de Dependency-Track',
            },
            settings: {
                backDashboard: 'Volver al panel', title: 'Configuración', sections: 'Secciones de configuración',
                teamMapping: 'Asignación de equipos', teamGroups: 'Grupos de equipos', userRoles: 'Roles de usuario',
                rescoreRules: 'Reglas de reevaluación', config: 'Configuración', archives: 'Archivos', export: 'Exportación',
                accessTokens: 'Tokens de acceso', runtime: 'Ejecución',
                leaveMapping: '¿Salir de la asignación de equipos sin guardar? Se perderán los cambios sin guardar.',
                panels: {
                    runtimeTitle: 'Ejecución del backend', runtimeDescription: 'Información en tiempo real de Python, los grupos de trabajadores, las tareas conservadas y la presión de la caché de este proceso.',
                    runtimeLoading: 'Cargando información de ejecución…', runtimeUnavailable: 'No se pudo cargar la información de ejecución del backend.',
                    pythonRuntime: 'Ejecución de Python', gilFreeThreaded: 'Sin GIL · GIL desactivado', gilEnabledFallback: 'Alternativa con GIL activado', gilInactive: 'Ejecución sin GIL inactiva',
                    freeThreadedBuild: 'Compilación sin GIL', freeThreadingRequired: 'Se requiere ejecución sin GIL', gilEnabled: 'GIL activado', yes: 'Sí', no: 'No', unknown: 'Desconocido',
                    workerCapacity: 'Capacidad de trabajadores', active: 'Activos', queued: 'En cola', capacity: 'Capacidad', workers: 'Trabajadores', peak: 'Máximo', failed: 'Fallidos', rejected: 'Rechazados',
                    retainedTasks: 'Tareas agrupadas conservadas', processCache: 'Caché del proceso', memoryEntries: 'Entradas de memoria', watchedVersions: 'Versiones observadas', namedQueries: 'Consultas con nombre', dirtyErrors: 'Pendientes / errores',
                    executorQueries: 'Consultas de búsqueda', executorBuilds: 'Creación de instantáneas', executorPostprocess: 'Posprocesamiento de instantáneas', executorDetails: 'Carga de detalles',
                    groupsTitle: 'Configuración de grupos de equipos', groupsDescription: 'Crea grupos de informes a partir de los equipos canónicos de la asignación de equipos. Un grupo puede compartir el nombre de un equipo: por ejemplo, el grupo {group} puede contener los equipos {team} y {thirdParty}. Los grupos anidados se expanden para las estadísticas y cada vulnerabilidad se cuenta una sola vez por grupo.',
                    groupName: 'Nombre del grupo', directTeams: 'Equipos directos', multiSelectHelp: 'Usa Ctrl/⌘ para seleccionar varios equipos.', nestedGroups: 'Grupos anidados', nestedGroupsHelp: 'Los grupos pueden contener otros grupos.', removeTeamGroup: 'Eliminar grupo de equipos', addTeamGroup: 'Añadir grupo de equipos', rawJsonEditor: 'Editor JSON sin procesar', groupsJsonHelp: 'Usa listas teams y groups explícitas para distinguir un equipo de un grupo anidado con el mismo nombre.',
                    workersCount: 'Trabajadores {count}', peakCount: 'Máximo {count}', failedCount: 'Fallidos {count}', rejectedCount: 'Rechazados {count}',
                    archiveExportFailed: 'Error al exportar el archivo del proyecto.', archivePreviewFailed: 'Error al preparar la vista previa del archivo del proyecto.', archiveImportFailed: 'Error al importar el archivo del proyecto.', import: 'Importación', exportHeading: 'Exportación', saving: 'Guardando…', saveChanges: 'Guardar cambios', userRolesTitle: 'Configuración de roles de usuario', editor: 'Editor', jsonUploadHelp: 'Edita el JSON directamente o sube un archivo. Roles permitidos:', uploadRolesFile: 'O subir archivo de roles (JSON)', uploading: 'Subiendo…', uploadRoles: 'Subir roles', rolesSaved: 'Roles guardados correctamente.', invalidJson: 'Formato JSON no válido.', teamGroupsJsonObject: 'El JSON de grupos de equipos debe ser un objeto.', rolesJsonObject: 'El JSON de roles debe ser un objeto.', rescoreJsonObject: 'El JSON de reglas de reevaluación debe ser un objeto.', guidanceJsonObject: 'El JSON de directrices de análisis debe ser un objeto.', teamGroupsSaved: 'Grupos de equipos guardados correctamente.', teamGroupsSaveFailed: 'No se pudieron guardar los grupos de equipos.', rolesSaveFailed: 'No se pudieron guardar los roles.', rescoreSaved: 'Reglas de reevaluación guardadas correctamente.', rescoreSaveFailed: 'No se pudieron guardar las reglas de reevaluación.', guidanceSaved: 'Directrices de análisis guardadas correctamente.', guidanceSaveFailed: 'No se pudieron guardar las directrices de análisis.',
                    rescoreTitle: 'Configuración de reglas de reevaluación CVSS', rescoreDescription: 'Edita el JSON directamente o sube un archivo. Esto controla los cambios automáticos del vector cuando se activan estados de análisis. Define para cada versión las relaciones entre métricas base, modificadas y requeridas en metric_rules; las sincronizaciones individuales y en bloque evalúan las acciones de transición mediante esas relaciones.', uploadRescoreFile: 'O subir archivo de reglas de reevaluación (JSON)', uploadRules: 'Subir reglas',
                    configTitle: 'Configuración', codeAnalysisGuidance: 'Directrices para el análisis de código', guidanceDescription: 'Configura instrucciones estáticas adicionales para los análisis automáticos y manuales de vulnerabilidades. Usa una entrada predeterminada para todos los objetivos y entradas específicas por componente en components. Las claves de componente usan los mismos selectores name, group:name, group/name y purl:: que la asignación de equipos.', uploadGuidanceFile: 'O subir archivo de directrices (JSON)', uploadGuidance: 'Subir directrices',
                    archivesTitle: 'Archivos de proyecto', projectName: 'Nombre del proyecto', vulnerableProject: 'Proyecto vulnerable', exporting: 'Exportando…', exportArchive: 'Exportar archivo', download: 'Descargar', importing: 'Preparando vista previa…', uploadPreview: 'Subir vista previa', createMissing: 'Crear los que faltan', updateExisting: 'Actualizar existentes', includesEvidence: 'Incluye {records} evidencias y {versions} versiones de archivos de apoyo.', version: 'Versión', target: 'Destino', findings: 'Hallazgos', assessments: 'Evaluaciones', empty: '(vacío)', exists: 'Existe', missing: 'No existe', archiveApplied: 'Creados: {created}; actualizados: {updated}; evaluaciones restauradas: {restored}.', supportingEvidence: 'Evidencias de apoyo: {count} añadidas; se conservan el historial y los archivos.', unmatchedEvidence: 'No se pudieron asociar {count} destinos de evidencia. Se conservaron sus identidades de origen para su revisión.', storedArchives: 'Archivos guardados', noStoredArchives: 'No se encontraron archivos guardados.', project: 'Proyecto', created: 'Creado', versions: 'Versiones', size: 'Tamaño', kilobytes: 'KB', projectNameRequired: 'El nombre del proyecto es obligatorio.', archiveRequired: 'Selecciona primero un archivo de proyecto.',
                },
            },
        },
    },
})

export const setLocale = (locale: SupportedLocale) => {
    i18n.global.locale.value = locale
    if (typeof document !== 'undefined') document.documentElement.lang = locale
    try {
        localStorage.setItem(storageKey, locale)
    } catch {
        // The current page still uses the selected language without storage.
    }
}

if (typeof document !== 'undefined') document.documentElement.lang = i18n.global.locale.value
