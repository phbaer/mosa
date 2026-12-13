import { computed, ref, shallowRef, type Ref } from 'vue'
import type { CodeEvidence } from './api'
import type { Instance } from '../types'

// A deselection at the latest revision supersedes all earlier uses for that
// finding and team. Other findings may still use the same evidence.
export function savedSelections(records: CodeEvidence[], visible: Set<string | undefined>) {
    const latest = new Map<string, { revision: number, team: string, ids: Set<string> }>()
    for (const record of records) {
        for (const application of record.applications || []) {
            const { team, finding_uuid, assessment_revision: revision } = application
            if (!team || !visible.has(finding_uuid) || revision == null) continue
            const key = JSON.stringify([team, finding_uuid])
            let selection = latest.get(key)
            if (!selection || revision > selection.revision) {
                selection = { revision, team, ids: new Set() }
                latest.set(key, selection)
            }
            if (revision === selection.revision && application.selected !== false) {
                selection.ids.add(record.evidence_id)
            }
        }
    }
    const teams = new Map<string, Set<string>>()
    for (const { team, ids } of latest.values()) {
        const selected = teams.get(team) ?? new Set<string>()
        for (const id of ids) selected.add(id)
        teams.set(team, selected)
    }
    return teams
}

export function useEvidenceSelections(selectedTeam: Ref<string>, instances: Ref<Instance[]>) {
    const records = shallowRef<CodeEvidence[]>([])
    const codeEvidenceTitles = ref<Record<string, string>>({})
    const saved = computed(() => savedSelections(records.value,
        new Set(instances.value.map(instance => instance.finding_uuid))))
    const edits = ref(new Map<string, string[]>())
    const team = computed(() => selectedTeam.value || 'General')
    const codeEvidenceIds = computed({
        get: () => edits.value.get(team.value) ?? [...(saved.value.get(team.value) ?? [])],
        set: (ids: string[]) => { edits.value.set(team.value, ids) },
    })
    const evidenceChanges = computed(() => Object.fromEntries(edits.value))

    function loadEvidenceSelections(items: CodeEvidence[]) {
        records.value = items
        for (const item of items) codeEvidenceTitles.value[item.evidence_id] = item.title
    }

    function resetEvidence() {
        records.value = []
        codeEvidenceTitles.value = {}
        edits.value.clear()
    }

    return {
        codeEvidenceIds, codeEvidenceTitles, evidenceChanges, loadEvidenceSelections,
        resetEvidence, discardEvidenceEdits: () => edits.value.clear(),
    }
}
