import { computed, ref, watch, type Ref } from 'vue'
import { previewGroupRepair } from './api'

interface RepairStage { id: string; label: string }

/** Only the visible reviewer controls need a repair preview. */
export function useAssessmentRepair(
    taskId: Ref<string | null>,
    groupId: () => string,
    enabled: Ref<boolean>,
    revision: Ref<number>,
) {
    const repairStages = ref<RepairStage[]>([])
    const showRepairModal = ref(false)
    const repairTitle = computed(() => repairStages.value.length
        ? `Repair Assessments for this vulnerability: ${repairStages.value.map(stage => stage.label).join(', ')}`
        : '')

    watch([taskId, groupId, enabled], () => { showRepairModal.value = false })
    watch([taskId, groupId, enabled, showRepairModal, revision], async (
        [task, group, visible, inModal], _, onCleanup,
    ) => {
        repairStages.value = []
        if (!visible || !task || !group || inModal) return

        let current = true
        onCleanup(() => { current = false })
        try {
            const preview = await previewGroupRepair(task, group)
            if (!current) return
            const item = preview.items.find(entry => entry.group_id === group)
            if (!item?.repairable || !Array.isArray(item.repairs)) return
            const topics = new Map(preview.topics?.map(topic => [topic.id, topic.label]))
            repairStages.value = item.repairs.map((repair: RepairStage) => ({
                id: String(repair.id),
                label: topics.get(repair.id) || String(repair.label || repair.id),
            }))
        } catch {
            // The full bulk workflow remains available if this optional preview fails.
        }
    }, { immediate: true })

    return { repairStages, repairTitle, showRepairModal }
}
