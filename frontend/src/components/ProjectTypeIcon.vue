<script setup lang="ts">
// The type of a project as an icon with a tint, beside the project's label:
// a direct project (mosa holds it, from uploaded SBOMs) or a managed one
// (another system holds it). Two projects may share a label; the type tells
// them apart (lib/projectNames.ts). The meaning is also in the icon's shape
// and in its text for screen readers, not in the colour alone.
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { Network, Upload } from '@lucide/vue'
import type { ProjectType } from '../lib/projectNames'

const props = withDefaults(defineProps<{
    type: ProjectType
    /** The system that holds a managed project, for the text. */
    system?: string | null
    size?: number
}>(), { system: null, size: 14 })

const { t } = useI18n()
const text = computed(() => {
    if (props.type === 'direct') return t('directProjects.typeDirect')
    return props.system
        ? t('directProjects.typeManaged', { system: props.system })
        : t('directProjects.typeManagedPlain')
})
</script>

<template>
    <span
        class="project-type inline-flex shrink-0 items-center justify-center rounded-md p-1"
        :class="type === 'direct' ? 'project-type-direct' : 'project-type-managed'"
        :data-project-type="type"
        data-testid="project-type"
        :title="text"
    >
        <Upload v-if="type === 'direct'" :size="size" aria-hidden="true" />
        <Network v-else :size="size" aria-hidden="true" />
        <span class="sr-only">{{ text }}</span>
    </span>
</template>

<style>
.project-type-direct { color: rgb(45 212 191); background: rgb(45 212 191 / 0.12); }
.project-type-managed { color: rgb(129 140 248); background: rgb(129 140 248 / 0.12); }
:root[data-theme="light"] .project-type-direct { color: rgb(15 118 110); background: rgb(15 118 110 / 0.1); }
:root[data-theme="light"] .project-type-managed { color: rgb(67 56 202); background: rgb(67 56 202 / 0.1); }
</style>
