<script setup lang="ts">
// Shown for a rare case: a Dependency-Track project whose name is the full
// name of a direct project (`direct:<name>`). The project list marks both
// entries (`mosaNameConflict`). The projects can still be read; this says why
// a link by name may lead to the other one.
import { AlertTriangle } from '@lucide/vue'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()
</script>

<template>
    <p class="flex items-start gap-1.5 text-xs text-amber-200" role="note" data-testid="project-name-conflict">
        <AlertTriangle :size="14" class="mt-0.5 shrink-0" aria-hidden="true" />
        <span>
            <strong class="rounded border border-amber-400/40 bg-amber-500/10 px-1.5 py-0.5 font-semibold">{{ t('projectList.nameConflict') }}</strong>
            {{ t('projectList.nameConflictHelp') }}
        </span>
    </p>
</template>
