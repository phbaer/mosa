<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import { sourceWritesDisabled } from '../lib/sourceWritePolicy'

const { t } = useI18n()
</script>

<template>
    <p v-if="sourceWritesDisabled" role="status" data-testid="source-read-only"
       class="shrink-0 border-b border-amber-400/30 bg-amber-500/10 px-4 py-1.5 text-sm text-amber-200">
        <strong>{{ t('exportQueue.exportDisabled') }}.</strong> {{ t('exportQueue.readOnlyNotice') }}
    </p>
</template>
