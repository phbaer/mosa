<script setup lang="ts">
// Stands in for data of a direct project that is not on screen: it is still
// loading, or loading failed. A loaded but empty result is neither; the place
// that shows the data says "nothing here" in its own words.
import { useI18n } from 'vue-i18n'
import type { LoadState } from '../lib/useLatestLoad'

defineProps<{ state: LoadState }>()
defineEmits<{ retry: [] }>()
const { t } = useI18n()
</script>

<template>
    <p v-if="state === 'failed'" role="alert" class="text-sm text-red-300" data-testid="direct-load-failed">
        {{ t('directProjects.loadFailed') }}
        <button type="button" class="ml-2 font-semibold underline underline-offset-2 hover:text-red-200" @click="$emit('retry')">
            {{ t('directProjects.retry') }}
        </button>
    </p>
    <p v-else role="status" class="text-sm text-gray-400" data-testid="direct-load-pending">{{ t('directProjects.loading') }}</p>
</template>
