<script setup lang="ts">
withDefaults(defineProps<{ label: string; topOffset?: number }>(), { topOffset: 0 })
</script>

<template>
    <aside :aria-label="label" class="mosa-filter-rail mosa-surface-shadow min-h-0 self-start rounded-2xl"
        :style="{ width: 'var(--project-sidebar-width)', marginTop: topOffset + 'px', height: `calc(100% - ${topOffset}px - 1.5rem)` }">
        <div class="h-full min-h-0 overflow-hidden rounded-2xl"><slot /></div>
    </aside>
</template>
