<script setup lang="ts">
/** The feed a statement, link or mitigation comes from, as its name in a small label. */
defineProps<{ feed: string }>()
</script>

<template>
    <span
        class="inline-flex items-center rounded border border-white/15 px-1 align-[1px] text-[10px] font-semibold uppercase tracking-wide text-gray-300"
        :data-feed="feed"
    >{{ feed }}</span>
</template>
