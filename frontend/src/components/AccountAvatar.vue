<script setup lang="ts">
import { computed } from 'vue'
const props = defineProps<{ subject: string; picture?: string | null }>()
const initials = computed(() => {
    const words = props.subject.split(/[@.\s_-]+/).filter(Boolean)
    return (words.length > 1 ? words[0]!.charAt(0) + words[1]!.charAt(0) : props.subject.slice(0, 2)).toUpperCase()
})
</script>
<template>
    <span aria-hidden="true" class="inline-grid shrink-0 place-items-center overflow-hidden rounded-full bg-[var(--mosa-action)]/15 font-semibold text-[var(--mosa-action)]">
        <img v-if="picture" :src="'data:image/png;base64,' + picture" alt="" class="h-full w-full object-cover" />
        <span v-else>{{ initials }}</span>
    </span>
</template>
