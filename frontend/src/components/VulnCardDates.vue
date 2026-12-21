<script setup lang="ts">
import { computed } from 'vue'
import { CalendarDays, Box } from '@lucide/vue'

const props = defineProps<{
  publishedOnMs: number | null
  attributedOnMs?: number | null
  compact?: boolean
}>()

const findingDates = computed(() => {
  const entries = [
    { kind: 'publication', label: 'Published', timestamp: props.publishedOnMs },
    { kind: 'attribution', label: 'Discovered', timestamp: props.attributedOnMs },
  ]
  const now = new Date()
  return entries.flatMap(({ kind, label, timestamp }) => {
    const when = new Date(timestamp ?? Number.NaN)
    const known = timestamp != null && Number.isFinite(timestamp) && timestamp > 0 && Number.isFinite(when.getTime())
    // The published date always has its place in the card, even when it is unknown.
    if (!known) return kind === 'publication' ? [{ kind, label, date: '', age: 'unknown' }] : []
    const date = when.toISOString().slice(0, 10)
    const days = Math.floor(now.getTime() / 86_400_000) - Math.floor(timestamp / 86_400_000)
    const months = (now.getUTCFullYear() - when.getUTCFullYear()) * 12
      + now.getUTCMonth() - when.getUTCMonth() - Number(now.getUTCDate() < when.getUTCDate())
    const age = months >= 12 ? `${Math.floor(months / 12)}y`
      : months > 0 ? `${months}mo`
        : days > 0 ? `${days}d` : days === 0 ? 'today' : date
    return [{ kind, label, date, age }]
  })
})
</script>

<template>
  <span data-testid="vulnerability-dates" class="tabular-nums" :class="compact ? 'inline-flex flex-wrap gap-x-2' : 'flex flex-col items-start gap-0.5'">
    <time
      v-for="entry in findingDates"
      :key="entry.kind"
      :datetime="entry.date || undefined"
      :aria-label="`${entry.label} ${entry.age}`"
      :title="entry.date ? `${entry.label} ${entry.date}` : `${entry.label} date not known`"
      class="inline-flex items-center gap-2 whitespace-nowrap"
    >
      <!-- The label group has a fixed width, so the values line up across the published and discovered rows. -->
      <span class="inline-flex w-[5.5rem] shrink-0 items-center gap-1">
        <CalendarDays v-if="entry.kind === 'publication'" :size="14" class="text-gray-400" aria-hidden="true" />
        <Box v-else :size="14" class="text-gray-400" aria-hidden="true" />
        <span class="text-gray-400">{{ entry.label }}</span>
      </span>
      <span>{{ entry.age }}</span>
    </time>
  </span>
</template>
