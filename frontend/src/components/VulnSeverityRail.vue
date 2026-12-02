<script setup lang="ts">
import { severityTextColour } from '../lib/vulnCardSeverity'

defineProps<{ severity: string; rescored: boolean }>()
</script>

<template>
    <span
        data-testid="current-severity-rail"
        class="vuln-severity-rail"
        :class="severityTextColour(severity)"
        role="img"
        :aria-label="`Current severity: ${severity.toLowerCase()} (${rescored ? 'saved rescore' : 'original'})`"
        :title="`Current severity: ${severity.toLowerCase()} (${rescored ? 'saved rescore' : 'original'})`"
    ><span aria-hidden="true">{{ severity }}</span></span>
</template>

<style scoped>
.vuln-severity-rail {
    position: absolute;
    inset: 0 auto 0 0;
    width: 36px;
    display: flex;
    align-items: center;
    justify-content: center;
    border-start-start-radius: calc(var(--mosa-surface-radius) - 1px);
    border-end-start-radius: calc(var(--mosa-surface-radius) - 1px);
    background: linear-gradient(
        90deg,
        color-mix(in srgb, currentColor 18%, transparent) 0%,
        color-mix(in srgb, currentColor 14%, transparent) 58%,
        transparent 100%
    );
}
.vuln-severity-rail > span {
    position: relative;
    left: -2px;
    writing-mode: vertical-rl;
    transform: rotate(180deg);
    font-size: var(--text-micro);
    font-weight: 700;
    letter-spacing: 1px;
}
</style>
