<script setup lang="ts">
import type { Component } from 'vue'
import MosaDialogHeading from './MosaDialogHeading.vue'

withDefaults(defineProps<{
    title: string
    step?: string
    icon: Component
    titleId: string
    titleTestId?: string
    subtitle?: string
    tone?: 'river' | 'pond' | 'ripples' | 'tributaries' | 'downstream'
}>(), {
    tone: 'river',
})
</script>

<template>
    <header class="mosa-dialog-header" :class="`mosa-dialog-header--${tone}`">
        <MosaDialogHeading :title="title" :icon="icon" :step="step" :title-id="titleId" :title-test-id="titleTestId" :subtitle="subtitle" />
        <div class="mosa-dialog-header__actions">
            <slot name="actions" />
        </div>
    </header>
</template>
