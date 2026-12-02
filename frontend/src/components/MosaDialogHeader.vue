<script setup lang="ts">
import type { Component } from 'vue'

withDefaults(defineProps<{
    title: string
    step: string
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
        <div class="mosa-dialog-heading">
            <span class="mosa-dialog-heading__icon" aria-hidden="true">
                <component :is="icon" :size="20" :stroke-width="1.8" />
            </span>
            <div class="min-w-0">
                <p class="mosa-dialog-heading__step">{{ step }}</p>
                <h2 :id="titleId" class="mosa-dialog-heading__title" :data-testid="titleTestId">{{ title }}</h2>
                <p v-if="subtitle" class="mosa-dialog-heading__subtitle">{{ subtitle }}</p>
            </div>
        </div>
        <div class="mosa-dialog-header__actions">
            <slot name="actions" />
        </div>
    </header>
</template>
