<script setup lang="ts">
import type { Component } from 'vue'

defineProps<{
    title: string
    icon: Component
    step?: string
    titleId?: string
    titleTestId?: string
    subtitle?: string
}>()
</script>

<template>
    <div class="mosa-dialog-heading">
        <span class="mosa-dialog-heading__icon" aria-hidden="true">
            <component :is="icon" :size="20" :stroke-width="1.8" />
        </span>
        <div class="min-w-0">
            <p v-if="step" class="mosa-dialog-heading__step">{{ step }}</p>
            <h2 :id="titleId" class="mosa-dialog-heading__title" :data-testid="titleTestId"><slot>{{ title }}</slot></h2>
            <p v-if="subtitle" class="mosa-dialog-heading__subtitle">{{ subtitle }}</p>
        </div>
    </div>
</template>
