import { shallowRef } from 'vue'

// Refreshed at startup and when a long-lived tab checks the server version.
export const sourceWritesDisabled = shallowRef(false)
export const ticketRequiredStates = shallowRef<string[]>([])
