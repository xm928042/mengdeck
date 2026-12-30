<script setup lang="ts">
import { onErrorCaptured, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { AlertTriangle, Home, RotateCcw } from 'lucide-vue-next'
import { useNotificationsStore } from '../../stores/notifications.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'

const props = defineProps<{
  resetKey: string
}>()

const { t } = useI18n()
const notifications = useNotificationsStore()
const workbench = useWorkbenchStore()

const capturedError = ref<string | null>(null)
const retryKey = ref(0)

watch(
  () => props.resetKey,
  () => {
    if (capturedError.value !== null) {
      capturedError.value = null
    }
  },
)

onErrorCaptured((err) => {
  const raw = err instanceof Error ? err.message : String(err)
  const detail = raw.trim().slice(0, 400) || 'Unknown render error'
  capturedError.value = detail
  notifications.notify({
    level: 'error',
    source: 'system',
    title: t('workbench.moduleRenderErrorTitle'),
    detail,
  })
  // Isolate render errors inside this module slot so sibling ActivityRail/tabs stay synchronized.
  return false
})

function handleRetry(): void {
  retryKey.value += 1
  capturedError.value = null
}

function handleBackHome(): void {
  capturedError.value = null
  workbench.openHomePage()
}
</script>

<template>
  <div v-if="capturedError !== null" class="module-error-boundary" role="alert" data-testid="module-error-boundary">
    <div class="module-error-card">
      <div class="module-error-head">
        <AlertTriangle :size="18" class="module-error-icon" aria-hidden="true" />
        <h2 class="module-error-title">{{ t('workbench.moduleRenderErrorTitle') }}</h2>
      </div>
      <p class="module-error-detail sm-mono">{{ capturedError }}</p>
      <div class="module-error-actions">
        <button type="button" class="sm-btn sm-btn--primary sm-btn--sm" @click="handleRetry">
          <RotateCcw :size="12" aria-hidden="true" />
          <span>{{ t('workbench.moduleRenderRetry') }}</span>
        </button>
        <button type="button" class="sm-btn sm-btn--sm" @click="handleBackHome">
          <Home :size="12" aria-hidden="true" />
          <span>{{ t('workbench.moduleRenderBackHome') }}</span>
        </button>
      </div>
    </div>
  </div>
  <div v-else :key="retryKey" class="module-boundary-slot">
    <slot />
  </div>
</template>

<style scoped>
.module-boundary-slot {
  display: contents;
}

.module-error-boundary {
  flex: 1 1 auto;
  min-width: 0;
  min-height: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  background: var(--sm-wb-bg);
}

.module-error-card {
  width: min(460px, 100%);
  padding: 18px 20px;
  border-radius: var(--sm-wb-radius-lg);
  border: 1px solid var(--sm-wb-border-strong);
  background: var(--sm-wb-panel);
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.module-error-head {
  display: flex;
  align-items: center;
  gap: 8px;
}

.module-error-icon {
  color: var(--sm-wb-danger);
  flex-shrink: 0;
}

.module-error-title {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  color: var(--sm-wb-text);
}

.module-error-detail {
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border-subtle);
  background: var(--sm-wb-input-bg);
  color: var(--sm-wb-text-secondary);
  font-size: 11.5px;
  line-height: 1.45;
  word-break: break-all;
  overflow-wrap: anywhere;
}

.module-error-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
</style>
