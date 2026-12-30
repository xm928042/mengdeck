<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Info,
  X,
} from 'lucide-vue-next'
import {
  resolveNotificationTab,
  useNotificationsStore,
  type NotificationLevel,
  type ToastItem,
} from '../../stores/notifications.ts'

const { t } = useI18n()
const notifications = useNotificationsStore()

function levelIcon(level: NotificationLevel) {
  if (level === 'error') return AlertCircle
  if (level === 'warning') return AlertTriangle
  if (level === 'success') return CheckCircle2
  return Info
}

function handleToastBodyClick(toast: ToastItem): void {
  if (toast.historyId) {
    notifications.markItemRead(toast.historyId)
  }
  const tab = resolveNotificationTab(toast.level)
  notifications.openDrawer(tab)
  notifications.dismissToast(toast.id)
}
</script>

<template>
  <Teleport to="body">
    <div
      class="toast-viewport"
      aria-live="polite"
      aria-relevant="additions"
      data-testid="toast-viewport"
    >
      <TransitionGroup name="sm-toast" tag="div" class="toast-stack">
        <article
          v-for="toast in notifications.toasts"
          :key="toast.id"
          class="toast-card"
          :class="`toast-card--${toast.level}`"
          :role="toast.level === 'error' ? 'alert' : 'status'"
          :data-testid="`toast-item-${toast.level}`"
          tabindex="0"
          @mouseenter="notifications.pauseToast(toast.id)"
          @mouseleave="notifications.resumeToast(toast.id)"
          @click="handleToastBodyClick(toast)"
          @keydown.enter.self.prevent="handleToastBodyClick(toast)"
          @keydown.space.self.prevent="handleToastBodyClick(toast)"
        >
          <component
            :is="levelIcon(toast.level)"
            :size="15"
            class="toast-icon"
            aria-hidden="true"
          />

          <div class="toast-content">
            <span class="toast-title" :title="toast.title">{{ toast.title }}</span>
            <span v-if="toast.detail" class="toast-detail" :title="toast.detail">
              {{ toast.detail }}
            </span>
          </div>

          <span class="toast-open-hint" aria-hidden="true">
            <span>{{ t('notifications.toastOpenHint') }}</span>
            <ChevronRight :size="12" class="toast-open-chevron" />
          </span>

          <button
            type="button"
            class="toast-close-btn"
            :aria-label="t('notifications.dismissToast')"
            :title="t('notifications.dismissToast')"
            @click.stop="notifications.dismissToast(toast.id)"
          >
            <X :size="12" aria-hidden="true" />
          </button>
        </article>
      </TransitionGroup>
    </div>
  </Teleport>
</template>

<style scoped>
.toast-viewport {
  position: fixed;
  right: 12px;
  bottom: calc(var(--sm-statusbar-h) + 10px);
  z-index: var(--sm-wb-z-toast);
  width: 324px;
  max-width: calc(100vw - 24px);
  pointer-events: none;
}

.toast-stack {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.toast-card {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  height: 54px;
  flex: 0 0 54px;
  padding: 0 8px 0 12px;
  overflow: hidden;
  border-radius: var(--sm-wb-radius-lg);
  border: 1px solid var(--sm-wb-border-strong);
  background: var(--sm-wb-elevated);
  color: var(--sm-wb-text);
  box-shadow: var(--sm-wb-shadow-popover);
  pointer-events: auto;
  cursor: pointer;
  transition: background var(--sm-wb-ease), border-color var(--sm-wb-ease);
}

.toast-card:hover {
  background: var(--sm-wb-hover);
}

.toast-card:focus-visible {
  outline: 1px solid var(--sm-wb-accent-border);
  outline-offset: -1px;
}

.toast-icon {
  flex-shrink: 0;
  color: var(--sm-wb-accent);
}

.toast-card--error .toast-icon {
  color: var(--sm-wb-danger);
}

.toast-card--warning .toast-icon {
  color: var(--sm-wb-warning);
}

.toast-card--success .toast-icon {
  color: var(--sm-wb-success);
}

.toast-content {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 2px;
  overflow: hidden;
}

.toast-title {
  font-size: 12.5px;
  font-weight: 500;
  line-height: 1.3;
  color: var(--sm-wb-text);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.toast-detail {
  font-size: 11px;
  font-weight: 400;
  line-height: 1.25;
  color: var(--sm-wb-text-secondary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.toast-open-hint {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  gap: 1px;
  font-size: 11px;
  font-weight: 500;
  line-height: 1;
  color: var(--sm-wb-text-muted);
  white-space: nowrap;
  transition: color var(--sm-wb-ease);
}

.toast-open-chevron {
  flex-shrink: 0;
  transition: transform var(--sm-wb-ease);
}

.toast-card:hover .toast-open-hint {
  color: var(--sm-wb-text);
}

.toast-card:hover .toast-open-chevron {
  transform: translateX(2px);
}

@media (prefers-reduced-motion: reduce) {
  .toast-open-chevron {
    transition: none;
  }

  .toast-card:hover .toast-open-chevron {
    transform: none;
  }
}

.toast-close-btn {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  padding: 0;
  border: none;
  border-radius: var(--sm-wb-radius-sm);
  background: transparent;
  color: var(--sm-wb-text-muted);
  transition: background var(--sm-wb-ease), color var(--sm-wb-ease);
}

.toast-close-btn:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}
</style>
