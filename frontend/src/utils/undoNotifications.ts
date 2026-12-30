import { useCaptureStore } from '../stores/capture.ts'
import {
  useNotificationsStore,
  type NotificationHistoryItem,
  type NotificationSource,
} from '../stores/notifications.ts'
import { useUndoHistoryStore, type UndoTranslateFn } from '../stores/undoHistory.ts'
import { formatCaptureUndoLabel } from './captureHelpers.ts'
import { formatShortcut } from './shortcut.ts'

export const UNDOABLE_TOAST_DURATION_MS = 5500

export interface UndoNotificationDeps {
  notifications?: ReturnType<typeof useNotificationsStore>
  undoHistory?: ReturnType<typeof useUndoHistoryStore>
  capture?: ReturnType<typeof useCaptureStore>
}

function resolveUndoDeps(deps?: UndoNotificationDeps) {
  return {
    notifications: deps?.notifications ?? useNotificationsStore(),
    undoHistory: deps?.undoHistory ?? useUndoHistoryStore(),
    capture: deps?.capture ?? useCaptureStore(),
  }
}

function undoButtonTooltip(t: UndoTranslateFn): string {
  return `${t('undo.undo')} (${formatShortcut('Z')})`
}

function notifyUndoUnavailable(
  notifications: ReturnType<typeof useNotificationsStore>,
  t: UndoTranslateFn,
): void {
  notifications.notify({
    level: 'info',
    source: 'system',
    title: t('notifications.undoUnavailable'),
  })
}

export function notifyUndoableTreeAction(
  t: UndoTranslateFn,
  options: {
    title: string
    detail?: string
    entryId: number | null
    source?: NotificationSource
  },
  deps?: UndoNotificationDeps,
): NotificationHistoryItem {
  const { notifications, undoHistory } = resolveUndoDeps(deps)
  let historyId = ''
  const entry = notifications.notify({
    level: 'success',
    source: options.source ?? 'api',
    title: options.title,
    detail: options.detail,
    durationMs: UNDOABLE_TOAST_DURATION_MS,
    actions:
      options.entryId !== null
        ? [
            {
              id: 'undo',
              label: t('undo.undo'),
              title: undoButtonTooltip(t),
              variant: 'primary',
              onClick: async () => {
                if (historyId) notifications.consumeAction(historyId, 'undo')
                const res = await undoHistory.undoTreeEntry(options.entryId!, t)
                if (res === 'stale') {
                  notifyUndoUnavailable(notifications, t)
                }
              },
            },
          ]
        : undefined,
  })
  historyId = entry.id
  return entry
}

export function notifyUndoableDebugHistoryAction(
  t: UndoTranslateFn,
  options: {
    title: string
    detail?: string
    entryId: number | null
  },
  deps?: UndoNotificationDeps,
): NotificationHistoryItem {
  const { notifications, undoHistory } = resolveUndoDeps(deps)
  let historyId = ''
  const entry = notifications.notify({
    level: 'success',
    source: 'api',
    title: options.title,
    detail: options.detail,
    durationMs: UNDOABLE_TOAST_DURATION_MS,
    actions:
      options.entryId !== null
        ? [
            {
              id: 'undo',
              label: t('undo.undo'),
              title: undoButtonTooltip(t),
              variant: 'primary',
              onClick: async () => {
                if (historyId) notifications.consumeAction(historyId, 'undo')
                const res = await undoHistory.undoDebugHistoryEntry(options.entryId!, t)
                if (res === 'stale') {
                  notifyUndoUnavailable(notifications, t)
                }
              },
            },
          ]
        : undefined,
  })
  historyId = entry.id
  return entry
}

export function notifyUndoableTabAction(
  t: UndoTranslateFn,
  options: {
    title: string
    tabId: string
    entryId: number
  },
  deps?: UndoNotificationDeps,
): NotificationHistoryItem {
  const { notifications, undoHistory } = resolveUndoDeps(deps)
  let historyId = ''
  const entry = notifications.notify({
    level: 'success',
    source: 'api',
    title: options.title,
    durationMs: UNDOABLE_TOAST_DURATION_MS,
    actions: [
      {
        id: 'undo',
        label: t('undo.undo'),
        title: undoButtonTooltip(t),
        variant: 'primary',
        onClick: () => {
          if (historyId) notifications.consumeAction(historyId, 'undo')
          const res = undoHistory.undoTabEntry(options.tabId, options.entryId, t)
          if (res === 'stale') {
            notifyUndoUnavailable(notifications, t)
          }
        },
      },
    ],
  })
  historyId = entry.id
  return entry
}

export function notifyUndoableCaptureAction(
  t: UndoTranslateFn,
  options: {
    title: string
    detail?: string
    expectedRevision: number
  },
  deps?: UndoNotificationDeps,
): NotificationHistoryItem {
  const { notifications, capture } = resolveUndoDeps(deps)
  let historyId = ''
  const entry = notifications.notify({
    level: 'success',
    source: 'capture',
    title: options.title,
    detail: options.detail,
    durationMs: UNDOABLE_TOAST_DURATION_MS,
    actions: [
      {
        id: 'undo',
        label: t('undo.undo'),
        title: undoButtonTooltip(t),
        variant: 'primary',
        onClick: async () => {
          if (historyId) notifications.consumeAction(historyId, 'undo')
          if (!capture.canUndo || capture.undoRevision !== options.expectedRevision) {
            notifyUndoUnavailable(notifications, t)
            return
          }
          const res = await capture.undoEntries()
          if (!res) {
            if (capture.lastError) {
              notifications.notify({
                level: 'error',
                source: 'capture',
                title: t('undo.capturePersistFailed'),
                durationMs: 4000,
              })
            }
            return
          }
          if (!res.performed || !res.action_kind) {
            notifyUndoUnavailable(notifications, t)
            return
          }
          const actionLabel = formatCaptureUndoLabel(
            {
              action_kind: res.action_kind,
              affected_count: res.affected_count,
              host: res.host,
            },
            t,
          )
          notifications.notify({
            level: 'info',
            source: 'capture',
            title: t('undo.undoneToast', { action: actionLabel }),
          })
        },
      },
    ],
  })
  historyId = entry.id
  return entry
}
