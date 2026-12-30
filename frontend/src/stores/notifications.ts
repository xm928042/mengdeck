import { computed, ref } from 'vue'
import { defineStore } from 'pinia'

export type NotificationLevel = 'info' | 'success' | 'warning' | 'error'
export type NotificationTab = 'issues' | 'info'
export type NotificationSource =
  | 'workspace'
  | 'api'
  | 'mock'
  | 'capture'
  | 'sync'
  | 'load'
  | 'bank'
  | 'scenarios'
  | 'system'

export interface NotificationAction {
  id: string
  label: string
  title?: string
  variant?: 'primary' | 'default' | 'danger' | 'ghost'
  closeToast?: boolean
  onClick: () => unknown | Promise<unknown>
}

export interface NotificationHistoryItem {
  id: string
  level: NotificationLevel
  tab: NotificationTab
  source: NotificationSource
  title: string
  detail?: string
  createdAt: number
  read: boolean
  actions?: NotificationAction[]
  dedupeKey?: string
  count: number
  occurrences: number[]
}

export interface ToastItem {
  id: string
  historyId?: string
  level: NotificationLevel
  source: NotificationSource
  title: string
  detail?: string
  actions?: NotificationAction[]
  durationMs: number
  createdAt: number
  paused: boolean
  dedupeKey?: string
}

export interface NotifyOptions {
  level: NotificationLevel
  source: NotificationSource
  title: string
  detail?: string
  actions?: NotificationAction[]
  durationMs?: number
  dedupeKey?: string
  announce?: boolean
}

export interface LiveIssueDescriptor {
  key: string
  signature: string
  level: 'warning' | 'error' | 'info'
  source: NotificationSource
  title: string
  detail?: string
  actions?: NotificationAction[]
  shouldToast?: boolean
  durationMs?: number
}

export const MAX_NOTIFICATION_HISTORY = 200
export const MAX_VISIBLE_TOASTS = 3
export const MAX_OCCURRENCE_TIMESTAMPS = 50

const DEFAULT_DURATION_BY_LEVEL: Record<NotificationLevel, number> = {
  info: 3600,
  success: 3600,
  warning: 5600,
  error: 6800,
}

export function resolveNotificationTab(level: NotificationLevel): NotificationTab {
  return level === 'warning' || level === 'error' ? 'issues' : 'info'
}

export function defaultToastDurationMs(level: NotificationLevel): number {
  return DEFAULT_DURATION_BY_LEVEL[level]
}

interface ToastTimerMeta {
  timer: ReturnType<typeof setTimeout> | null
  remainingMs: number
  startedAt: number
}

export const useNotificationsStore = defineStore('notifications', () => {
  const history = ref<NotificationHistoryItem[]>([])
  const toasts = ref<ToastItem[]>([])
  const drawerOpen = ref<boolean>(false)
  const activeTab = ref<NotificationTab>('issues')
  const pulsing = ref<boolean>(false)
  const emittedLiveKeys = ref<Record<string, string>>({})
  const seenLiveSignatures = ref<Record<string, string>>({})
  const activeLiveSignatures = ref<Record<string, string>>({})
  const activeLiveIssueCount = ref<number>(0)
  const announcementText = ref<string>('')

  let seq = 0
  const timerMap = new Map<string, ToastTimerMeta>()

  const issueHistory = computed<NotificationHistoryItem[]>(() =>
    history.value.filter((item) => item.tab === 'issues'),
  )

  const infoHistory = computed<NotificationHistoryItem[]>(() =>
    history.value.filter((item) => item.tab === 'info'),
  )

  const unreadIssueCount = computed<number>(
    () => history.value.filter((item) => item.tab === 'issues' && !item.read).length,
  )

  const unreadInfoCount = computed<number>(
    () => history.value.filter((item) => item.tab === 'info' && !item.read).length,
  )

  const totalIssueBadgeCount = computed<number>(
    () => activeLiveIssueCount.value + unreadIssueCount.value,
  )

  function nextId(prefix: string): string {
    seq += 1
    return `${prefix}-${seq}`
  }

  function clearTimer(toastId: string): void {
    const meta = timerMap.get(toastId)
    if (meta?.timer) {
      clearTimeout(meta.timer)
    }
    timerMap.delete(toastId)
  }

  function clearAllTimers(): void {
    for (const meta of timerMap.values()) {
      if (meta.timer) clearTimeout(meta.timer)
    }
    timerMap.clear()
  }

  function scheduleToastDismiss(toastId: string, durationMs: number): void {
    clearTimer(toastId)
    if (durationMs <= 0) return
    const startedAt = Date.now()
    const timer = setTimeout(() => {
      dismissToast(toastId)
    }, durationMs)
    timerMap.set(toastId, {
      timer,
      remainingMs: durationMs,
      startedAt,
    })
  }

  function dismissToast(toastId: string): void {
    clearTimer(toastId)
    const idx = toasts.value.findIndex((item) => item.id === toastId)
    if (idx !== -1) {
      toasts.value.splice(idx, 1)
    }
  }

  function pauseToast(toastId: string): void {
    const toast = toasts.value.find((item) => item.id === toastId)
    if (!toast || toast.paused) return
    toast.paused = true
    const meta = timerMap.get(toastId)
    if (meta?.timer) {
      clearTimeout(meta.timer)
      const elapsed = Date.now() - meta.startedAt
      meta.remainingMs = Math.max(250, meta.remainingMs - elapsed)
      meta.timer = null
    }
  }

  function resumeToast(toastId: string): void {
    const toast = toasts.value.find((item) => item.id === toastId)
    if (!toast || !toast.paused) return
    toast.paused = false
    const meta = timerMap.get(toastId)
    if (!meta) return
    if (meta.remainingMs <= 0) {
      dismissToast(toastId)
      return
    }
    meta.startedAt = Date.now()
    meta.timer = setTimeout(() => {
      dismissToast(toastId)
    }, meta.remainingMs)
  }

  function pushToast(item: {
    historyId?: string
    level: NotificationLevel
    source: NotificationSource
    title: string
    detail?: string
    actions?: NotificationAction[]
    durationMs: number
    dedupeKey?: string
    createdAt: number
  }): ToastItem {
    const existingToast = toasts.value.find(
      (t) =>
        (item.dedupeKey && t.dedupeKey === item.dedupeKey) ||
        (t.level === item.level &&
          t.source === item.source &&
          t.title === item.title &&
          t.detail === item.detail),
    )
    if (existingToast) {
      existingToast.historyId = item.historyId ?? existingToast.historyId
      existingToast.level = item.level
      existingToast.source = item.source
      existingToast.title = item.title
      existingToast.detail = item.detail
      existingToast.actions = item.actions
      existingToast.durationMs = item.durationMs
      existingToast.createdAt = item.createdAt
      existingToast.paused = false
      scheduleToastDismiss(existingToast.id, item.durationMs)
      return existingToast
    }

    while (toasts.value.length >= MAX_VISIBLE_TOASTS) {
      const oldest = toasts.value.shift()
      if (oldest) clearTimer(oldest.id)
    }

    const toast: ToastItem = {
      id: nextId('toast'),
      historyId: item.historyId,
      level: item.level,
      source: item.source,
      title: item.title,
      detail: item.detail,
      actions: item.actions,
      durationMs: item.durationMs,
      createdAt: item.createdAt,
      paused: false,
      dedupeKey: item.dedupeKey,
    }
    toasts.value.push(toast)
    scheduleToastDismiss(toast.id, item.durationMs)
    return toast
  }

  function setAnnouncement(text: string): void {
    announcementText.value = ''
    announcementText.value = text
  }

  function notify(options: NotifyOptions): NotificationHistoryItem {
    const title = options.title.trim()
    const detail = options.detail?.trim() || undefined
    const tab = resolveNotificationTab(options.level)
    const now = Date.now()
    const durationMs =
      options.durationMs !== undefined
        ? options.durationMs
        : defaultToastDurationMs(options.level)
    const isViewingTargetTab = drawerOpen.value && activeTab.value === tab

    const existingIdx = history.value.findIndex(
      (item) =>
        item.tab === tab &&
        item.level === options.level &&
        item.source === options.source &&
        item.title === title &&
        item.detail === detail,
    )

    let entry: NotificationHistoryItem
    if (existingIdx !== -1) {
      const existing = history.value[existingIdx]
      existing.count += 1
      existing.createdAt = now
      existing.occurrences.unshift(now)
      if (existing.occurrences.length > MAX_OCCURRENCE_TIMESTAMPS) {
        existing.occurrences.length = MAX_OCCURRENCE_TIMESTAMPS
      }
      existing.read = false
      if (options.actions !== undefined) {
        existing.actions = options.actions
      }
      if (options.dedupeKey !== undefined) {
        existing.dedupeKey = options.dedupeKey
      }
      if (existingIdx > 0) {
        history.value.splice(existingIdx, 1)
        history.value.unshift(existing)
      }
      entry = existing
    } else {
      entry = {
        id: nextId('notif'),
        level: options.level,
        tab,
        source: options.source,
        title,
        detail,
        createdAt: now,
        read: false,
        actions: options.actions,
        dedupeKey: options.dedupeKey,
        count: 1,
        occurrences: [now],
      }
      history.value.unshift(entry)
      if (history.value.length > MAX_NOTIFICATION_HISTORY) {
        history.value.splice(MAX_NOTIFICATION_HISTORY)
      }
    }

    if (tab === 'issues' && !isViewingTargetTab) {
      pulsing.value = true
    }

    pushToast({
      historyId: entry.id,
      level: options.level,
      source: options.source,
      title,
      detail,
      actions: options.actions,
      durationMs,
      dedupeKey: options.dedupeKey,
      createdAt: now,
    })

    if (options.announce !== false) {
      setAnnouncement(title)
    }

    return entry
  }

  function syncLiveIssues(items: LiveIssueDescriptor[]): void {
    const nextActiveKeys = new Set<string>()
    const nextActiveSigs: Record<string, string> = {}
    let hasUnseen = false
    let issueCount = 0

    for (const item of items) {
      nextActiveKeys.add(item.key)
      nextActiveSigs[item.key] = item.signature
      if (item.level === 'warning' || item.level === 'error' || item.level === 'info') {
        issueCount += 1
      }
      if (seenLiveSignatures.value[item.key] !== item.signature) {
        hasUnseen = true
      }
    }

    // Prune resolved keys so recurrences notify and pulse again.
    const nextEmitted: Record<string, string> = {}
    for (const [key, sig] of Object.entries(emittedLiveKeys.value)) {
      if (nextActiveKeys.has(key)) nextEmitted[key] = sig
    }
    const nextSeen: Record<string, string> = {}
    for (const [key, sig] of Object.entries(seenLiveSignatures.value)) {
      if (nextActiveKeys.has(key)) nextSeen[key] = sig
    }

    activeLiveSignatures.value = nextActiveSigs
    activeLiveIssueCount.value = issueCount
    seenLiveSignatures.value = nextSeen

    const isViewingIssues = drawerOpen.value && activeTab.value === 'issues'
    if (isViewingIssues) {
      seenLiveSignatures.value = { ...nextActiveSigs }
      pulsing.value = false
    } else if (hasUnseen) {
      pulsing.value = true
    } else if (issueCount === 0 && unreadIssueCount.value === 0) {
      pulsing.value = false
    }

    const now = Date.now()
    for (const item of items) {
      if (!item.shouldToast) continue
      if (nextEmitted[item.key] === item.signature) continue
      nextEmitted[item.key] = item.signature
      const durationMs =
        item.durationMs !== undefined
          ? item.durationMs
          : defaultToastDurationMs(item.level)
      pushToast({
        level: item.level,
        source: item.source,
        title: item.title,
        detail: item.detail,
        actions: item.actions,
        durationMs,
        dedupeKey: `live:${item.key}`,
        createdAt: now,
      })
      setAnnouncement(item.title)
    }

    emittedLiveKeys.value = nextEmitted
  }

  function markItemRead(id: string): void {
    const entry = history.value.find((item) => item.id === id)
    if (!entry || entry.read) return
    entry.read = true
    if (entry.tab === 'issues' && unreadIssueCount.value === 0) {
      const hasUnseenLive = Object.entries(activeLiveSignatures.value).some(
        ([k, sig]) => seenLiveSignatures.value[k] !== sig,
      )
      if (!hasUnseenLive) {
        pulsing.value = false
      }
    }
  }

  function markTabRead(tab: NotificationTab): void {
    for (const item of history.value) {
      if (item.tab === tab && !item.read) {
        item.read = true
      }
    }
    if (tab === 'issues') {
      seenLiveSignatures.value = { ...activeLiveSignatures.value }
      pulsing.value = false
    }
  }

  function markAllRead(): void {
    for (const item of history.value) {
      item.read = true
    }
    seenLiveSignatures.value = { ...activeLiveSignatures.value }
    pulsing.value = false
  }

  function openDrawer(tab?: NotificationTab): void {
    const resolvedTab: NotificationTab =
      tab ??
      (activeLiveIssueCount.value > 0 || issueHistory.value.length > 0
        ? 'issues'
        : infoHistory.value.length > 0
          ? 'info'
          : 'issues')
    activeTab.value = resolvedTab
    drawerOpen.value = true
    if (resolvedTab === 'issues') {
      seenLiveSignatures.value = { ...activeLiveSignatures.value }
      pulsing.value = false
    }
  }

  function closeDrawer(): void {
    drawerOpen.value = false
  }

  function toggleDrawer(tab?: NotificationTab): void {
    if (drawerOpen.value && (!tab || activeTab.value === tab)) {
      closeDrawer()
      return
    }
    openDrawer(tab)
  }

  function setActiveTab(tab: NotificationTab): void {
    activeTab.value = tab
    if (drawerOpen.value && tab === 'issues') {
      seenLiveSignatures.value = { ...activeLiveSignatures.value }
      pulsing.value = false
    }
  }

  function removeHistoryItem(id: string): void {
    const idx = history.value.findIndex((item) => item.id === id)
    if (idx !== -1) {
      history.value.splice(idx, 1)
    }
  }

  function consumeAction(historyId: string, actionId: string): void {
    const entry = history.value.find((item) => item.id === historyId)
    if (entry?.actions) {
      const nextActions = entry.actions.filter((action) => action.id !== actionId)
      entry.actions = nextActions.length > 0 ? nextActions : undefined
    }
    const toast = toasts.value.find((item) => item.historyId === historyId)
    if (toast?.actions) {
      const nextToastActions = toast.actions.filter((action) => action.id !== actionId)
      toast.actions = nextToastActions.length > 0 ? nextToastActions : undefined
    }
  }

  function clearHistory(tab?: NotificationTab): void {
    if (!tab) {
      history.value = []
      return
    }
    history.value = history.value.filter((item) => item.tab !== tab)
  }

  function resetForTest(): void {
    clearAllTimers()
    history.value = []
    toasts.value = []
    drawerOpen.value = false
    activeTab.value = 'issues'
    pulsing.value = false
    emittedLiveKeys.value = {}
    seenLiveSignatures.value = {}
    activeLiveSignatures.value = {}
    activeLiveIssueCount.value = 0
    announcementText.value = ''
    seq = 0
  }

  return {
    history,
    toasts,
    drawerOpen,
    activeTab,
    pulsing,
    emittedLiveKeys,
    seenLiveSignatures,
    activeLiveIssueCount,
    announcementText,
    issueHistory,
    infoHistory,
    unreadIssueCount,
    unreadInfoCount,
    totalIssueBadgeCount,
    notify,
    syncLiveIssues,
    dismissToast,
    pauseToast,
    resumeToast,
    openDrawer,
    closeDrawer,
    toggleDrawer,
    setActiveTab,
    markItemRead,
    markTabRead,
    markAllRead,
    removeHistoryItem,
    consumeAction,
    clearHistory,
    clearAllTimers,
    resetForTest,
  }
})
