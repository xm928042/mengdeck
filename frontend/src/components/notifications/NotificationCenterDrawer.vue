<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  AlertCircle,
  AlertTriangle,
  Bell,
  Check,
  CheckCheck,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  FileWarning,
  Globe,
  Info,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Terminal,
  Trash2,
  X,
} from 'lucide-vue-next'
import { useCaptureStore } from '../../stores/capture.ts'
import { useMockProjectsStore } from '../../stores/mockProjects.ts'
import {
  useNotificationsStore,
  type NotificationAction,
  type NotificationHistoryItem,
  type NotificationLevel,
  type NotificationSource,
} from '../../stores/notifications.ts'
import { useRequestsStore } from '../../stores/requests.ts'
import { useUndoHistoryStore } from '../../stores/undoHistory.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import { useWorkspaceStore } from '../../stores/workspace.ts'
import {
  executeApplyTunUpstream,
  executeCopyTerminalProxyCmd,
  executeDismissStaleProxy,
  executeLaunchCaptureBrowser,
  executeLaunchCaptureTerminal,
  executeRecheckCaTrust,
  executeRedetectUpstream,
  executeRestoreStaleProxy,
  executeStartAndEnableSystemProxy,
  executeSwitchUpstreamToDirect,
  openCaptureCertGuide,
  openCaptureSettings,
} from '../../utils/captureActions.ts'
import { shouldBreakAllText } from '../../utils/globalTooltip.ts'
import { formatHostError } from '../../utils/hostError.ts'

const { t } = useI18n()
const notifications = useNotificationsStore()
const workbench = useWorkbenchStore()
const workspace = useWorkspaceStore()
const mockProjects = useMockProjectsStore()
const requests = useRequestsStore()
const capture = useCaptureStore()
const undoHistory = useUndoHistoryStore()

const reloadingDomain = ref<'mock_project' | 'personal_requests' | null>(null)
const confirmDiscardDomain = ref<'mock_project' | 'personal_requests' | null>(null)
const reloadErrorByDomain = ref<{ mock_project: string; personal_requests: string }>({
  mock_project: '',
  personal_requests: '',
})
const reloadingExternal = ref(false)
const expandedParseDomains = ref<{ mock_project: boolean; personal_requests: boolean }>({
  mock_project: false,
  personal_requests: false,
})
const expandedHistoryIds = ref<Record<string, boolean>>({})

interface OccurrenceTooltipState {
  ordinal: number
  ts: number
  source: NotificationSource
  title: string
  detail?: string
}

const occurrenceTooltip = ref<OccurrenceTooltipState | null>(null)
const occurrenceTooltipRef = ref<HTMLElement | null>(null)
const occurrenceTooltipPos = ref<{ left: number; top: number }>({ left: 0, top: 0 })
const occurrenceTooltipInstant = ref(false)
let occShowTimer: ReturnType<typeof setTimeout> | null = null
let occHideTimer: ReturnType<typeof setTimeout> | null = null

function clearOccurrenceTooltipTimers(): void {
  if (occShowTimer !== null) {
    clearTimeout(occShowTimer)
    occShowTimer = null
  }
  if (occHideTimer !== null) {
    clearTimeout(occHideTimer)
    occHideTimer = null
  }
}

function hideOccurrenceTooltipNow(): void {
  clearOccurrenceTooltipTimers()
  occurrenceTooltip.value = null
  occurrenceTooltipInstant.value = false
}

function positionOccurrenceTooltip(anchorEl: HTMLElement): void {
  if (!anchorEl.isConnected) return
  const rect = anchorEl.getBoundingClientRect()
  const vw = typeof window !== 'undefined' ? window.innerWidth : 1280
  const vh = typeof window !== 'undefined' ? window.innerHeight : 800
  const tipRect = occurrenceTooltipRef.value?.getBoundingClientRect()
  const tipWidth = tipRect && tipRect.width > 0 ? tipRect.width : 340
  const tipHeight = tipRect && tipRect.height > 0 ? tipRect.height : 84
  const margin = 12
  const gap = 6

  const maxLeft = Math.max(margin, vw - tipWidth - margin)
  const left = Math.min(Math.max(margin, rect.left), maxLeft)
  const aboveTop = rect.top - tipHeight - gap
  const top =
    aboveTop >= margin
      ? aboveTop
      : Math.max(margin, Math.min(vh - tipHeight - margin, rect.bottom + gap))

  occurrenceTooltipPos.value = { left, top }
}

function showOccurrenceTooltip(
  event: MouseEvent | FocusEvent,
  item: NotificationHistoryItem,
  ts: number,
  ordinal: number,
): void {
  const anchorEl = event.currentTarget as HTMLElement | null
  if (!anchorEl) return

  if (occHideTimer !== null) {
    clearTimeout(occHideTimer)
    occHideTimer = null
  }

  const nextState: OccurrenceTooltipState = {
    ordinal,
    ts,
    source: item.source,
    title: item.title,
    detail: item.detail,
  }

  if (occurrenceTooltip.value !== null) {
    occurrenceTooltipInstant.value = true
    occurrenceTooltip.value = nextState
    void nextTick(() => {
      positionOccurrenceTooltip(anchorEl)
    })
    return
  }

  if (occShowTimer !== null) {
    clearTimeout(occShowTimer)
  }
  occurrenceTooltipInstant.value = false
  occShowTimer = setTimeout(() => {
    occShowTimer = null
    occurrenceTooltip.value = nextState
    void nextTick(() => {
      positionOccurrenceTooltip(anchorEl)
    })
  }, 150)
}

function scheduleHideOccurrenceTooltip(): void {
  if (occShowTimer !== null) {
    clearTimeout(occShowTimer)
    occShowTimer = null
  }
  if (occHideTimer !== null) {
    clearTimeout(occHideTimer)
  }
  occHideTimer = setTimeout(() => {
    occHideTimer = null
    occurrenceTooltip.value = null
    occurrenceTooltipInstant.value = false
  }, 80)
}

function isHistoryExpanded(id: string): boolean {
  return Boolean(expandedHistoryIds.value[id])
}

function toggleHistoryExpand(id: string, count: number): void {
  hideOccurrenceTooltipNow()
  notifications.markItemRead(id)
  if (count <= 1) return
  if (expandedHistoryIds.value[id]) {
    delete expandedHistoryIds.value[id]
  } else {
    expandedHistoryIds.value[id] = true
  }
}

function handleRemoveHistoryItem(id: string): void {
  hideOccurrenceTooltipNow()
  delete expandedHistoryIds.value[id]
  notifications.removeHistoryItem(id)
}

function handleClearCurrentHistory(): void {
  hideOccurrenceTooltipNow()
  const targetTab = notifications.activeTab
  for (const item of notifications.history) {
    if (item.tab === targetTab) {
      delete expandedHistoryIds.value[item.id]
    }
  }
  notifications.clearHistory(targetTab)
}

const hasStaleProxy = computed(() => Boolean(capture.status.stale_proxy_snapshot))
const hasUpstreamError = computed(
  () =>
    Boolean(capture.status.active_upstream_proxy) &&
    Boolean(capture.status.upstream_proxy_error) &&
    !capture.upstreamErrorBannerDismissed,
)
const hasTunOverride = computed(
  () =>
    capture.status.system_proxy_enabled &&
    Boolean(capture.status.sys_proxy_override_interface) &&
    !capture.tunBannerDismissed,
)
const topTunCandidate = computed(() =>
  capture.settings.upstream_proxy_mode !== 'manual'
    ? (capture.status.tun_detected_upstream_candidates?.[0] ?? null)
    : null,
)
const hasProxyRestoreSkipped = computed(() =>
  Boolean(capture.status.proxy_restore_skipped_reason),
)
const hasSysProxyOff = computed(
  () =>
    capture.status.running &&
    !capture.status.system_proxy_enabled &&
    !capture.sysProxyOffBannerDismissed,
)
const hasHttpOnly = computed(
  () =>
    capture.status.running &&
    !capture.status.https_mitm_active &&
    !capture.httpOnlyBannerDismissed,
)
const hasExternalConflict = computed(() => Boolean(workspace.externalChangeConflict))
const mockParseErrors = computed(() => workspace.parseErrors)
const personalParseErrors = computed(() => requests.parseErrors)

const activeIssueTotal = computed(() => {
  let count = 0
  if (hasStaleProxy.value) count += 1
  if (hasUpstreamError.value) count += 1
  if (hasTunOverride.value) count += 1
  if (hasProxyRestoreSkipped.value) count += 1
  if (hasSysProxyOff.value) count += 1
  if (hasHttpOnly.value) count += 1
  if (hasExternalConflict.value) count += 1
  if (mockParseErrors.value.length > 0) count += 1
  if (personalParseErrors.value.length > 0) count += 1
  return count
})

const issuesTabUnreadCount = computed(
  () => activeIssueTotal.value + notifications.unreadIssueCount,
)

const infoTabUnreadCount = computed(() => notifications.unreadInfoCount)

const canMarkCurrentTabRead = computed(() =>
  notifications.activeTab === 'issues'
    ? notifications.unreadIssueCount > 0
    : notifications.unreadInfoCount > 0,
)

const externalConflictPaths = computed(() => {
  const conflict = workspace.externalChangeConflict
  if (!conflict) return ''
  return conflict.changed_relative_paths.length > 0
    ? conflict.changed_relative_paths.join(', ')
    : conflict.root_path
})

const mockDomainLabel = computed(() => {
  const name =
    mockProjects.activeEditingProject?.record.name ||
    workspace.snapshot?.record.name ||
    ''
  return name
    ? t('notifications.parseGroupMockNamed', { name })
    : t('notifications.parseGroupMock')
})

const hasIssuesEmpty = computed(
  () => activeIssueTotal.value === 0 && notifications.issueHistory.length === 0,
)

const canClearCurrentHistory = computed(() =>
  notifications.activeTab === 'issues'
    ? notifications.issueHistory.length > 0
    : notifications.infoHistory.length > 0,
)

function sourceLabel(source: NotificationSource): string {
  return t(`notifications.sources.${source}`)
}

function levelIcon(level: NotificationLevel) {
  if (level === 'error') return AlertCircle
  if (level === 'warning') return AlertTriangle
  if (level === 'success') return CheckCircle2
  return Info
}

function actionBtnClass(variant?: NotificationAction['variant']): string {
  if (variant === 'danger') return 'notif-action-btn notif-action-btn--danger'
  return 'notif-action-btn'
}

function formatClock(timestampMs: number): string {
  const date = new Date(timestampMs)
  const hh = String(date.getHours()).padStart(2, '0')
  const mm = String(date.getMinutes()).padStart(2, '0')
  const ss = String(date.getSeconds()).padStart(2, '0')
  return `${hh}:${mm}:${ss}`
}

function closeDrawer(): void {
  hideOccurrenceTooltipNow()
  confirmDiscardDomain.value = null
  reloadErrorByDomain.value = { mock_project: '', personal_requests: '' }
  notifications.closeDrawer()
}

function toggleParseDomain(domain: 'mock_project' | 'personal_requests'): void {
  expandedParseDomains.value[domain] = !expandedParseDomains.value[domain]
}

async function handleReloadDomain(
  domain: 'mock_project' | 'personal_requests',
  force = false,
): Promise<void> {
  if (reloadingDomain.value) return
  reloadErrorByDomain.value[domain] = ''

  const domainDirty = domain === 'personal_requests' ? requests.isDirty : workspace.isDirty
  if (domainDirty && !force) {
    confirmDiscardDomain.value = domain
    return
  }

  reloadingDomain.value = domain
  confirmDiscardDomain.value = null
  try {
    if (domain === 'personal_requests') {
      await requests.loadPersonalCollection(force)
      if (requests.lastError) {
        reloadErrorByDomain.value.personal_requests = formatHostError(
          requests.lastError,
          workbench.locale,
        )
      } else {
        notifications.notify({
          level: 'success',
          source: 'api',
          title: t('notifications.rescanCompleted'),
        })
      }
      return
    }
    if (workspace.activeWorkspaceId) {
      const snap = force
        ? await workspace.acceptExternalReload()
        : await workspace.selectWorkspace(workspace.activeWorkspaceId)
      if (!snap && workspace.lastError) {
        reloadErrorByDomain.value.mock_project = formatHostError(
          workspace.lastError,
          workbench.locale,
        )
      } else {
        notifications.notify({
          level: 'success',
          source: 'mock',
          title: t('notifications.rescanCompleted'),
        })
      }
    }
  } finally {
    reloadingDomain.value = null
  }
}

async function handleAcceptExternalReload(): Promise<void> {
  if (reloadingExternal.value) return
  reloadingExternal.value = true
  try {
    await workspace.acceptExternalReload()
    undoHistory.clearTreeHistory()
    notifications.notify({
      level: 'success',
      source: 'workspace',
      title: t('notifications.externalReloadDone'),
    })
  } finally {
    reloadingExternal.value = false
  }
}

function handleDismissExternalReload(): void {
  workspace.dismissExternalReload()
}

async function handleHistoryAction(historyId: string, action: NotificationAction): Promise<void> {
  notifications.markItemRead(historyId)
  await action.onClick()
}

function handleKeyDown(event: KeyboardEvent): void {
  if (notifications.drawerOpen && event.key === 'Escape') {
    closeDrawer()
  }
}

onMounted(() => {
  document.addEventListener('keydown', handleKeyDown)
})

onBeforeUnmount(() => {
  hideOccurrenceTooltipNow()
  document.removeEventListener('keydown', handleKeyDown)
})
</script>

<template>
  <Teleport to="body">
    <Transition name="sm-drawer">
      <div
        v-if="notifications.drawerOpen"
        class="sm-drawer-backdrop"
        role="dialog"
        aria-modal="true"
        :aria-label="t('notifications.drawerTitle')"
        data-testid="notification-center-drawer"
        @mousedown.self="closeDrawer"
      >
        <aside class="sm-drawer-panel notif-drawer-panel">
          <!-- Minimal Header -->
          <div class="notif-header">
            <div class="drawer-heading">
              <h2 class="drawer-title">
                <span>{{ t('notifications.drawerTitle') }}</span>
              </h2>
              <p class="drawer-subtitle">{{ t('notifications.drawerSubtitle') }}</p>
            </div>

            <button
              type="button"
              class="notif-icon-btn"
              :aria-label="t('modals.cancel')"
              data-testid="notification-drawer-close"
              @click="closeDrawer"
            >
              <X :size="15" aria-hidden="true" />
            </button>
          </div>

          <!-- Underline Tabs (Linear / VS Code Minimal Style) -->
          <div class="notif-tabs-bar">
            <div class="notif-tablist" role="tablist" :aria-label="t('notifications.drawerTitle')">
              <button
                type="button"
                role="tab"
                class="notif-tab-btn"
                :class="{ 'is-active': notifications.activeTab === 'issues' }"
                :aria-selected="notifications.activeTab === 'issues'"
                data-testid="notification-tab-issues"
                @click="notifications.setActiveTab('issues')"
              >
                <span>{{ t('notifications.tabIssues') }}</span>
                <span
                  class="notif-tab-count sm-mono"
                  :class="{ 'is-unread-danger': issuesTabUnreadCount > 0 }"
                  :aria-label="
                    issuesTabUnreadCount > 0
                      ? `${issuesTabUnreadCount} ${t('notifications.unreadBadgeAria')}`
                      : undefined
                  "
                >
                  {{ issuesTabUnreadCount }}
                </span>
              </button>

              <button
                type="button"
                role="tab"
                class="notif-tab-btn"
                :class="{ 'is-active': notifications.activeTab === 'info' }"
                :aria-selected="notifications.activeTab === 'info'"
                data-testid="notification-tab-info"
                @click="notifications.setActiveTab('info')"
              >
                <span>{{ t('notifications.tabInfo') }}</span>
                <span
                  class="notif-tab-count sm-mono"
                  :class="{ 'is-unread-info': infoTabUnreadCount > 0 }"
                  :aria-label="
                    infoTabUnreadCount > 0
                      ? `${infoTabUnreadCount} ${t('notifications.unreadBadgeAria')}`
                      : undefined
                  "
                >
                  {{ infoTabUnreadCount }}
                </span>
              </button>
            </div>

            <div class="notif-tabs-actions">
              <button
                v-if="canMarkCurrentTabRead"
                type="button"
                class="notif-clear-btn"
                data-testid="notification-mark-all-read"
                @click="notifications.markTabRead(notifications.activeTab)"
              >
                <CheckCheck :size="12" aria-hidden="true" />
                <span>{{ t('notifications.markAllRead') }}</span>
              </button>
              <button
                v-if="canClearCurrentHistory"
                type="button"
                class="notif-clear-btn"
                data-testid="notification-clear-history"
                @click="handleClearCurrentHistory"
              >
                <Trash2 :size="12" aria-hidden="true" />
                <span>{{ t('notifications.clearHistory') }}</span>
              </button>
            </div>
          </div>

          <div class="drawer-content sm-scroll" @scroll="hideOccurrenceTooltipNow">
            <!-- Tab 1: Issues & Warnings -->
            <template v-if="notifications.activeTab === 'issues'">
              <div v-if="hasIssuesEmpty" class="sm-empty-state notif-empty">
                <CheckCircle2 :size="24" class="ok-icon" aria-hidden="true" />
                <span class="empty-title">{{ t('notifications.emptyIssuesTitle') }}</span>
                <span class="empty-desc">{{ t('notifications.emptyIssuesDesc') }}</span>
              </div>

              <div v-else class="section-stack">
                <!-- Live Active Issues (flat neutral group, hairline dividers) -->
                <section v-if="activeIssueTotal > 0" class="notif-section">
                  <div class="section-header">
                    <span class="section-title">{{ t('notifications.sectionLiveIssues') }}</span>
                    <span class="section-count sm-mono">{{ activeIssueTotal }}</span>
                    <span class="section-hint">{{ t('notifications.sectionLiveHint') }}</span>
                  </div>

                  <div class="live-group">
                    <!-- 1. Stale Crash Proxy Snapshot -->
                    <article
                      v-if="hasStaleProxy && capture.status.stale_proxy_snapshot"
                      class="live-row"
                      role="alert"
                      data-testid="notif-live-stale-proxy"
                    >
                      <AlertTriangle :size="14" class="row-icon row-icon--error" aria-hidden="true" />
                      <div class="row-body">
                        <div class="row-head">
                          <span class="row-title">{{ t('capture.sysProxy.staleBannerTitle') }}</span>
                          <span class="row-meta">{{ sourceLabel('capture') }}</span>
                        </div>
                        <p class="row-desc">
                          {{
                            t('capture.sysProxy.staleBannerDesc', {
                              port: capture.status.stale_proxy_snapshot.captured_port,
                              scope: capture.status.stale_proxy_snapshot.service_or_scope,
                            })
                          }}
                        </p>
                        <div class="row-actions">
                          <button
                            type="button"
                            class="notif-action-btn"
                            :disabled="capture.busy"
                            @click="executeRestoreStaleProxy(t)"
                          >
                            {{ t('capture.sysProxy.restoreNow') }}
                          </button>
                          <button
                            type="button"
                            class="notif-action-btn"
                            :disabled="capture.busy"
                            @click="executeDismissStaleProxy(t)"
                          >
                            {{ t('capture.sysProxy.dismissStale') }}
                          </button>
                        </div>
                      </div>
                    </article>

                    <!-- 2. Upstream Proxy Unreachable -->
                    <article
                      v-if="hasUpstreamError"
                      class="live-row"
                      role="alert"
                      data-testid="notif-live-upstream-error"
                    >
                      <AlertCircle :size="14" class="row-icon row-icon--error" aria-hidden="true" />
                      <div class="row-body">
                        <div class="row-head">
                          <span class="row-title">
                            {{
                              t('capture.guide.upstreamErrorTitle', {
                                proxy: capture.status.active_upstream_proxy,
                              })
                            }}
                          </span>
                          <button
                            type="button"
                            class="row-dismiss-btn"
                            :aria-label="t('notifications.dismissForSession')"
                            :title="t('notifications.dismissForSession')"
                            @click="capture.dismissUpstreamErrorBanner()"
                          >
                            <X :size="12" aria-hidden="true" />
                          </button>
                        </div>
                        <p class="row-desc">
                          {{
                            t('capture.guide.upstreamErrorDesc', {
                              detail: capture.status.upstream_proxy_error,
                            })
                          }}
                        </p>
                        <div class="row-actions">
                          <button
                            type="button"
                            class="notif-action-btn"
                            :disabled="capture.busy"
                            @click="executeSwitchUpstreamToDirect(t)"
                          >
                            {{ t('capture.guide.switchDirectBtn') }}
                          </button>
                          <button
                            v-if="capture.settings.upstream_proxy_mode !== 'manual'"
                            type="button"
                            class="notif-action-btn"
                            :disabled="capture.busy"
                            @click="executeRedetectUpstream(t)"
                          >
                            <RotateCcw :size="11" aria-hidden="true" />
                            <span>{{ t('capture.guide.redetectUpstreamBtn') }}</span>
                          </button>
                          <button
                            type="button"
                            class="notif-action-btn"
                            @click="openCaptureSettings()"
                          >
                            {{ t('capture.guide.openProxySettingsBtn') }}
                          </button>
                        </div>
                      </div>
                    </article>

                    <!-- 3. TUN Override Warning -->
                    <article
                      v-if="hasTunOverride"
                      class="live-row"
                      data-testid="notif-live-tun-override"
                    >
                      <AlertTriangle :size="14" class="row-icon row-icon--warning" aria-hidden="true" />
                      <div class="row-body">
                        <div class="row-head">
                          <span class="row-title">
                            {{
                              t('capture.guide.tunOverrideTitle', {
                                iface: capture.status.sys_proxy_override_interface,
                              })
                            }}
                          </span>
                          <button
                            type="button"
                            class="row-dismiss-btn"
                            :aria-label="t('notifications.dismissForSession')"
                            :title="t('notifications.dismissForSession')"
                            @click="capture.dismissTunBanner()"
                          >
                            <X :size="12" aria-hidden="true" />
                          </button>
                        </div>
                        <p class="row-desc">{{ t('capture.guide.tunOverrideDesc') }}</p>
                        <div class="row-actions">
                          <button
                            v-if="topTunCandidate"
                            type="button"
                            class="notif-action-btn"
                            :disabled="capture.busy"
                            @click="executeApplyTunUpstream(topTunCandidate.url, t)"
                          >
                            <span>{{ t('capture.guide.applyTunUpstreamBtn', { proxy: topTunCandidate.url }) }}</span>
                          </button>
                          <button
                            type="button"
                            class="notif-action-btn"
                            :disabled="capture.busy"
                            @click="executeLaunchCaptureBrowser(t)"
                          >
                            <ExternalLink :size="11" aria-hidden="true" />
                            <span>{{ t('capture.guide.launchBrowserNowBtn') }}</span>
                          </button>
                          <button
                            type="button"
                            class="notif-action-btn"
                            :disabled="capture.busy"
                            @click="executeLaunchCaptureTerminal(t)"
                          >
                            <Terminal :size="11" aria-hidden="true" />
                            <span>{{ t('capture.guide.launchTerminalNowBtn') }}</span>
                          </button>
                        </div>
                      </div>
                    </article>

                    <!-- 3b. Proxy Restore Ownership Skipped Notice -->
                    <article
                      v-if="hasProxyRestoreSkipped"
                      class="live-row"
                      data-testid="notif-live-proxy-restore-skipped"
                    >
                      <Globe :size="14" class="row-icon row-icon--info" aria-hidden="true" />
                      <div class="row-body">
                        <div class="row-head">
                          <span class="row-title">{{ t('capture.guide.proxyRestoreSkippedTitle') }}</span>
                        </div>
                        <p class="row-desc">
                          {{
                            t('capture.toast.proxyRestoreSkipped', {
                              reason: capture.status.proxy_restore_skipped_reason ?? '',
                            })
                          }}
                        </p>
                        <div class="row-actions">
                          <button
                            type="button"
                            class="notif-action-btn"
                            @click="openCaptureSettings()"
                          >
                            {{ t('capture.guide.openProxySettingsBtn') }}
                          </button>
                        </div>
                      </div>
                    </article>

                    <!-- 4. System Proxy Off Guidance -->
                    <article
                      v-if="hasSysProxyOff"
                      class="live-row"
                      data-testid="notif-live-sysproxy-off"
                    >
                      <Globe :size="14" class="row-icon row-icon--info" aria-hidden="true" />
                      <div class="row-body">
                        <div class="row-head">
                          <span class="row-title">
                            {{
                              t('capture.guide.sysProxyOffTitle', {
                                host: capture.status.bind_host,
                                port: capture.status.port,
                              })
                            }}
                          </span>
                          <button
                            type="button"
                            class="row-dismiss-btn"
                            :aria-label="t('notifications.dismissForSession')"
                            :title="t('notifications.dismissForSession')"
                            @click="capture.dismissSysProxyOffBanner()"
                          >
                            <X :size="12" aria-hidden="true" />
                          </button>
                        </div>
                        <p class="row-desc">{{ t('capture.guide.sysProxyOffDesc') }}</p>
                        <div class="row-actions">
                          <button
                            type="button"
                            class="notif-action-btn"
                            :disabled="capture.busy"
                            @click="executeStartAndEnableSystemProxy(t)"
                          >
                            {{ t('capture.guide.enableSysProxyBtn') }}
                          </button>
                          <button
                            type="button"
                            class="notif-action-btn"
                            :disabled="capture.busy"
                            @click="executeLaunchCaptureBrowser(t)"
                          >
                            {{ t('capture.guide.launchBrowserNowBtn') }}
                          </button>
                          <button
                            type="button"
                            class="notif-action-btn"
                            @click="executeCopyTerminalProxyCmd(t)"
                          >
                            {{ t('capture.guide.copyEnvBtn') }}
                          </button>
                        </div>
                      </div>
                    </article>

                    <!-- 5. HTTP-Only Warning -->
                    <article
                      v-if="hasHttpOnly"
                      class="live-row"
                      data-testid="notif-live-http-only"
                    >
                      <ShieldAlert :size="14" class="row-icon row-icon--warning" aria-hidden="true" />
                      <div class="row-body">
                        <div class="row-head">
                          <span class="row-title">
                            {{
                              capture.settings.https_decrypt_mode === 'http_only'
                                ? t('capture.guide.httpOnlyManualTitle')
                                : t('capture.guide.httpOnlyTitle')
                            }}
                          </span>
                          <button
                            type="button"
                            class="row-dismiss-btn"
                            :aria-label="t('notifications.dismissForSession')"
                            :title="t('notifications.dismissForSession')"
                            @click="capture.dismissHttpOnlyBanner()"
                          >
                            <X :size="12" aria-hidden="true" />
                          </button>
                        </div>
                        <p class="row-desc">
                          {{
                            capture.settings.https_decrypt_mode === 'http_only'
                              ? t('capture.guide.httpOnlyManualDesc')
                              : t('capture.guide.httpOnlyDesc')
                          }}
                        </p>
                        <div
                          v-if="capture.settings.https_decrypt_mode !== 'http_only'"
                          class="row-actions"
                        >
                          <button
                            type="button"
                            class="notif-action-btn"
                            @click="openCaptureCertGuide()"
                          >
                            {{ t('capture.guide.openCertGuideBtn') }}
                          </button>
                          <button
                            type="button"
                            class="notif-action-btn"
                            @click="executeRecheckCaTrust(t)"
                          >
                            {{ t('capture.guide.recheckTrustBtn') }}
                          </button>
                        </div>
                      </div>
                    </article>

                    <!-- 6. External Disk Change Conflict -->
                    <article
                      v-if="hasExternalConflict"
                      class="live-row"
                      data-testid="notif-live-external-conflict"
                    >
                      <AlertTriangle :size="14" class="row-icon row-icon--warning" aria-hidden="true" />
                      <div class="row-body">
                        <div class="row-head">
                          <span class="row-title">{{ t('workbench.externalReloadTitle') }}</span>
                          <span class="row-meta">{{ sourceLabel('workspace') }}</span>
                        </div>
                        <p class="row-desc">
                          {{ t('workbench.externalReloadDesc', { paths: externalConflictPaths }) }}
                        </p>
                        <div class="row-actions">
                          <button
                            type="button"
                            class="notif-action-btn"
                            :disabled="reloadingExternal"
                            @click="handleAcceptExternalReload"
                          >
                            <RefreshCw :size="11" aria-hidden="true" />
                            <span>{{ t('workbench.externalReloadAccept') }}</span>
                          </button>
                          <button
                            type="button"
                            class="notif-action-btn"
                            :disabled="reloadingExternal"
                            @click="handleDismissExternalReload"
                          >
                            {{ t('workbench.externalReloadKeep') }}
                          </button>
                        </div>
                      </div>
                    </article>

                    <!-- 7. Mock Project Parse Errors (Collapsible Group) -->
                    <article
                      v-if="mockParseErrors.length > 0"
                      class="live-row live-row--group"
                      data-testid="notif-live-parse-mock"
                    >
                      <div class="parse-group-head">
                        <button
                          type="button"
                          class="parse-group-toggle"
                          :aria-expanded="expandedParseDomains.mock_project"
                          @click="toggleParseDomain('mock_project')"
                        >
                          <ChevronDown
                            v-if="expandedParseDomains.mock_project"
                            :size="13"
                            aria-hidden="true"
                          />
                          <ChevronRight v-else :size="13" aria-hidden="true" />
                          <FileWarning :size="14" class="row-icon row-icon--error" aria-hidden="true" />
                          <span class="row-title truncate">{{ mockDomainLabel }}</span>
                          <span class="error-count-pill sm-mono">
                            {{ t('notifications.parseCountBadge', { n: mockParseErrors.length }) }}
                          </span>
                        </button>
                        <button
                          type="button"
                          class="notif-action-btn"
                          :disabled="reloadingDomain === 'mock_project' || !workspace.activeWorkspaceId"
                          @click="handleReloadDomain('mock_project', false)"
                        >
                          <RefreshCw :size="11" aria-hidden="true" />
                          <span>{{ t('parseErrors.reloadWorkspace') }}</span>
                        </button>
                      </div>

                      <div
                        v-if="confirmDiscardDomain === 'mock_project'"
                        class="inline-warn-strip"
                      >
                        <span>{{ t('workbench.parseErrorReloadDirtyWarn') }}</span>
                        <div class="row-actions">
                          <button
                            type="button"
                            class="notif-action-btn notif-action-btn--danger"
                            :disabled="reloadingDomain === 'mock_project'"
                            @click="handleReloadDomain('mock_project', true)"
                          >
                            {{ t('workbench.parseErrorForceReload') }}
                          </button>
                          <button
                            type="button"
                            class="notif-action-btn"
                            @click="confirmDiscardDomain = null"
                          >
                            {{ t('modals.cancel') }}
                          </button>
                        </div>
                      </div>

                      <div
                        v-if="reloadErrorByDomain.mock_project"
                        class="inline-error-strip"
                        role="alert"
                      >
                        {{ reloadErrorByDomain.mock_project }}
                      </div>

                      <div v-if="expandedParseDomains.mock_project" class="parse-error-list">
                        <div
                          v-for="(item, idx) in mockParseErrors"
                          :key="`mock:${item.relative_path}:${idx}`"
                          class="parse-error-item"
                        >
                          <div class="parse-error-top">
                            <span class="parse-error-path sm-mono">{{ item.relative_path }}</span>
                            <span class="parse-error-code sm-mono">{{ item.error.code }}</span>
                          </div>
                          <p class="row-desc">
                            {{ formatHostError(item.error, workbench.locale) }}
                          </p>
                          <pre
                            v-if="item.error.details"
                            class="parse-error-details sm-mono"
                          >{{ item.error.details }}</pre>
                        </div>
                      </div>
                    </article>

                    <!-- 8. Personal Requests Parse Errors (Collapsible Group) -->
                    <article
                      v-if="personalParseErrors.length > 0"
                      class="live-row live-row--group"
                      data-testid="notif-live-parse-personal"
                    >
                      <div class="parse-group-head">
                        <button
                          type="button"
                          class="parse-group-toggle"
                          :aria-expanded="expandedParseDomains.personal_requests"
                          @click="toggleParseDomain('personal_requests')"
                        >
                          <ChevronDown
                            v-if="expandedParseDomains.personal_requests"
                            :size="13"
                            aria-hidden="true"
                          />
                          <ChevronRight v-else :size="13" aria-hidden="true" />
                          <FileWarning :size="14" class="row-icon row-icon--error" aria-hidden="true" />
                          <span class="row-title truncate">
                            {{ t('notifications.parseGroupPersonal') }}
                          </span>
                          <span class="error-count-pill sm-mono">
                            {{
                              t('notifications.parseCountBadge', { n: personalParseErrors.length })
                            }}
                          </span>
                        </button>
                        <button
                          type="button"
                          class="notif-action-btn"
                          :disabled="reloadingDomain === 'personal_requests'"
                          @click="handleReloadDomain('personal_requests', false)"
                        >
                          <RefreshCw :size="11" aria-hidden="true" />
                          <span>{{ t('parseErrors.reloadWorkspace') }}</span>
                        </button>
                      </div>

                      <div
                        v-if="confirmDiscardDomain === 'personal_requests'"
                        class="inline-warn-strip"
                      >
                        <span>{{ t('workbench.parseErrorReloadDirtyWarn') }}</span>
                        <div class="row-actions">
                          <button
                            type="button"
                            class="notif-action-btn notif-action-btn--danger"
                            :disabled="reloadingDomain === 'personal_requests'"
                            @click="handleReloadDomain('personal_requests', true)"
                          >
                            {{ t('workbench.parseErrorForceReload') }}
                          </button>
                          <button
                            type="button"
                            class="notif-action-btn"
                            @click="confirmDiscardDomain = null"
                          >
                            {{ t('modals.cancel') }}
                          </button>
                        </div>
                      </div>

                      <div
                        v-if="reloadErrorByDomain.personal_requests"
                        class="inline-error-strip"
                        role="alert"
                      >
                        {{ reloadErrorByDomain.personal_requests }}
                      </div>

                      <div v-if="expandedParseDomains.personal_requests" class="parse-error-list">
                        <div
                          v-for="(item, idx) in personalParseErrors"
                          :key="`personal:${item.relative_path}:${idx}`"
                          class="parse-error-item"
                        >
                          <div class="parse-error-top">
                            <span class="parse-error-path sm-mono">{{ item.relative_path }}</span>
                            <span class="parse-error-code sm-mono">{{ item.error.code }}</span>
                          </div>
                          <p class="row-desc">
                            {{ formatHostError(item.error, workbench.locale) }}
                          </p>
                          <pre
                            v-if="item.error.details"
                            class="parse-error-details sm-mono"
                          >{{ item.error.details }}</pre>
                        </div>
                      </div>
                    </article>
                  </div>
                </section>

                <!-- Recent Issue History (Minimal Hairline Feed — Zero Red Box Wall) -->
                <section v-if="notifications.issueHistory.length > 0" class="notif-section">
                  <div class="notif-feed">
                    <article
                      v-for="item in notifications.issueHistory"
                      :key="item.id"
                      class="feed-row"
                      :class="{
                        'is-expandable': item.count > 1,
                        'is-expanded': isHistoryExpanded(item.id),
                        'is-unread': !item.read,
                        'is-read': item.read,
                      }"
                    >
                      <span
                        class="unread-dot"
                        :class="[`unread-dot--${item.level}`, { 'is-read': item.read }]"
                        :aria-label="!item.read ? t('notifications.unreadBadgeAria') : undefined"
                        :aria-hidden="item.read ? 'true' : undefined"
                      />
                      <component
                        :is="levelIcon(item.level)"
                        :size="14"
                        class="row-icon"
                        :class="`row-icon--${item.level}`"
                        aria-hidden="true"
                      />
                      <div class="row-body" @click="toggleHistoryExpand(item.id, item.count)">
                        <div class="row-head">
                          <span class="row-title" :class="{ 'is-break-all': shouldBreakAllText(item.title) }" :title="item.title">{{ item.title }}</span>
                          <button
                            v-if="item.count > 1"
                            type="button"
                            class="repeat-pill repeat-pill--btn sm-mono"
                            :aria-expanded="isHistoryExpanded(item.id)"
                            :title="
                              isHistoryExpanded(item.id)
                                ? t('notifications.collapseOccurrences')
                                : t('notifications.expandOccurrences')
                            "
                            data-testid="notification-repeat-toggle"
                            @click.stop="toggleHistoryExpand(item.id, item.count)"
                          >
                            <span>×{{ item.count > 99 ? '99+' : item.count }}</span>
                            <ChevronDown
                              v-if="isHistoryExpanded(item.id)"
                              :size="11"
                              aria-hidden="true"
                            />
                            <ChevronRight v-else :size="11" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            class="row-dismiss-btn row-mark-read-btn"
                            :class="{ 'is-hidden': item.read }"
                            :tabindex="item.read ? -1 : 0"
                            :aria-hidden="item.read ? 'true' : undefined"
                            :aria-label="t('notifications.markRead')"
                            :title="t('notifications.markRead')"
                            data-testid="notification-mark-read"
                            @click.stop="notifications.markItemRead(item.id)"
                          >
                            <Check :size="12" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            class="row-dismiss-btn"
                            :aria-label="t('notifications.removeEntry')"
                            :title="t('notifications.removeEntry')"
                            @click.stop="handleRemoveHistoryItem(item.id)"
                          >
                            <X :size="12" aria-hidden="true" />
                          </button>
                        </div>
                        <p v-if="item.detail" class="row-desc" :class="{ 'is-break-all': shouldBreakAllText(item.detail) }" :title="item.detail">{{ item.detail }}</p>
                        <div class="row-foot">
                          <span class="row-meta sm-tabular">
                            {{ sourceLabel(item.source) }} ·
                            <span class="sm-mono">{{ formatClock(item.createdAt) }}</span>
                          </span>
                          <div v-if="item.actions && item.actions.length > 0" class="row-actions">
                            <button
                              v-for="action in item.actions"
                              :key="action.id"
                              type="button"
                              :class="actionBtnClass(action.variant)"
                              :title="action.title || action.label"
                              @click.stop="handleHistoryAction(item.id, action)"
                            >
                              {{ action.label }}
                            </button>
                          </div>
                        </div>
                        <div
                          v-if="item.count > 1 && isHistoryExpanded(item.id)"
                          class="occurrence-list"
                          data-testid="notification-occurrence-list"
                          @click.stop
                        >
                          <div
                            v-for="(ts, idx) in item.occurrences"
                            :key="`${item.id}-occ-${idx}-${ts}`"
                            class="occurrence-row"
                            tabindex="0"
                            @mouseenter="showOccurrenceTooltip($event, item, ts, item.count - idx)"
                            @mouseleave="scheduleHideOccurrenceTooltip"
                            @focus="showOccurrenceTooltip($event, item, ts, item.count - idx)"
                            @blur="hideOccurrenceTooltipNow"
                          >
                            <span class="occurrence-index sm-mono">#{{ item.count - idx }}</span>
                            <span class="occurrence-time sm-mono">{{ formatClock(ts) }}</span>
                            <span class="occurrence-meta truncate">{{ sourceLabel(item.source) }} · {{ item.title }}</span>
                          </div>
                          <div
                            v-if="item.count > item.occurrences.length"
                            class="occurrence-truncated"
                          >
                            {{ t('notifications.occurrencesTruncatedHint', { max: item.occurrences.length }) }}
                          </div>
                        </div>
                      </div>
                    </article>
                  </div>
                </section>
              </div>
            </template>

            <!-- Tab 2: General Info History (Minimal Hairline Feed) -->
            <template v-else>
              <div v-if="notifications.infoHistory.length === 0" class="sm-empty-state notif-empty">
                <Bell :size="24" class="muted-icon" aria-hidden="true" />
                <span class="empty-title">{{ t('notifications.emptyInfoTitle') }}</span>
                <span class="empty-desc">{{ t('notifications.emptyInfoDesc') }}</span>
              </div>

              <div v-else class="notif-feed">
                <article
                  v-for="item in notifications.infoHistory"
                  :key="item.id"
                  class="feed-row"
                  :class="{
                    'is-expandable': item.count > 1,
                    'is-expanded': isHistoryExpanded(item.id),
                    'is-unread': !item.read,
                    'is-read': item.read,
                  }"
                >
                  <span
                    class="unread-dot"
                    :class="[`unread-dot--${item.level}`, { 'is-read': item.read }]"
                    :aria-label="!item.read ? t('notifications.unreadBadgeAria') : undefined"
                    :aria-hidden="item.read ? 'true' : undefined"
                  />
                  <component
                    :is="levelIcon(item.level)"
                    :size="14"
                    class="row-icon"
                    :class="`row-icon--${item.level}`"
                    aria-hidden="true"
                  />
                  <div class="row-body" @click="toggleHistoryExpand(item.id, item.count)">
                    <div class="row-head">
                      <span class="row-title" :class="{ 'is-break-all': shouldBreakAllText(item.title) }" :title="item.title">{{ item.title }}</span>
                      <button
                        v-if="item.count > 1"
                        type="button"
                        class="repeat-pill repeat-pill--btn sm-mono"
                        :aria-expanded="isHistoryExpanded(item.id)"
                        :title="
                          isHistoryExpanded(item.id)
                            ? t('notifications.collapseOccurrences')
                            : t('notifications.expandOccurrences')
                        "
                        data-testid="notification-repeat-toggle"
                        @click.stop="toggleHistoryExpand(item.id, item.count)"
                      >
                        <span>×{{ item.count > 99 ? '99+' : item.count }}</span>
                        <ChevronDown
                          v-if="isHistoryExpanded(item.id)"
                          :size="11"
                          aria-hidden="true"
                        />
                        <ChevronRight v-else :size="11" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        class="row-dismiss-btn row-mark-read-btn"
                        :class="{ 'is-hidden': item.read }"
                        :tabindex="item.read ? -1 : 0"
                        :aria-hidden="item.read ? 'true' : undefined"
                        :aria-label="t('notifications.markRead')"
                        :title="t('notifications.markRead')"
                        data-testid="notification-mark-read"
                        @click.stop="notifications.markItemRead(item.id)"
                      >
                        <Check :size="12" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        class="row-dismiss-btn"
                        :aria-label="t('notifications.removeEntry')"
                        :title="t('notifications.removeEntry')"
                        @click.stop="handleRemoveHistoryItem(item.id)"
                      >
                        <X :size="12" aria-hidden="true" />
                      </button>
                    </div>
                    <p v-if="item.detail" class="row-desc" :class="{ 'is-break-all': shouldBreakAllText(item.detail) }" :title="item.detail">{{ item.detail }}</p>
                    <div class="row-foot">
                      <span class="row-meta sm-tabular">
                        {{ sourceLabel(item.source) }} ·
                        <span class="sm-mono">{{ formatClock(item.createdAt) }}</span>
                      </span>
                      <div v-if="item.actions && item.actions.length > 0" class="row-actions">
                        <button
                          v-for="action in item.actions"
                          :key="action.id"
                          type="button"
                          :class="actionBtnClass(action.variant)"
                          :title="action.title || action.label"
                          @click.stop="handleHistoryAction(item.id, action)"
                        >
                          {{ action.label }}
                        </button>
                      </div>
                    </div>
                    <div
                      v-if="item.count > 1 && isHistoryExpanded(item.id)"
                      class="occurrence-list"
                      data-testid="notification-occurrence-list"
                      @click.stop
                    >
                      <div
                        v-for="(ts, idx) in item.occurrences"
                        :key="`${item.id}-occ-${idx}-${ts}`"
                        class="occurrence-row"
                        tabindex="0"
                        @mouseenter="showOccurrenceTooltip($event, item, ts, item.count - idx)"
                        @mouseleave="scheduleHideOccurrenceTooltip"
                        @focus="showOccurrenceTooltip($event, item, ts, item.count - idx)"
                        @blur="hideOccurrenceTooltipNow"
                      >
                        <span class="occurrence-index sm-mono">#{{ item.count - idx }}</span>
                        <span class="occurrence-time sm-mono">{{ formatClock(ts) }}</span>
                        <span class="occurrence-meta truncate">{{ sourceLabel(item.source) }} · {{ item.title }}</span>
                      </div>
                      <div
                        v-if="item.count > item.occurrences.length"
                        class="occurrence-truncated"
                      >
                        {{ t('notifications.occurrencesTruncatedHint', { max: item.occurrences.length }) }}
                      </div>
                    </div>
                  </div>
                </article>
              </div>
            </template>
          </div>
        </aside>
      </div>
    </Transition>

    <Transition name="occ-tooltip">
      <div
        v-if="occurrenceTooltip"
        ref="occurrenceTooltipRef"
        class="occ-hover-tooltip"
        :data-instant="occurrenceTooltipInstant ? 'true' : undefined"
        role="tooltip"
        data-testid="notification-occurrence-tooltip"
        :style="{ left: `${occurrenceTooltipPos.left}px`, top: `${occurrenceTooltipPos.top}px` }"
      >
        <div class="occ-hover-head">
          <span class="occ-hover-index sm-mono">#{{ occurrenceTooltip.ordinal }}</span>
          <span class="occ-hover-time sm-mono">{{ formatClock(occurrenceTooltip.ts) }}</span>
          <span class="occ-hover-source">{{ sourceLabel(occurrenceTooltip.source) }}</span>
        </div>
        <div class="occ-hover-title" :class="{ 'is-break-all': shouldBreakAllText(occurrenceTooltip.title) }">{{ occurrenceTooltip.title }}</div>
        <div v-if="occurrenceTooltip.detail" class="occ-hover-detail" :class="{ 'is-break-all': shouldBreakAllText(occurrenceTooltip.detail) }">
          {{ occurrenceTooltip.detail }}
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.notif-drawer-panel {
  width: 440px;
}

.notif-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 16px 16px 12px;
  flex-shrink: 0;
}

.drawer-heading {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
}

.drawer-title {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  color: var(--sm-wb-text);
  line-height: 1.3;
}

.drawer-subtitle {
  margin: 0;
  font-size: 11.5px;
  color: var(--sm-wb-text-muted);
  line-height: 1.4;
}

.notif-icon-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 26px;
  height: 26px;
  padding: 0;
  border: none;
  border-radius: var(--sm-wb-radius-sm);
  background: transparent;
  color: var(--sm-wb-text-muted);
  transition: background var(--sm-wb-ease), color var(--sm-wb-ease);
}

.notif-icon-btn:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

/* Linear / VS Code Style Underline Tabs */
.notif-tabs-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 0 16px;
  border-bottom: 1px solid var(--sm-wb-border);
  flex-shrink: 0;
}

.notif-tablist {
  display: flex;
  align-items: center;
  gap: 16px;
}

.notif-tab-btn {
  position: relative;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 34px;
  padding: 0 2px;
  border: none;
  background: transparent;
  color: var(--sm-wb-text-secondary);
  font-size: 12.5px;
  font-weight: 500;
  white-space: nowrap;
  transition: color var(--sm-wb-ease);
}

.notif-tab-btn::after {
  content: '';
  position: absolute;
  left: 0;
  right: 0;
  bottom: -1px;
  height: 2px;
  background: transparent;
  border-radius: 1px;
  transition: background var(--sm-wb-ease);
}

.notif-tab-btn:hover {
  color: var(--sm-wb-text);
}

.notif-tab-btn.is-active {
  color: var(--sm-wb-text);
  font-weight: 600;
}

.notif-tab-btn.is-active::after {
  background: var(--sm-wb-accent);
}

.notif-tab-count {
  font-size: 11px;
  font-weight: 500;
  color: var(--sm-wb-text-muted);
}

.notif-tab-count.is-unread-danger {
  color: var(--sm-wb-danger);
  font-weight: 600;
}

.notif-tab-count.is-unread-info {
  color: var(--sm-wb-accent);
  font-weight: 600;
}

.notif-tab-btn.is-active .notif-tab-count {
  color: var(--sm-wb-text-secondary);
}

.notif-tab-btn.is-active .notif-tab-count.is-unread-danger {
  color: var(--sm-wb-danger);
}

.notif-tab-btn.is-active .notif-tab-count.is-unread-info {
  color: var(--sm-wb-accent);
}

.notif-tabs-actions {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  flex-shrink: 0;
}

.notif-clear-btn {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 24px;
  padding: 0 6px;
  border: none;
  border-radius: var(--sm-wb-radius-sm);
  background: transparent;
  color: var(--sm-wb-text-muted);
  font-size: 11.5px;
  white-space: nowrap;
  transition: background var(--sm-wb-ease), color var(--sm-wb-ease);
}

.notif-clear-btn:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.drawer-content {
  flex: 1 1 auto;
  overflow-y: auto;
  padding: 12px 0 16px;
}

.notif-empty {
  padding: 48px 20px;
}

.ok-icon {
  color: var(--sm-wb-success);
}

.muted-icon {
  color: var(--sm-wb-text-muted);
}

.empty-title {
  font-size: 13px;
  font-weight: 500;
  color: var(--sm-wb-text);
}

.empty-desc {
  font-size: 12px;
  color: var(--sm-wb-text-secondary);
}

.section-stack {
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.notif-section {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.section-header {
  display: flex;
  align-items: baseline;
  gap: 6px;
  padding: 0 16px;
}

.section-title {
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.02em;
  color: var(--sm-wb-text-muted);
}

.section-count {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
}

.section-hint {
  margin-left: auto;
  font-size: 11px;
  color: var(--sm-wb-text-muted);
}

/* Live Active Group (Flat neutral surface, hairline dividers) */
.live-group {
  margin: 0 16px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  overflow: hidden;
}

.live-row {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  padding: 11px 12px;
  border-bottom: 1px solid var(--sm-wb-border-subtle);
}

.live-row:last-child {
  border-bottom: none;
}

.live-row--group {
  flex-direction: column;
  gap: 8px;
}

/* History Feed (Swiss Minimalist Hairline Rows — Zero Red Box Wall) */
.notif-feed {
  display: flex;
  flex-direction: column;
}

.feed-row {
  position: relative;
  display: flex;
  align-items: flex-start;
  gap: 9px;
  padding: 9px 16px;
  border-bottom: 1px solid var(--sm-wb-border-subtle);
  transition: background var(--sm-wb-ease);
}

.feed-row:last-child {
  border-bottom: none;
}

.feed-row:hover {
  background: var(--sm-wb-hover);
}

.row-icon {
  flex-shrink: 0;
  margin-top: 2px;
  color: var(--sm-wb-accent);
}

.row-icon--error {
  color: var(--sm-wb-danger);
}

.row-icon--warning {
  color: var(--sm-wb-warning);
}

.row-icon--success {
  color: var(--sm-wb-success);
}

.row-icon--info {
  color: var(--sm-wb-accent);
}

.row-body {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.row-head {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  min-width: 0;
}

.row-title {
  flex: 1 1 auto;
  min-width: 0;
  font-size: 12.5px;
  font-weight: 500;
  line-height: 1.45;
  color: var(--sm-wb-text);
  word-break: break-word;
}

.feed-row.is-read .row-title {
  color: var(--sm-wb-text-secondary);
}

.unread-dot {
  position: absolute;
  left: 6px;
  top: 15px;
  width: 5px;
  height: 5px;
  margin: 0;
  border-radius: var(--sm-wb-radius-pill);
  background: var(--sm-wb-accent);
  pointer-events: none;
  opacity: 1;
  transition: opacity var(--sm-wb-ease);
}

.unread-dot.is-read {
  opacity: 0;
}

.unread-dot--error {
  background: var(--sm-wb-danger);
}

.unread-dot--warning {
  background: var(--sm-wb-warning);
}

.unread-dot--success {
  background: var(--sm-wb-success);
}

.row-mark-read-btn.is-hidden {
  visibility: hidden;
  pointer-events: none;
}

.row-mark-read-btn:hover {
  color: var(--sm-wb-accent);
}

.feed-row.is-expandable .row-body {
  cursor: pointer;
}

.feed-row .row-title {
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
}

.feed-row .row-desc {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.feed-row.is-expanded .row-title {
  display: block;
  -webkit-line-clamp: unset;
  overflow: visible;
}

.feed-row.is-expanded .row-desc {
  white-space: pre-wrap;
  overflow: visible;
  text-overflow: clip;
  word-break: break-word;
}

.repeat-pill {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  gap: 2px;
  height: 18px;
  padding: 0 5px;
  margin-top: 1px;
  border-radius: var(--sm-wb-radius-pill);
  border: 1px solid transparent;
  background: var(--sm-wb-active);
  color: var(--sm-wb-text-secondary);
  font-size: 10px;
  font-weight: 600;
  line-height: 1;
}

.repeat-pill--btn {
  cursor: pointer;
  transition: background var(--sm-wb-ease), color var(--sm-wb-ease), border-color var(--sm-wb-ease);
}

.repeat-pill--btn:hover {
  border-color: var(--sm-wb-border-strong);
  background: var(--sm-wb-elevated);
  color: var(--sm-wb-text);
}

.occurrence-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin-top: 6px;
  padding-top: 6px;
  border-top: 1px solid var(--sm-wb-border-subtle);
}

.occurrence-row {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  padding: 2px 4px;
  border-radius: var(--sm-wb-radius-xs);
  font-size: 11px;
  line-height: 1.35;
  color: var(--sm-wb-text-secondary);
}

.occurrence-row:hover {
  background: var(--sm-wb-panel-alt);
}

.occurrence-row:focus-visible {
  outline: 1px solid var(--sm-wb-accent-border);
  outline-offset: -1px;
}

.occ-hover-tooltip {
  position: fixed;
  z-index: var(--sm-wb-z-tooltip);
  width: max-content;
  max-width: min(540px, calc(100vw - 24px));
  padding: 8px 10px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border-strong);
  background: var(--sm-wb-elevated);
  box-shadow: var(--sm-wb-shadow-popover);
  color: var(--sm-wb-text);
  pointer-events: none;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.occ-hover-head {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 10.5px;
  line-height: 1.3;
  color: var(--sm-wb-text-muted);
}

.occ-hover-time {
  color: var(--sm-wb-text-secondary);
}

.occ-hover-title {
  font-size: 12px;
  font-weight: 500;
  line-height: 1.45;
  color: var(--sm-wb-text);
  white-space: pre-wrap;
  word-break: break-word;
}

.occ-hover-detail {
  font-size: 11px;
  line-height: 1.45;
  color: var(--sm-wb-text-secondary);
  white-space: pre-wrap;
  word-break: break-word;
}

.occ-tooltip-enter-active,
.occ-tooltip-leave-active {
  transition: opacity var(--sm-wb-ease), transform var(--sm-wb-ease);
}

.occ-hover-tooltip[data-instant='true'] {
  transition: none;
}

.occ-tooltip-enter-from,
.occ-tooltip-leave-to {
  opacity: 0;
  transform: translateY(4px);
}

@media (prefers-reduced-motion: reduce) {
  .occ-tooltip-enter-active,
  .occ-tooltip-leave-active {
    transform: none;
    transition: opacity 90ms ease;
  }

  .occ-tooltip-enter-from,
  .occ-tooltip-leave-to {
    transform: none;
  }
}

.occurrence-index {
  flex-shrink: 0;
  min-width: 24px;
  color: var(--sm-wb-text-muted);
}

.occurrence-time {
  flex-shrink: 0;
  color: var(--sm-wb-text-regular);
}

.occurrence-meta {
  flex: 1 1 auto;
  min-width: 0;
  color: var(--sm-wb-text-muted);
}

.occurrence-truncated {
  padding: 2px 4px 0;
  font-size: 10.5px;
  color: var(--sm-wb-text-muted);
}

.row-desc {
  margin: 0;
  font-size: 11.5px;
  line-height: 1.45;
  color: var(--sm-wb-text-secondary);
  word-break: break-word;
}

.row-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: 2px;
  flex-wrap: wrap;
}

.row-meta {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
  white-space: nowrap;
}

.row-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.notif-action-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 4px;
  min-width: 64px;
  height: 24px;
  padding: 0 9px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border-strong);
  background: var(--sm-wb-active);
  color: var(--sm-wb-text);
  font-size: 11px;
  font-weight: 500;
  line-height: 1;
  white-space: nowrap;
  transition: background var(--sm-wb-ease), color var(--sm-wb-ease), border-color var(--sm-wb-ease);
}

.notif-action-btn:hover:not(:disabled) {
  background: var(--sm-wb-hover);
  border-color: var(--sm-wb-accent-border);
  color: var(--sm-wb-accent);
}

.notif-action-btn:active:not(:disabled) {
  transform: scale(0.97);
}

.notif-action-btn--danger {
  border-color: var(--sm-wb-danger-border);
  background: var(--sm-wb-danger-soft);
  color: var(--sm-wb-danger);
}

.notif-action-btn--danger:hover:not(:disabled) {
  background: var(--sm-wb-danger-border);
  color: var(--sm-wb-text);
}

.row-dismiss-btn {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 20px;
  height: 20px;
  padding: 0;
  margin-top: -1px;
  border: none;
  border-radius: var(--sm-wb-radius-xs);
  background: transparent;
  color: var(--sm-wb-text-muted);
  opacity: 0.45;
  transition: opacity var(--sm-wb-ease), background var(--sm-wb-ease), color var(--sm-wb-ease);
}

.feed-row:hover .row-dismiss-btn,
.live-row:hover .row-dismiss-btn,
.row-dismiss-btn:focus-visible {
  opacity: 1;
}

.row-dismiss-btn:hover {
  background: var(--sm-wb-active);
  color: var(--sm-wb-text);
}

.parse-group-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
}

.parse-group-toggle {
  flex: 1 1 auto;
  min-width: 0;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 4px;
  margin-left: -4px;
  border: none;
  border-radius: var(--sm-wb-radius-xs);
  background: transparent;
  color: var(--sm-wb-text-secondary);
  text-align: left;
}

.parse-group-toggle:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.parse-group-toggle .row-icon {
  margin-top: 0;
}

.error-count-pill {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  height: 17px;
  padding: 0 5px;
  border-radius: var(--sm-wb-radius-pill);
  background: var(--sm-wb-danger-soft);
  color: var(--sm-wb-danger);
  font-size: 10.5px;
  font-weight: 600;
  line-height: 1;
  white-space: nowrap;
}

.inline-warn-strip,
.inline-error-strip {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 8px 10px;
  border-radius: var(--sm-wb-radius-sm);
  font-size: 11.5px;
  line-height: 1.45;
}

.inline-warn-strip {
  background: var(--sm-wb-warning-soft);
  color: var(--sm-wb-warning);
}

.inline-error-strip {
  background: var(--sm-wb-danger-soft);
  color: var(--sm-wb-danger);
}

.parse-error-list {
  display: flex;
  flex-direction: column;
  border-top: 1px solid var(--sm-wb-border-subtle);
}

.parse-error-item {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 9px 2px 9px 18px;
  border-bottom: 1px solid var(--sm-wb-border-subtle);
}

.parse-error-item:last-child {
  border-bottom: none;
  padding-bottom: 2px;
}

.parse-error-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.parse-error-path {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--sm-wb-text);
  word-break: break-all;
}

.parse-error-code {
  padding: 1px 5px;
  border-radius: var(--sm-wb-radius-xs);
  background: var(--sm-wb-active);
  color: var(--sm-wb-text-secondary);
  font-size: 10.5px;
  font-weight: 500;
}

.parse-error-details {
  margin: 0;
  padding: 6px 8px;
  border-radius: var(--sm-wb-radius-xs);
  background: var(--sm-wb-bg);
  color: var(--sm-wb-text-secondary);
  font-size: 11px;
  line-height: 1.45;
  white-space: pre-wrap;
  word-break: break-word;
}

.truncate {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.is-break-all {
  word-break: break-all;
  overflow-wrap: anywhere;
}
</style>
