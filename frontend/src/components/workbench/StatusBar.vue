<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  Activity,
  AlertTriangle,
  ArrowUpCircle,
  Bell,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Folder,
  Play,
  Radar,
  Save,
  Send,
  Server,
  Square,
  Terminal,
} from 'lucide-vue-next'
import LiveTrafficDrawer from '../traffic/LiveTrafficDrawer.vue'
import OutboundConsoleDrawer from '../traffic/OutboundConsoleDrawer.vue'
import { hostClient } from '../../services/hostClient.ts'
import { useCaptureStore } from '../../stores/capture.ts'
import { useDebugStore } from '../../stores/debug.ts'
import { useLoadStore } from '../../stores/load.ts'
import { useNotificationsStore } from '../../stores/notifications.ts'
import { PERSONAL_REQUEST_SCOPE, useRequestsStore } from '../../stores/requests.ts'
import { useStorageStore } from '../../stores/storage.ts'
import { useTabsStore } from '../../stores/tabs.ts'
import { useUpdaterStore } from '../../stores/updater.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import { useWorkspaceStore } from '../../stores/workspace.ts'
import { protocolDisplayBadge } from '../../utils/apiDraft.ts'
import { formatHostError } from '../../utils/hostError.ts'
import { formatShortcut } from '../../utils/shortcut.ts'
import {
  collectUnsavedTargets,
  formatUnsavedTargetSummary,
  groupUnsavedTargetsByModule,
  type UnsavedTarget,
  type UnsavedTargetGroup,
  type UnsavedTargetModule,
} from '../../utils/unsavedTargets.ts'
import { formatDisplayPath } from '../../utils/workspacePath.ts'

const { t } = useI18n()
const workbench = useWorkbenchStore()
const workspace = useWorkspaceStore()
const storage = useStorageStore()
const capture = useCaptureStore()
const load = useLoadStore()
const notifications = useNotificationsStore()
const requests = useRequestsStore()
const debug = useDebugStore()
const tabs = useTabsStore()
const updater = useUpdaterStore()

const unsavedTargets = computed<UnsavedTarget[]>(() =>
  collectUnsavedTargets({
    tabs: tabs.tabs,
    savedRequests: requests.activeRequests,
    dirtyRequestIds: requests.dirtyRequestIds,
    requestsIsDirty: requests.isDirty,
    workspaceIsDirty: workspace.isDirty,
    workspaceRequestsDirty: workspace.requestsDirty,
    activeWorkspaceName: workspace.activeWorkspace?.record.name,
    labels: {
      apiCollection: t('statusBar.unsavedApiCollection'),
      mockWorkspace: t('statusBar.unsavedMockWorkspace'),
      collectionBadge: t('statusBar.unsavedBadgeCollection'),
      collectionSublabel: t('statusBar.unsavedCollectionSublabel'),
      mockConfigBadge: t('statusBar.unsavedBadgeConfig'),
    },
  }),
)

const unsavedTargetGroups = computed<UnsavedTargetGroup[]>(() =>
  groupUnsavedTargetsByModule(unsavedTargets.value),
)

function unsavedModuleLabel(module: UnsavedTargetModule): string {
  return module === 'mock_service'
    ? t('workbench.moduleMockService')
    : t('workbench.moduleApiCaller')
}

const unsavedMenuOpen = ref(false)
const unsavedAnchorRef = ref<HTMLElement | null>(null)

const unsavedTooltip = computed(() => {
  const targets = unsavedTargets.value
  if (targets.length === 0) return ''
  if (targets.length === 1) {
    const first = targets[0]
    return t('statusBar.unsavedSingleServiceTooltip', {
      module: unsavedModuleLabel(first.module),
      name: formatUnsavedTargetSummary(first),
    })
  }
  const sep = workbench.locale === 'en-US' ? ', ' : '、'
  return t('statusBar.unsavedMultiTooltip', {
    n: targets.length,
    items: targets
      .map((item) => `[${unsavedModuleLabel(item.module)}] ${formatUnsavedTargetSummary(item)}`)
      .join(sep),
  })
})

function isUnsavedTargetActive(target: UnsavedTarget): boolean {
  if (target.tabId) {
    return workbench.activeModule === target.module && tabs.activeTabId === target.tabId
  }
  return workbench.activeModule === target.module
}

function navigateToUnsavedTarget(target: UnsavedTarget): void {
  unsavedMenuOpen.value = false
  workbench.setActiveModule(target.module)
  if (target.tabId && tabs.tabs.some((tab) => tab.id === target.tabId)) {
    tabs.setActiveTab(target.tabId)
    return
  }
  if (target.kind === 'saved_request' && target.requestId) {
    const req = requests.activeRequests.find((item) => item.id === target.requestId)
    if (req) {
      const opened = tabs.openRequestTab(PERSONAL_REQUEST_SCOPE, req)
      tabs.markTabDirty(opened.id, true)
    }
  }
}

function handleStatusDirtyClick(): void {
  const targets = unsavedTargets.value
  if (targets.length === 0) return
  if (targets.length === 1) {
    navigateToUnsavedTarget(targets[0])
    return
  }
  unsavedMenuOpen.value = !unsavedMenuOpen.value
}

function handleUnsavedOutsideClick(event: MouseEvent): void {
  if (!unsavedMenuOpen.value) return
  const target = event.target as Node | null
  if (unsavedAnchorRef.value && target && unsavedAnchorRef.value.contains(target)) return
  unsavedMenuOpen.value = false
}

function handleUnsavedKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape' && unsavedMenuOpen.value) {
    unsavedMenuOpen.value = false
  }
}

watch(
  () => unsavedTargets.value.length,
  (len) => {
    if (len <= 1) {
      unsavedMenuOpen.value = false
    }
  },
)

const hasDangerLiveIssue = computed(
  () =>
    Boolean(capture.status.stale_proxy_snapshot) ||
    (Boolean(capture.status.active_upstream_proxy) &&
      Boolean(capture.status.upstream_proxy_error) &&
      !capture.upstreamErrorBannerDismissed) ||
    workspace.parseErrors.length > 0 ||
    requests.parseErrors.length > 0 ||
    notifications.history.some((item) => item.level === 'error' && !item.read),
)

const statusIssueBadgeCount = computed(() => notifications.totalIssueBadgeCount)

const statusNotifToneClass = computed(() => {
  if (statusIssueBadgeCount.value > 0) {
    return hasDangerLiveIssue.value ? 'is-danger' : 'is-warning'
  }
  if (notifications.unreadInfoCount > 0) {
    return 'is-info'
  }
  return ''
})

const statusNotifDisplayCount = computed(() => {
  if (statusIssueBadgeCount.value > 0) return statusIssueBadgeCount.value
  if (notifications.unreadInfoCount > 0) return notifications.unreadInfoCount
  return 0
})

const statusNotifAriaLabel = computed(() => {
  if (statusIssueBadgeCount.value > 0) {
    return t('notifications.statusAriaIssues', { n: statusIssueBadgeCount.value })
  }
  if (notifications.unreadInfoCount > 0) {
    return t('notifications.statusAriaInfo', { n: notifications.unreadInfoCount })
  }
  return t('notifications.statusBtn')
})

const activeDrawerTab = ref<'traffic' | 'console'>('traffic')
const isResizing = ref(false)

function openDrawerOnTab(tab: 'traffic' | 'console'): void {
  if (workbench.trafficDrawerOpen && activeDrawerTab.value === tab) {
    workbench.toggleTrafficDrawer()
  } else {
    activeDrawerTab.value = tab
    if (!workbench.trafficDrawerOpen) {
      workbench.toggleTrafficDrawer()
    }
  }
}
let startY = 0
let startHeight = 0

const trafficShortcut = computed(() => formatShortcut('J'))

const runningMocks = computed(() => workspace.mockStatuses.filter((s) => s.running))

const runningPortsText = computed(() => {
  if (runningMocks.value.length === 0) return ''
  return runningMocks.value.map((s) => `:${s.port}`).join(', ')
})

const storagePath = computed(() => formatDisplayPath(storage.root))

async function handleOpenStorageRoot(): Promise<void> {
  try {
    await hostClient.storageOpenRoot()
  } catch (err: unknown) {
    notifications.notify({
      level: 'error',
      source: 'workspace',
      title: formatHostError(err, workbench.locale),
      durationMs: 4000,
    })
  }
}

const latestLoadTick = computed(() => {
  const ticks = load.liveTicks
  return ticks.length > 0 ? ticks[ticks.length - 1] : null
})

async function handleToggleCaptureFromStatus(): Promise<void> {
  const ok = await capture.toggleProxy()
  if (!ok && capture.lastError && workbench.activeModule !== 'traffic_capture') {
    notifications.notify({
      level: 'error',
      source: 'capture',
      title: formatHostError(capture.lastError, workbench.locale),
      durationMs: 4000,
    })
  }
}

function formatRps(rps: number): string {
  if (!Number.isFinite(rps) || rps < 0) return '0'
  return rps >= 100 ? String(Math.round(rps)) : rps.toFixed(1)
}

function handleOpenLoadRunner(): void {
  workbench.setActiveModule('load')
  if (load.activeRun?.plan_id) {
    load.selectPlan(load.activeRun.plan_id)
  }
}

function onDrawerResizeStart(event: MouseEvent): void {
  isResizing.value = true
  startY = event.clientY
  startHeight = workbench.trafficDrawerHeight
  document.addEventListener('mousemove', onDrawerResizeMove)
  document.addEventListener('mouseup', onDrawerResizeEnd)
}

function onDrawerResizeMove(event: MouseEvent): void {
  if (!isResizing.value) return
  const delta = startY - event.clientY
  workbench.setTrafficDrawerHeight(startHeight + delta)
}

function onDrawerResizeEnd(): void {
  isResizing.value = false
  document.removeEventListener('mousemove', onDrawerResizeMove)
  document.removeEventListener('mouseup', onDrawerResizeEnd)
}

onMounted(() => {
  document.addEventListener('mousedown', handleUnsavedOutsideClick)
  document.addEventListener('keydown', handleUnsavedKeydown)
})

onBeforeUnmount(() => {
  document.removeEventListener('mousedown', handleUnsavedOutsideClick)
  document.removeEventListener('keydown', handleUnsavedKeydown)
  document.removeEventListener('mousemove', onDrawerResizeMove)
  document.removeEventListener('mouseup', onDrawerResizeEnd)
})
</script>

<template>
  <div class="status-shell">
    <!-- Built-in Collapsible Live Traffic / Outbound Console Drawer -->
    <section
      v-if="workbench.trafficDrawerOpen"
      class="traffic-drawer"
      :style="{ height: `${workbench.trafficDrawerHeight}px` }"
      :aria-label="t('traffic.title')"
    >
      <div
        class="sm-split-handle sm-split-handle--horizontal traffic-resizer"
        :class="{ 'is-dragging': isResizing }"
        @mousedown.prevent="onDrawerResizeStart"
      />
      <div class="drawer-tabs-bar" role="tablist">
        <button
          type="button"
          role="tab"
          class="drawer-tab-btn"
          :class="{ 'is-active': activeDrawerTab === 'traffic' }"
          :aria-selected="activeDrawerTab === 'traffic'"
          @click="activeDrawerTab = 'traffic'"
        >
          <Activity :size="12" />
          <span>{{ t('statusBar.drawerTabTraffic') }}</span>
          <span class="drawer-tab-count sm-mono">{{ workbench.liveTraffic.length }}</span>
        </button>
        <button
          type="button"
          role="tab"
          class="drawer-tab-btn"
          :class="{ 'is-active': activeDrawerTab === 'console' }"
          :aria-selected="activeDrawerTab === 'console'"
          @click="activeDrawerTab = 'console'"
        >
          <Terminal :size="12" />
          <span>{{ t('statusBar.drawerTabConsole') }}</span>
          <span class="drawer-tab-count sm-mono">{{ debug.outboundConsole.length }}</span>
        </button>
      </div>
      <div class="drawer-body-wrap">
        <LiveTrafficDrawer v-if="activeDrawerTab === 'traffic'" />
        <OutboundConsoleDrawer v-else />
      </div>
    </section>

    <!-- Bottom 26px Status Bar -->
    <footer class="status-bar">
      <div class="status-left">
        <button
          type="button"
          class="status-btn status-path"
          :title="storagePath || t('menuBar.openFolder')"
          data-testid="status-storage-path"
          @click="handleOpenStorageRoot"
        >
          <Folder :size="12" class="status-icon" />
          <span class="sm-mono truncate">
            {{ storagePath || 'MengDeck' }}
          </span>
        </button>

        <span class="status-sep" aria-hidden="true" />

        <button
          type="button"
          class="status-btn status-mock-btn"
          :title="t('workbench.commandGoMockService')"
          @click="workbench.setActiveModule('mock_service')"
        >
          <span
            class="sm-status-dot"
            :class="{ 'sm-status-dot--running': runningMocks.length > 0 }"
          />
          <span>{{ t('workbench.statusMocksRunning', { n: runningMocks.length }) }}</span>
          <span v-if="runningPortsText" class="status-ports sm-mono">{{ runningPortsText }}</span>
        </button>

        <span class="status-sep" aria-hidden="true" />

        <div class="status-capture-group" data-testid="status-capture-group">
          <button
            type="button"
            class="status-btn status-capture-btn"
            :class="{
              'status-btn--danger': Boolean(capture.status.stale_proxy_snapshot),
              'is-running': capture.status.running,
            }"
            :title="t('capture.toolbar.statusTooltip')"
            data-testid="status-capture-btn"
            @click="workbench.setActiveModule('traffic_capture')"
          >
            <AlertTriangle v-if="capture.status.stale_proxy_snapshot" :size="12" />
            <Radar v-else :size="12" />
            <span v-if="capture.status.stale_proxy_snapshot">
              {{ t('capture.toolbar.statusStaleAlert') }}
            </span>
            <template v-else>
              <span class="sm-mono">
                {{
                  t('capture.toolbar.statusRunningCount', {
                    port: capture.status.port,
                    n: capture.status.total_captured,
                  })
                }}
              </span>
              <span v-if="capture.status.system_proxy_enabled" class="status-capture-tag">
                {{ t('capture.toolbar.statusSysProxy') }}
              </span>
              <span
                v-if="capture.status.pending_intercept_count > 0"
                class="status-paused-pill sm-mono"
              >
                {{
                  t('capture.toolbar.statusHeld', {
                    n: capture.status.pending_intercept_count,
                  })
                }}
              </span>
            </template>
          </button>
          <button
            type="button"
            class="status-btn status-capture-toggle"
            :disabled="capture.busy"
            :aria-label="
              capture.status.running
                ? t('capture.toolbar.stopProxy')
                : t('capture.toolbar.startProxy')
            "
            :title="
              capture.status.running
                ? t('capture.toolbar.stopProxy')
                : t('capture.toolbar.startProxy')
            "
            data-testid="status-capture-toggle"
            @click="handleToggleCaptureFromStatus"
          >
            <Square v-if="capture.status.running" :size="10" />
            <Play v-else :size="10" />
          </button>
        </div>

        <div v-if="unsavedTargets.length > 0" ref="unsavedAnchorRef" class="status-dirty-wrap">
          <button
            type="button"
            class="status-btn status-dirty-btn"
            :class="{ 'is-open': unsavedMenuOpen }"
            :title="unsavedTooltip"
            :aria-expanded="unsavedTargets.length > 1 ? unsavedMenuOpen : undefined"
            data-testid="status-unsaved-btn"
            @click="handleStatusDirtyClick"
          >
            <Save :size="12" aria-hidden="true" class="status-dirty-icon" />
            <template v-if="unsavedTargets.length === 1">
              <span class="status-dirty-service-tag">
                {{ unsavedModuleLabel(unsavedTargets[0].module) }}
              </span>
              <span class="status-dirty-label truncate">{{ unsavedTargets[0].label }}</span>
            </template>
            <template v-else>
              <span>{{ t('statusBar.unsavedCount', { n: unsavedTargets.length }) }}</span>
              <ChevronUp :size="11" aria-hidden="true" class="status-dirty-chevron" />
            </template>
          </button>

          <div
            v-if="unsavedMenuOpen && unsavedTargets.length > 1"
            v-popover-fit="{ align: 'left', gap: 6 }"
            class="status-unsaved-popover"
            role="menu"
            data-testid="status-unsaved-popover"
            @click.stop
          >
            <div class="status-unsaved-header">
              <span>{{ t('statusBar.unsavedPopoverHeading') }}</span>
              <span class="status-unsaved-total sm-mono">{{ unsavedTargets.length }}</span>
            </div>
            <div class="status-unsaved-list sm-scroll">
              <section
                v-for="group in unsavedTargetGroups"
                :key="group.module"
                class="status-unsaved-group"
                data-testid="status-unsaved-group"
              >
                <div class="status-unsaved-group-head">
                  <Server
                    v-if="group.module === 'mock_service'"
                    :size="12"
                    aria-hidden="true"
                    class="status-unsaved-group-icon"
                  />
                  <Send v-else :size="12" aria-hidden="true" class="status-unsaved-group-icon" />
                  <span class="status-unsaved-group-title truncate">
                    {{ unsavedModuleLabel(group.module) }}
                  </span>
                  <span class="status-unsaved-group-count sm-mono">{{ group.items.length }}</span>
                </div>
                <button
                  v-for="item in group.items"
                  :key="item.id"
                  type="button"
                  role="menuitem"
                  class="status-unsaved-item"
                  :class="{ 'is-active': isUnsavedTargetActive(item) }"
                  :title="item.sublabel || formatUnsavedTargetSummary(item)"
                  @click="navigateToUnsavedTarget(item)"
                >
                  <span class="status-unsaved-badge-slot">
                    <span
                      v-if="item.protocol"
                      class="sm-proto-badge sm-proto-badge--sm status-unsaved-badge"
                      :class="`sm-proto-badge--${protocolDisplayBadge(item.protocol, item.method).tone}`"
                    >
                      {{ protocolDisplayBadge(item.protocol, item.method).label }}
                    </span>
                    <span
                      v-else
                      class="sm-proto-badge sm-proto-badge--sm status-unsaved-badge status-unsaved-badge--service"
                      :class="`status-unsaved-badge--${item.module}`"
                    >
                      {{ item.badgeLabel || unsavedModuleLabel(item.module) }}
                    </span>
                  </span>
                  <span class="status-unsaved-item-main">
                    <span class="status-unsaved-item-title truncate">{{ item.label }}</span>
                    <span v-if="item.sublabel" class="status-unsaved-item-sub sm-mono truncate">
                      {{ item.sublabel }}
                    </span>
                  </span>
                  <span v-if="isUnsavedTargetActive(item)" class="status-unsaved-active-pill">
                    {{ t('statusBar.unsavedCurrentBadge') }}
                  </span>
                  <ChevronRight
                    v-else
                    :size="12"
                    aria-hidden="true"
                    class="status-unsaved-arrow"
                  />
                </button>
              </section>
            </div>
          </div>
        </div>
      </div>

      <div class="status-right">
        <button
          v-if="updater.hasAvailableUpdate && updater.latestVersion"
          type="button"
          class="status-btn status-update-btn"
          :title="t('about.updateAvailableTooltip', { version: `v${updater.latestVersion}` })"
          data-testid="status-update-available-btn"
          @click="workbench.setAboutModalOpen(true)"
        >
          <ArrowUpCircle :size="12" aria-hidden="true" />
          <span class="sm-mono-num">
            {{ t('about.updateBadgeAvailable', { version: `v${updater.latestVersion}` }) }}
          </span>
        </button>

        <button
          v-if="load.activeRun"
          type="button"
          class="status-btn status-load-btn"
          :title="t('statusBar.loadOpenTooltip')"
          @click="handleOpenLoadRunner"
        >
          <span class="sm-status-dot sm-status-dot--running" />
          <span class="sm-mono truncate status-load-plan">
            {{ t('statusBar.loadRunning', { plan: load.activeRun.plan_id }) }}
          </span>
          <span v-if="latestLoadTick" class="status-load-metrics sm-mono">
            {{
              t('statusBar.loadMetrics', {
                rps: formatRps(latestLoadTick.rps),
                vus: latestLoadTick.active_vus,
              })
            }}
          </span>
        </button>

        <button
          type="button"
          class="status-btn status-traffic-btn status-console-btn"
          :class="{ 'is-open': workbench.trafficDrawerOpen && activeDrawerTab === 'console' }"
          :aria-expanded="workbench.trafficDrawerOpen && activeDrawerTab === 'console'"
          :title="t('statusBar.drawerTabConsole')"
          @click="openDrawerOnTab('console')"
        >
          <Terminal :size="12" />
          <span>{{ t('statusBar.statusConsole', { n: debug.outboundConsole.length }) }}</span>
        </button>

        <button
          type="button"
          class="status-btn status-traffic-btn status-live-traffic-btn"
          :class="{ 'is-open': workbench.trafficDrawerOpen && activeDrawerTab === 'traffic' }"
          :aria-expanded="workbench.trafficDrawerOpen && activeDrawerTab === 'traffic'"
          :title="`${t('nav.traffic')} (${trafficShortcut})`"
          @click="openDrawerOnTab('traffic')"
        >
          <Activity :size="12" />
          <span>{{ t('workbench.statusLiveTraffic', { n: workbench.liveTraffic.length }) }}</span>
          <span v-if="workbench.liveTrafficPaused" class="status-paused-pill sm-mono">
            {{
              workbench.bufferedLiveTraffic.length > 0
                ? t('statusBar.trafficBufferedBadge', { n: workbench.bufferedLiveTraffic.length })
                : t('statusBar.trafficPausedBadge')
            }}
          </span>
          <kbd class="status-kbd sm-mono">{{ trafficShortcut }}</kbd>
          <ChevronDown v-if="workbench.trafficDrawerOpen" :size="12" />
          <ChevronUp v-else :size="12" />
        </button>

        <span class="status-sep" aria-hidden="true" />

        <button
          type="button"
          class="status-btn status-notif-btn"
          :class="[
            statusNotifToneClass,
            {
              'is-open': notifications.drawerOpen,
            },
          ]"
          :aria-expanded="notifications.drawerOpen"
          :aria-label="statusNotifAriaLabel"
          :title="statusNotifAriaLabel"
          data-testid="status-notifications-btn"
          @click="notifications.toggleDrawer()"
        >
          <span class="status-notif-icon-slot" aria-hidden="true">
            <span
              v-if="notifications.pulsing && statusIssueBadgeCount > 0"
              class="sm-status-dot status-notif-dot"
              :class="hasDangerLiveIssue ? 'sm-status-dot--danger-pulse' : 'sm-status-dot--warning-pulse'"
            />
            <Bell v-else :size="12" />
          </span>
          <span class="status-notif-label">{{ t('notifications.statusBtn') }}</span>
          <span
            class="status-notif-badge sm-mono"
            :class="statusNotifToneClass"
            data-testid="status-notifications-badge"
          >
            {{ statusNotifDisplayCount > 99 ? '99+' : statusNotifDisplayCount }}
          </span>
        </button>

        <span class="sm-sr-only" role="status" aria-atomic="true">
          {{ notifications.announcementText }}
        </span>
      </div>
    </footer>
  </div>
</template>

<style scoped>
.status-shell {
  flex: 0 0 auto;
  display: flex;
  flex-direction: column;
  user-select: none;
}

.traffic-drawer {
  position: relative;
  display: flex;
  flex-direction: column;
  background: var(--sm-wb-panel);
  border-top: 1px solid var(--sm-wb-border);
  min-height: 140px;
  max-height: 460px;
}

.traffic-resizer {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
}

.drawer-tabs-bar {
  display: flex;
  align-items: center;
  gap: 2px;
  height: 28px;
  padding: 0 8px;
  border-bottom: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  flex-shrink: 0;
}

.drawer-tab-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 8px;
  border: none;
  border-radius: var(--sm-wb-radius-xs);
  background: transparent;
  color: var(--sm-wb-text-secondary);
  font-size: 11.5px;
  font-weight: 500;
}

.drawer-tab-btn:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.drawer-tab-btn.is-active {
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-accent);
  font-weight: 600;
}

.drawer-tab-count {
  font-size: 10.5px;
  color: var(--sm-wb-text-muted);
}

.drawer-body-wrap {
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.status-bar {
  height: var(--sm-statusbar-h);
  flex: 0 0 var(--sm-statusbar-h);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 0 10px;
  background: var(--sm-wb-panel-alt);
  border-top: 1px solid var(--sm-wb-border);
  font-size: 11px;
  color: var(--sm-wb-text-secondary);
}

.status-left,
.status-right {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.status-item {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-width: 0;
  white-space: nowrap;
}

.status-path {
  max-width: 340px;
}

.status-icon {
  color: var(--sm-wb-text-muted);
  flex-shrink: 0;
}

.status-sep {
  width: 1px;
  height: 12px;
  background: var(--sm-wb-border);
  flex-shrink: 0;
}

.status-ports {
  color: var(--sm-wb-success);
  font-weight: 600;
}

.status-dirty-wrap {
  position: relative;
  display: inline-flex;
  align-items: center;
  min-width: 0;
}

.status-dirty-btn {
  color: var(--sm-wb-warning);
  font-weight: 500;
  max-width: 280px;
}

.status-dirty-btn:hover,
.status-dirty-btn.is-open {
  background: var(--sm-wb-warning-soft);
  color: var(--sm-wb-warning);
}

.status-dirty-icon {
  flex-shrink: 0;
}

.status-dirty-service-tag {
  flex-shrink: 0;
  padding: 0 4px;
  border-radius: var(--sm-wb-radius-xs);
  background: var(--sm-wb-warning-soft);
  border: 1px solid var(--sm-wb-warning-border);
  font-size: 9.5px;
  font-weight: 600;
  line-height: 14px;
  white-space: nowrap;
}

.status-dirty-label {
  max-width: 200px;
}

.status-dirty-chevron {
  flex-shrink: 0;
  opacity: 0.85;
}

.status-unsaved-popover {
  z-index: var(--sm-wb-z-popover);
  width: 336px;
  max-height: 320px;
  display: flex;
  flex-direction: column;
  padding: 8px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-elevated);
  box-shadow: var(--sm-wb-shadow-popover);
}

.status-unsaved-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 2px 6px 7px;
  border-bottom: 1px solid var(--sm-wb-border);
  font-size: 11px;
  font-weight: 700;
  color: var(--sm-wb-text-secondary);
  letter-spacing: 0.02em;
  flex-shrink: 0;
}

.status-unsaved-total {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 18px;
  height: 16px;
  padding: 0 5px;
  border-radius: var(--sm-wb-radius-pill);
  background: transparent;
  color: var(--sm-wb-text-muted);
  font-size: 10px;
  font-weight: 600;
}

.status-unsaved-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding-top: 7px;
  overflow-y: auto;
  min-height: 0;
}

.status-unsaved-group {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.status-unsaved-group-head {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 2px 6px;
  font-size: 10.5px;
  font-weight: 600;
  color: var(--sm-wb-text-muted);
}

.status-unsaved-group-icon {
  flex-shrink: 0;
  color: var(--sm-wb-text-muted);
}

.status-unsaved-group-title {
  flex: 1 1 auto;
  min-width: 0;
}

.status-unsaved-group-count {
  flex-shrink: 0;
  font-size: 10px;
  color: var(--sm-wb-text-muted);
}

.status-unsaved-item {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 8px;
  border: 1px solid transparent;
  border-radius: var(--sm-wb-radius-sm);
  background: transparent;
  color: var(--sm-wb-text);
  text-align: left;
  cursor: pointer;
  transition: background var(--sm-wb-ease), box-shadow var(--sm-wb-ease);
}

.status-unsaved-item:hover {
  background: var(--sm-wb-hover);
}

.status-unsaved-item.is-active {
  background: var(--sm-wb-accent-soft);
  box-shadow: inset 2px 0 0 var(--sm-wb-accent);
}

.status-unsaved-badge-slot {
  width: 44px;
  flex: 0 0 44px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.status-unsaved-badge {
  width: 100%;
  min-width: 0;
  justify-content: center;
  padding: 0 3px;
  font-size: 9.5px;
  letter-spacing: 0.01em;
}

.status-unsaved-badge--service {
  font-family: inherit;
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0;
  text-transform: none;
}

.status-unsaved-badge--mock_service {
  color: var(--sm-wb-accent);
  background: var(--sm-wb-accent-soft);
  border: 1px solid var(--sm-wb-accent-border);
}

.status-unsaved-badge--api_caller {
  color: var(--sm-wb-warning);
  background: var(--sm-wb-warning-soft);
  border: 1px solid var(--sm-wb-warning-border);
}

.status-unsaved-item-main {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.status-unsaved-item-title {
  font-size: 12px;
  font-weight: 500;
  line-height: 1.3;
  color: var(--sm-wb-text);
}

.status-unsaved-item-sub {
  font-size: 10.5px;
  line-height: 1.25;
  color: var(--sm-wb-text-muted);
}

.status-unsaved-active-pill {
  flex-shrink: 0;
  padding: 1px 6px;
  border-radius: var(--sm-wb-radius-pill);
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-accent);
  font-size: 10px;
  font-weight: 600;
  white-space: nowrap;
}

.status-unsaved-arrow {
  flex-shrink: 0;
  color: var(--sm-wb-text-muted);
  opacity: 0;
  transition: opacity var(--sm-wb-ease), transform var(--sm-wb-ease);
}

.status-unsaved-item:hover .status-unsaved-arrow {
  opacity: 1;
  transform: translateX(1px);
}

.status-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 20px;
  padding: 0 7px;
  border: none;
  border-radius: var(--sm-wb-radius-xs);
  background: transparent;
  color: var(--sm-wb-text-secondary);
  font-size: 11px;
  font-weight: 500;
  transition: background var(--sm-wb-ease), color var(--sm-wb-ease);
}

.status-btn:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.status-btn--danger {
  background: var(--sm-wb-danger-soft);
  color: var(--sm-wb-danger);
}

.status-btn--danger:hover {
  background: var(--sm-wb-danger-border);
  color: var(--sm-wb-text);
}

.status-update-btn {
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-accent);
  border: 1px solid var(--sm-wb-accent-border, var(--sm-wb-border));
}

.status-update-btn:hover {
  filter: brightness(1.06);
}

.status-load-btn {
  background: var(--sm-wb-success-soft);
  color: var(--sm-wb-success);
  border: 1px solid var(--sm-wb-success-border);
  max-width: 280px;
}

.status-load-btn:hover {
  background: var(--sm-wb-success-border);
  color: var(--sm-wb-text);
}

.status-load-plan {
  max-width: 140px;
}

.status-load-metrics {
  padding-left: 4px;
  border-left: 1px solid var(--sm-wb-success-border);
  font-weight: 600;
}

.status-mock-btn {
  min-width: 134px;
}

.status-capture-group {
  display: inline-flex;
  align-items: center;
  gap: 2px;
}

.status-capture-btn.is-running {
  color: var(--sm-wb-success);
}

.status-capture-tag {
  padding: 0 4px;
  border-radius: var(--sm-wb-radius-xs);
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-accent);
  font-size: 10px;
  font-weight: 600;
}

.status-capture-toggle {
  padding: 0 4px;
}

.status-console-btn {
  min-width: 100px;
}

.status-live-traffic-btn {
  min-width: 162px;
  justify-content: flex-start;
}

.status-live-traffic-btn .status-kbd {
  margin-left: auto;
}

.status-traffic-btn.is-open {
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-accent);
}

.status-notif-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  white-space: nowrap;
  flex-shrink: 0;
  padding: 0 6px;
  background: transparent;
  color: var(--sm-wb-text-secondary);
}

.status-notif-btn:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.status-notif-btn.is-danger,
.status-notif-btn.is-warning {
  color: var(--sm-wb-text-regular);
  background: transparent;
}

.status-notif-btn.is-danger:hover,
.status-notif-btn.is-warning:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.status-notif-btn.is-info {
  color: var(--sm-wb-text-regular);
}

.status-notif-btn.is-open {
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-accent);
}

.status-notif-icon-slot {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 12px;
  height: 12px;
  flex: 0 0 12px;
}

.status-notif-dot {
  width: 6px;
  height: 6px;
}

.status-notif-label {
  display: inline-flex;
  align-items: center;
  line-height: 1;
}

.status-notif-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  flex: 0 0 28px;
  height: 16px;
  padding: 0;
  border-radius: var(--sm-wb-radius-pill);
  font-size: 10px;
  font-weight: 600;
  line-height: 1;
  background: transparent;
  color: var(--sm-wb-text-muted);
}

.status-notif-badge.is-danger {
  background: var(--sm-wb-danger-soft);
  color: var(--sm-wb-danger);
}

.status-notif-badge.is-warning {
  background: var(--sm-wb-warning-soft);
  color: var(--sm-wb-warning);
}

.status-notif-badge.is-info {
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-accent);
}

.status-paused-pill {
  padding: 0 5px;
  border-radius: var(--sm-wb-radius-xs);
  background: var(--sm-wb-warning-soft);
  color: var(--sm-wb-warning);
  font-size: 10px;
  font-weight: 600;
}

.status-kbd {
  padding: 0 4px;
  border-radius: var(--sm-wb-radius-xs);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-bg);
  font-size: 10px;
  color: var(--sm-wb-text-muted);
}

.truncate {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
