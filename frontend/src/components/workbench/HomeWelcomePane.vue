<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  ChevronRight,
  Package,
  Play,
  Radio,
  Send,
  Server,
  Square,
} from 'lucide-vue-next'
import { useCaptureStore } from '../../stores/capture.ts'
import { useMockProjectsStore } from '../../stores/mockProjects.ts'
import { PERSONAL_REQUEST_SCOPE, useRequestsStore } from '../../stores/requests.ts'
import { useStorageStore } from '../../stores/storage.ts'
import { useTabsStore } from '../../stores/tabs.ts'
import { useNotificationsStore } from '../../stores/notifications.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import { useWorkspaceStore } from '../../stores/workspace.ts'
import type { MockProjectSummary, SavedRequestSpec } from '../../types/host.ts'
import { protocolDisplayBadge } from '../../utils/apiDraft.ts'
import { formatHostError } from '../../utils/hostError.ts'
import { formatShortcut } from '../../utils/shortcut.ts'
import { joinStoragePath } from '../../utils/mockHub.ts'
import { normalizePathForCompare } from '../../utils/workspacePath.ts'

const { t } = useI18n()
const workbench = useWorkbenchStore()
const workspace = useWorkspaceStore()
const requests = useRequestsStore()
const mockProjects = useMockProjectsStore()
const storage = useStorageStore()
const capture = useCaptureStore()
const tabs = useTabsStore()
const notifications = useNotificationsStore()

const shortcutNew = computed(() => formatShortcut('N'))

const brandCapabilities = computed(() =>
  t('workbench.homeBrandTagline')
    .split('·')
    .map((item) => item.trim())
    .filter(Boolean),
)

const recentRequests = computed(() => requests.activeRequests.slice(0, 4))
const recentProjects = computed(() => mockProjects.projects.slice(0, 4))

function reportError(err: unknown): void {
  notifications.notify({
    level: 'error',
    source: 'workspace',
    title: formatHostError(err, workbench.locale),
    durationMs: 4000,
  })
}

function openQuickRequest(): void {
  workbench.setActiveModule('api_caller')
  tabs.openQuickRequestTab('http')
}

function openMockHub(): void {
  mockProjects.backToHub()
  workbench.setActiveModule('mock_service')
}

function openTrafficCapture(): void {
  workbench.setActiveModule('traffic_capture')
}

function openNewMockProject(): void {
  mockProjects.backToHub()
  workbench.setActiveModule('mock_service')
  workbench.openCreateProjectModal()
}

async function handleToggleGateway(): Promise<void> {
  if (storage.gatewayBusy) return
  const res = storage.isGatewayRunning
    ? await storage.stopGateway()
    : await storage.startGateway()
  if (!res && storage.gatewayError) {
    reportError(storage.gatewayError)
  }
}

async function handleToggleCapture(): Promise<void> {
  if (capture.busy) return
  const ok = await capture.toggleProxy()
  if (!ok && capture.lastError) {
    reportError(capture.lastError)
  }
}

async function confirmDiscardIfDirty(detail: string): Promise<boolean> {
  if (!workspace.hasUnsavedChanges) return true
  return workbench.requestConfirm({
    title: t('workbench.workspaceSelect'),
    message: t('workbench.confirmDiscardUnsavedSwitch'),
    detail,
    confirmText: t('workbench.homeDiscardSwitchConfirm'),
    tone: 'warning',
  })
}

function handleOpenApiCaller(): void {
  workbench.setActiveModule('api_caller')
}

function handleOpenSavedRequest(req: SavedRequestSpec): void {
  tabs.openRequestTab(PERSONAL_REQUEST_SCOPE, req)
  workbench.setActiveModule('api_caller')
}

function badgeForRequest(req: SavedRequestSpec) {
  return protocolDisplayBadge(req.protocol, req.method)
}

async function handleOpenProject(project: MockProjectSummary): Promise<void> {
  try {
    if (!storage.root.trim()) {
      await storage.refreshStorageStatus()
    }
    const activeRoot = storage.root.trim()
    if (!activeRoot) {
      openMockHub()
      return
    }
    const targetPath = joinStoragePath(activeRoot, project.record.relative_path)
    const currentPath = workspace.snapshot?.record.root_path ?? ''
    const isSameWorkspace =
      Boolean(workspace.activeWorkspaceId) &&
      Boolean(currentPath) &&
      normalizePathForCompare(currentPath) === normalizePathForCompare(targetPath)

    if (!isSameWorkspace && !(await confirmDiscardIfDirty(project.record.name || project.record.project_code))) {
      return
    }

    const prevId = workspace.activeWorkspaceId
    if (isSameWorkspace && prevId) {
      mockProjects.enterProjectEditor(project.record.id)
      workbench.setActiveModule('mock_service')
      return
    }

    const snap = await workspace.openMockProjectFolder(activeRoot, project.record.relative_path)
    if (!snap) {
      if (workspace.lastError) reportError(workspace.lastError)
      openMockHub()
      return
    }
    if (prevId && prevId !== snap.record.id) tabs.closeWorkspaceTabs(prevId)
    mockProjects.enterProjectEditor(project.record.id)
    workbench.setActiveModule('mock_service')
  } catch (err: unknown) {
    reportError(err)
  }
}

function projectPort(project: MockProjectSummary): string {
  const port = project.standalone_bound_port ?? (project.mounted_on_gateway ? project.gateway_port : null)
  return port ? `:${port}` : ''
}

function projectRunning(project: MockProjectSummary): boolean {
  return Boolean(project.standalone_bound_port || project.mounted_on_gateway)
}
</script>

<template>
  <section class="home-pane sm-scroll" data-testid="welcome-pane" aria-labelledby="brand-wordmark">
    <div class="home-inner">
      <!-- Brand Lockup: official MengDeck mark + unified positioning -->
      <section class="hero" aria-label="MengDeck">
        <div class="brand-lockup">
          <img src="/favicon.svg" alt="MengDeck" class="brand-mark" />
          <div class="brand-copy">
            <div class="brand-title-row">
              <h1 id="brand-wordmark" class="brand-title">MengDeck</h1>
              <span class="brand-role-pill">{{ t('workbench.homeBrandMetaSub') }}</span>
            </div>
            <div class="brand-caps" role="list">
              <template v-for="(cap, idx) in brandCapabilities" :key="cap">
                <span v-if="idx > 0" class="brand-cap-sep" aria-hidden="true" />
                <span class="brand-cap-item" role="listitem">{{ cap }}</span>
              </template>
            </div>
          </div>
        </div>
      </section>

      <!-- Three Equal Sibling Capabilities -->
      <section class="cap-section" aria-labelledby="cap-section-label">
        <div class="section-bar">
          <h2 id="cap-section-label" class="section-label">{{ t('workbench.homeModulesTitle') }}</h2>
          <span class="section-hint">{{ t('workbench.homeModulesHint') }}</span>
        </div>

        <div class="cap-grid">
          <!-- 1. Quick Request -->
          <button
            type="button"
            class="cap-card"
            data-testid="welcome-quick-request"
            @click="openQuickRequest"
          >
            <span class="cap-top">
              <Send class="cap-icon" :size="22" :stroke-width="1.75" aria-hidden="true" />
              <ChevronRight class="cap-chevron" :size="16" aria-hidden="true" />
            </span>
            <span class="cap-title">{{ t('workbench.homeQuickTitle') }}</span>
            <span class="cap-desc">{{ t('workbench.homeQuickDesc') }}</span>
            <span class="cap-foot">
              <span class="proto-line sm-mono">HTTP · GraphQL · SSE · WS · gRPC</span>
              <kbd class="keycap">{{ shortcutNew }}</kbd>
            </span>
          </button>

          <!-- 2. Mock Hub (card navigation + independent inline gateway toggle) -->
          <div class="cap-card cap-card--split">
            <button
              type="button"
              class="cap-main"
              data-testid="welcome-open-mock-hub"
              @click="openMockHub"
            >
              <span class="cap-top">
                <Server class="cap-icon" :size="22" :stroke-width="1.75" aria-hidden="true" />
                <ChevronRight class="cap-chevron" :size="16" aria-hidden="true" />
              </span>
              <span class="cap-title">{{ t('workbench.homeMockTitle') }}</span>
              <span class="cap-desc">{{ t('workbench.homeMockShortDesc') }}</span>
            </button>
            <div class="cap-foot">
              <span class="foot-label">{{ t('workbench.homeGatewayLabel') }}</span>
              <div class="status-cluster">
                <span class="status-inline" :class="{ 'is-on': storage.isGatewayRunning }">
                  <span class="dot" aria-hidden="true" />
                  <span>
                    {{ storage.isGatewayRunning ? t('workbench.homeStatusRunning') : t('workbench.homeStatusStopped') }}
                  </span>
                  <span v-if="storage.isGatewayRunning" class="st-port sm-mono">:{{ storage.gatewayPort }}</span>
                </span>
                <button
                  type="button"
                  class="inline-btn"
                  :disabled="storage.gatewayBusy"
                  :aria-pressed="storage.isGatewayRunning"
                  data-testid="welcome-toggle-gateway"
                  @click="handleToggleGateway"
                >
                  <Square v-if="storage.isGatewayRunning" :size="11" fill="currentColor" aria-hidden="true" />
                  <Play v-else :size="11" fill="currentColor" aria-hidden="true" />
                  <span>
                    {{
                      storage.gatewayBusy
                        ? t('workbench.homeStarting')
                        : storage.isGatewayRunning
                          ? t('workbench.homeStop')
                          : t('workbench.homeStart')
                    }}
                  </span>
                </button>
              </div>
            </div>
          </div>

          <!-- 3. Traffic Capture (card navigation + independent inline proxy toggle) -->
          <div class="cap-card cap-card--split">
            <button
              type="button"
              class="cap-main"
              data-testid="welcome-traffic-capture"
              @click="openTrafficCapture"
            >
              <span class="cap-top">
                <Radio class="cap-icon" :size="22" :stroke-width="1.75" aria-hidden="true" />
                <ChevronRight class="cap-chevron" :size="16" aria-hidden="true" />
              </span>
              <span class="cap-title">{{ t('workbench.homeCaptureTitle') }}</span>
              <span class="cap-desc">{{ t('workbench.homeCaptureShortDesc') }}</span>
            </button>
            <div class="cap-foot">
              <span class="foot-label">{{ t('workbench.homeProxyLabel') }}</span>
              <div class="status-cluster">
                <span class="status-inline" :class="{ 'is-on': capture.status.running }">
                  <span class="dot" aria-hidden="true" />
                  <span>
                    {{ capture.status.running ? t('workbench.homeStatusRunning') : t('workbench.homeStatusStopped') }}
                  </span>
                  <span v-if="capture.status.running" class="st-port sm-mono">:{{ capture.status.port }}</span>
                </span>
                <button
                  type="button"
                  class="inline-btn"
                  :disabled="capture.busy"
                  :aria-pressed="capture.status.running"
                  data-testid="welcome-toggle-capture"
                  @click="handleToggleCapture"
                >
                  <Square v-if="capture.status.running" :size="11" fill="currentColor" aria-hidden="true" />
                  <Play v-else :size="11" fill="currentColor" aria-hidden="true" />
                  <span>
                    {{
                      capture.busy
                        ? t('workbench.homeStarting')
                        : capture.status.running
                          ? t('workbench.homeStop')
                          : t('workbench.homeStart')
                    }}
                  </span>
                </button>
              </div>
            </div>
          </div>
        </div>
      </section>

      <!-- Local API Requests & Mock Projects -->
      <div class="bottom-grid">
        <section class="panel" aria-labelledby="panel-req-title" data-testid="welcome-local-requests-panel">
          <div class="panel-head">
            <div class="panel-title-wrap">
              <Send :size="15" aria-hidden="true" />
              <h2 id="panel-req-title" class="panel-title">{{ t('workbench.homeRecentRequests') }}</h2>
              <span class="count-chip">{{ requests.activeRequests.length }}</span>
            </div>
            <button type="button" class="quiet-link" data-testid="welcome-view-all-requests" @click="handleOpenApiCaller">
              {{ t('workbench.homeViewAllRequests') }}
            </button>
          </div>

          <div v-if="recentRequests.length > 0" class="row-list">
            <button
              v-for="req in recentRequests"
              :key="req.id"
              type="button"
              class="row-item"
              :title="req.url"
              @click="handleOpenSavedRequest(req)"
            >
              <span
                class="sm-proto-badge sm-proto-badge--sm"
                :class="`sm-proto-badge--${badgeForRequest(req).tone}`"
              >
                {{ badgeForRequest(req).label }}
              </span>
              <span class="row-body">
                <span class="row-name">{{ req.name || req.url || req.id }}</span>
                <span class="row-sub sm-mono">{{ req.url || req.directory_path }}</span>
              </span>
              <ChevronRight class="row-chevron" :size="14" aria-hidden="true" />
            </button>
          </div>
          <p v-else class="empty-note">{{ t('workbench.homeEmptyRequests') }}</p>
        </section>

        <section class="panel" aria-labelledby="panel-proj-title">
          <div class="panel-head">
            <div class="panel-title-wrap">
              <Package :size="15" aria-hidden="true" />
              <h2 id="panel-proj-title" class="panel-title">{{ t('workbench.homeRecentMockProjects') }}</h2>
              <span class="count-chip">{{ mockProjects.projects.length }}</span>
            </div>
            <button type="button" class="quiet-link" data-testid="welcome-new-mock-project" @click="openNewMockProject">
              <span>+ {{ t('workbench.homeNewProject') }}</span>
            </button>
          </div>

          <div v-if="recentProjects.length > 0" class="row-list">
            <button
              v-for="p in recentProjects"
              :key="p.record.id"
              type="button"
              class="row-item"
              @click="handleOpenProject(p)"
            >
              <span class="row-tile" aria-hidden="true">
                <Package :size="17" :stroke-width="1.75" />
              </span>
              <span class="row-body">
                <span class="row-name">{{ p.record.name || p.record.project_code }}</span>
                <span class="row-sub">{{ p.record.project_code }}</span>
              </span>
              <span class="row-end">
                <span class="row-status" :class="{ 'is-on': projectRunning(p) }">
                  <span class="dot" aria-hidden="true" />
                  <span class="sm-mono">{{ projectPort(p) }}</span>
                  <span v-if="projectPort(p)">{{ t('workbench.homeStatusRunning') }}</span>
                  <span v-else>{{ t('workbench.homeStatusStopped') }}</span>
                </span>
              </span>
              <ChevronRight class="row-chevron" :size="14" aria-hidden="true" />
            </button>
          </div>
          <p v-else class="empty-note">{{ t('workbench.homeEmptyProjects') }}</p>
        </section>
      </div>
    </div>
  </section>
</template>

<style scoped>
.home-pane {
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow-y: auto;
  background: var(--sm-wb-bg);
}

.home-inner {
  width: 100%;
  max-width: 1072px;
  margin: auto;
  padding: 28px 40px 40px;
}

.hero {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
  padding-bottom: 22px;
  border-bottom: 1px solid var(--sm-wb-border-subtle);
  margin-bottom: 22px;
}

.brand-lockup {
  display: flex;
  align-items: center;
  gap: 14px;
  min-width: 0;
}

.brand-mark {
  width: 46px;
  height: 46px;
  display: block;
  flex-shrink: 0;
}

.brand-copy {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.brand-title-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  min-width: 0;
}

.brand-title {
  margin: 0;
  font-size: 22px;
  font-weight: 600;
  line-height: 1.15;
  letter-spacing: -0.025em;
  color: var(--sm-wb-text);
}

.brand-role-pill {
  display: inline-flex;
  align-items: center;
  height: 20px;
  padding: 0 8px;
  border-radius: var(--sm-wb-radius-pill);
  background: var(--sm-wb-panel);
  border: 1px solid var(--sm-wb-border);
  font-size: 11px;
  font-weight: 500;
  line-height: 1;
  color: var(--sm-wb-text-secondary);
  letter-spacing: 0.01em;
  white-space: nowrap;
}

.brand-caps {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  margin: 0;
  font-size: 12.5px;
  line-height: 1.35;
  color: var(--sm-wb-text-muted);
}

.brand-cap-item {
  white-space: nowrap;
}

.brand-cap-sep {
  width: 1px;
  height: 10px;
  background: var(--sm-wb-border-strong);
  flex-shrink: 0;
}

.section-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 10px;
}

.section-label {
  margin: 0;
  font-size: 11.5px;
  font-weight: 600;
  color: var(--sm-wb-text-muted);
  letter-spacing: 0.06em;
}

.section-hint {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
}

.cap-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
}

.cap-card {
  appearance: none;
  display: flex;
  flex-direction: column;
  align-items: stretch;
  text-align: left;
  font-family: inherit;
  background: var(--sm-wb-panel);
  border: 1px solid var(--sm-wb-border);
  border-radius: var(--sm-wb-radius-md);
  padding: 18px 18px 14px;
  min-height: 186px;
  color: var(--sm-wb-text);
  cursor: pointer;
  user-select: none;
  transition: background-color var(--sm-wb-ease), border-color var(--sm-wb-ease), transform 100ms ease;
}

.cap-card:hover {
  background: var(--sm-wb-hover);
  border-color: var(--sm-wb-accent-border);
}

.cap-card:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: 2px;
}

.cap-card:hover .cap-chevron {
  color: var(--sm-wb-accent);
}

.cap-card--split {
  cursor: default;
  padding: 0;
  overflow: hidden;
}

.cap-main {
  appearance: none;
  flex: 1 1 auto;
  display: flex;
  flex-direction: column;
  align-items: stretch;
  text-align: left;
  font-family: inherit;
  background: transparent;
  border: 0;
  padding: 18px 18px 14px;
  color: var(--sm-wb-text);
  cursor: pointer;
  border-radius: 0;
}

.cap-main:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: -2px;
}

.cap-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 14px;
}

.cap-icon {
  color: var(--sm-wb-accent);
  flex-shrink: 0;
}

.cap-chevron {
  color: var(--sm-wb-text-muted);
  flex-shrink: 0;
  transition: color var(--sm-wb-ease), transform var(--sm-wb-ease);
}

.cap-card:hover .cap-chevron {
  transform: translateX(2px);
}

.cap-title {
  font-size: 14px;
  font-weight: 600;
  line-height: 22px;
  color: var(--sm-wb-text);
}

.cap-desc {
  margin-top: 5px;
  font-size: 12px;
  line-height: 19px;
  color: var(--sm-wb-text-secondary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.cap-foot {
  margin-top: auto;
  padding-top: 11px;
  border-top: 1px solid var(--sm-wb-border-subtle);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  min-height: 38px;
}

.cap-card:hover .cap-foot {
  border-top-color: var(--sm-wb-border);
}

.cap-card--split .cap-foot {
  margin: 0 18px;
  margin-top: auto;
  margin-bottom: 12px;
}

.foot-label {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
  white-space: nowrap;
}

.proto-line {
  font-size: 10.5px;
  color: var(--sm-wb-text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.keycap {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 20px;
  min-width: 22px;
  padding: 0 5px;
  border-radius: var(--sm-wb-radius-xs);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  color: var(--sm-wb-text-secondary);
  font-family: var(--sm-font-mono);
  font-size: 10.5px;
  line-height: 1;
  flex-shrink: 0;
}

.status-cluster {
  display: flex;
  align-items: center;
  gap: 8px;
}

.status-inline {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  color: var(--sm-wb-text-secondary);
  white-space: nowrap;
}

.st-port {
  font-size: 10.5px;
}

.dot {
  width: 6px;
  height: 6px;
  border-radius: var(--sm-wb-radius-pill);
  background: var(--sm-wb-text-muted);
  opacity: 0.5;
  flex-shrink: 0;
}

.status-inline.is-on {
  color: var(--sm-wb-success);
}

.status-inline.is-on .dot,
.row-status.is-on .dot {
  background: var(--sm-wb-success);
  opacity: 1;
}

.inline-btn {
  appearance: none;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 24px;
  padding: 0 8px;
  border-radius: var(--sm-wb-radius-xs);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel);
  color: var(--sm-wb-text-regular);
  font-family: inherit;
  font-size: 11.5px;
  line-height: 1;
  cursor: pointer;
  transition: background-color var(--sm-wb-ease), border-color var(--sm-wb-ease), color var(--sm-wb-ease);
}

.inline-btn:hover:not(:disabled) {
  border-color: var(--sm-wb-accent-border);
  color: var(--sm-wb-accent);
}

.inline-btn:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: 2px;
}

.inline-btn:disabled {
  opacity: 0.55;
  cursor: default;
}

.bottom-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
  margin-top: 24px;
}

.panel {
  min-width: 0;
  background: var(--sm-wb-panel);
  border: 1px solid var(--sm-wb-border);
  border-radius: var(--sm-wb-radius-md);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 11px 16px;
  border-bottom: 1px solid var(--sm-wb-border-subtle);
  min-height: 46px;
}

.panel-title-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--sm-wb-text-muted);
  min-width: 0;
}

.panel-title {
  margin: 0;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--sm-wb-text);
}

.count-chip {
  font-family: var(--sm-font-mono);
  font-size: 10.5px;
  color: var(--sm-wb-text-muted);
  background: var(--sm-wb-panel-alt);
  border: 1px solid var(--sm-wb-border-subtle);
  padding: 0 5px;
  border-radius: var(--sm-wb-radius-xs);
  line-height: 16px;
}

.quiet-link {
  appearance: none;
  padding: 2px 4px;
  margin: -2px -4px;
  border: 0;
  border-radius: var(--sm-wb-radius-xs);
  background: transparent;
  color: var(--sm-wb-text-secondary);
  font-family: inherit;
  font-size: 11.5px;
  cursor: pointer;
  white-space: nowrap;
  transition: color var(--sm-wb-ease), background-color var(--sm-wb-ease);
}

.quiet-link:hover {
  color: var(--sm-wb-accent);
  background: var(--sm-wb-accent-soft);
}

.quiet-link:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: 1px;
}

.row-list {
  display: flex;
  flex-direction: column;
}

.row-item {
  appearance: none;
  display: flex;
  align-items: center;
  gap: 11px;
  width: 100%;
  padding: 11px 16px;
  text-align: left;
  font-family: inherit;
  color: var(--sm-wb-text);
  background: transparent;
  border: 0;
  border-bottom: 1px solid var(--sm-wb-border-subtle);
  cursor: pointer;
  transition: background-color var(--sm-wb-ease);
}

.row-item:last-child {
  border-bottom: 0;
}

.row-item:hover {
  background: var(--sm-wb-hover);
}

.row-item:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: -2px;
}

.row-tile {
  width: 32px;
  height: 32px;
  flex-shrink: 0;
  border-radius: var(--sm-wb-radius-xs);
  background: var(--sm-wb-panel-alt);
  border: 1px solid var(--sm-wb-border-subtle);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--sm-wb-text-secondary);
}

.row-item:hover .row-tile {
  color: var(--sm-wb-accent);
  border-color: var(--sm-wb-accent-border);
}

.row-body {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.row-name {
  font-size: 12.5px;
  font-weight: 500;
  color: var(--sm-wb-text);
  line-height: 17px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.row-sub {
  font-family: var(--sm-font-mono);
  font-size: 10.5px;
  color: var(--sm-wb-text-muted);
  line-height: 15px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  display: block;
}

.row-end {
  flex-shrink: 0;
}

.row-status {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  color: var(--sm-wb-text-muted);
}

.row-status.is-on {
  color: var(--sm-wb-success);
}

.row-chevron {
  flex-shrink: 0;
  color: var(--sm-wb-text-muted);
  transition: color var(--sm-wb-ease), transform var(--sm-wb-ease);
}

.row-item:hover .row-chevron {
  color: var(--sm-wb-accent);
  transform: translateX(2px);
}

.empty-note {
  margin: 0;
  padding: 20px 16px;
  font-size: 12px;
  line-height: 1.6;
  color: var(--sm-wb-text-muted);
}

@media (max-width: 980px) {
  .cap-grid {
    grid-template-columns: 1fr;
  }

  .proto-line {
    white-space: normal;
  }
}

@media (max-width: 760px) {
  .home-inner {
    padding: 20px 20px 28px;
  }

  .section-hint {
    display: none;
  }

  .bottom-grid {
    grid-template-columns: 1fr;
  }

  .proto-line {
    white-space: nowrap;
  }
}

@media (prefers-reduced-motion: reduce) {
  .cap-card,
  .cap-chevron,
  .row-item,
  .row-chevron,
  .inline-btn,
  .quiet-link {
    transition: none;
  }

  .cap-card:hover .cap-chevron,
  .row-item:hover .row-chevron {
    transform: none;
  }
}
</style>
