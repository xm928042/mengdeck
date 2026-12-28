<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  ChevronRight,
  FolderGit2,
  FolderOpen,
  Layers,
  Plus,
  Radar,
  Server,
  Zap,
} from 'lucide-vue-next'
import { hostClient, isTauriRuntime } from '../../services/hostClient.ts'
import { useCaptureStore } from '../../stores/capture.ts'
import { useMockProjectsStore } from '../../stores/mockProjects.ts'
import { useStorageStore } from '../../stores/storage.ts'
import { useTabsStore } from '../../stores/tabs.ts'
import { useUndoHistoryStore } from '../../stores/undoHistory.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import { useWorkspaceStore } from '../../stores/workspace.ts'
import type { MockProjectSummary } from '../../types/host.ts'
import { formatHostError } from '../../utils/hostError.ts'
import { formatShortcut } from '../../utils/shortcut.ts'
import { joinStoragePath } from '../../utils/mockHub.ts'
import { formatDisplayPath, normalizePathForCompare } from '../../utils/workspacePath.ts'

const { t } = useI18n()
const workbench = useWorkbenchStore()
const workspace = useWorkspaceStore()
const mockProjects = useMockProjectsStore()
const storage = useStorageStore()
const capture = useCaptureStore()
const tabs = useTabsStore()
const undoHistory = useUndoHistoryStore()

const shortcutNew = computed(() => formatShortcut('N'))
const shortcutPalette = computed(() => formatShortcut('K'))
const shortcutOpen = computed(() => formatShortcut('O'))
const shortcutSettings = computed(() => formatShortcut(','))

const recentWorkspaces = computed(() => workspace.workspaces.slice(0, 5))
const recentProjects = computed(() => mockProjects.projects.slice(0, 4))

function reportError(err: unknown): void {
  undoHistory.showUndoToast('danger', formatHostError(err, workbench.locale), 4000)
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

async function handleOpenFolder(): Promise<void> {
  if (!isTauriRuntime()) {
    undoHistory.showUndoToast('danger', t('workbench.browserPreviewPickFolderHint'), 4000)
    return
  }
  try {
    const picked = await hostClient.pickFolder()
    if (!picked) return
    if (!(await confirmDiscardIfDirty(picked))) return
    const prevId = workspace.activeWorkspaceId
    const snap = await workspace.openWorkspace(picked)
    if (snap) {
      if (prevId && prevId !== snap.record.id) tabs.closeWorkspaceTabs(prevId)
      workbench.setActiveModule('api_caller')
    } else if (workspace.lastError) {
      reportError(workspace.lastError)
    }
  } catch (err: unknown) {
    reportError(err)
  }
}

async function handleOpenWorkspace(workspaceId: string, label: string): Promise<void> {
  try {
    if (!(await confirmDiscardIfDirty(label))) return
    const prevId = workspace.activeWorkspaceId
    const snap = await workspace.selectWorkspace(workspaceId)
    if (snap) {
      if (prevId && prevId !== snap.record.id) tabs.closeWorkspaceTabs(prevId)
      workbench.setActiveModule('api_caller')
    } else if (workspace.lastError) {
      reportError(workspace.lastError)
    }
  } catch (err: unknown) {
    reportError(err)
  }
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

function projectMeta(project: MockProjectSummary): string {
  if (project.standalone_bound_port) return `:${project.standalone_bound_port}`
  if (project.mounted_on_gateway) return t('workbench.homeGatewayMounted')
  return t('workbench.homeStatusStopped')
}
</script>

<template>
  <section class="home-pane sm-scroll" data-testid="welcome-pane" aria-labelledby="home-title">
    <div class="home-shell">
      <header class="home-header">
        <div class="home-brand-icon" aria-hidden="true">
          <Layers :size="22" :stroke-width="1.75" />
        </div>
        <div class="home-brand-text">
          <h1 id="home-title" class="home-title">{{ t('workbench.workspaceEmptyTitle') }}</h1>
          <p class="home-subtitle">{{ t('workbench.workspaceEmptyDesc') }}</p>
        </div>
      </header>

      <!-- Unified Core Modules (3 sibling rows, identical structure) -->
      <section class="home-section" aria-labelledby="home-modules">
        <h2 id="home-modules" class="home-section-title">{{ t('workbench.homeModulesTitle') }}</h2>
        <div class="home-list-box">
          <div class="home-row">
            <button
              type="button"
              class="home-row-main"
              data-testid="welcome-quick-request"
              @click="openQuickRequest"
            >
              <span class="home-row-icon" aria-hidden="true">
                <Zap :size="17" :stroke-width="1.75" />
              </span>
              <span class="home-row-text">
                <span class="home-row-title">{{ t('workbench.homeQuickTitle') }}</span>
                <span class="home-row-desc">{{ t('workbench.homeQuickDesc') }}</span>
              </span>
            </button>
            <div class="home-row-side">
              <span class="home-proto-hint sm-mono">HTTP · GraphQL · SSE · WS · gRPC</span>
              <kbd class="sm-kbd">{{ shortcutNew }}</kbd>
              <ChevronRight class="home-row-chevron" :size="14" aria-hidden="true" />
            </div>
          </div>

          <div class="home-row">
            <button
              type="button"
              class="home-row-main"
              data-testid="welcome-open-mock-hub"
              @click="openMockHub"
            >
              <span class="home-row-icon" aria-hidden="true">
                <Server :size="17" :stroke-width="1.75" />
              </span>
              <span class="home-row-text">
                <span class="home-row-title">{{ t('workbench.homeMockTitle') }}</span>
                <span class="home-row-desc">{{ t('workbench.homeMockShortDesc') }}</span>
              </span>
            </button>
            <div class="home-row-side">
              <span class="home-status">
                <span
                  class="home-status-dot"
                  :class="{ 'is-on': storage.isGatewayRunning }"
                  aria-hidden="true"
                />
                <span>
                  {{
                    storage.isGatewayRunning
                      ? `${t('workbench.homeStatusRunning')} :${storage.gatewayPort}`
                      : t('workbench.homeStatusStopped')
                  }}
                </span>
              </span>
              <button
                type="button"
                class="home-action-link"
                :disabled="storage.gatewayBusy"
                data-testid="welcome-toggle-gateway"
                @click="handleToggleGateway"
              >
                {{
                  storage.gatewayBusy
                    ? t('workbench.homeStarting')
                    : storage.isGatewayRunning
                      ? t('workbench.homeStop')
                      : t('workbench.homeStart')
                }}
              </button>
              <button
                type="button"
                class="home-go-btn"
                :aria-label="t('workbench.homeMockTitle')"
                @click="openMockHub"
              >
                <ChevronRight :size="14" aria-hidden="true" />
              </button>
            </div>
          </div>

          <div class="home-row">
            <button
              type="button"
              class="home-row-main"
              data-testid="welcome-traffic-capture"
              @click="openTrafficCapture"
            >
              <span class="home-row-icon" aria-hidden="true">
                <Radar :size="17" :stroke-width="1.75" />
              </span>
              <span class="home-row-text">
                <span class="home-row-title">{{ t('workbench.homeCaptureTitle') }}</span>
                <span class="home-row-desc">{{ t('workbench.homeCaptureShortDesc') }}</span>
              </span>
            </button>
            <div class="home-row-side">
              <span class="home-status">
                <span
                  class="home-status-dot"
                  :class="{ 'is-on': capture.status.running }"
                  aria-hidden="true"
                />
                <span>
                  {{
                    capture.status.running
                      ? `${t('workbench.homeStatusRunning')} :${capture.status.port}`
                      : t('workbench.homeStatusStopped')
                  }}
                </span>
              </span>
              <button
                type="button"
                class="home-action-link"
                :disabled="capture.busy"
                data-testid="welcome-toggle-capture"
                @click="handleToggleCapture"
              >
                {{
                  capture.busy
                    ? t('workbench.homeStarting')
                    : capture.status.running
                      ? t('workbench.homeStop')
                      : t('workbench.homeStart')
                }}
              </button>
              <button
                type="button"
                class="home-go-btn"
                :aria-label="t('workbench.homeCaptureTitle')"
                @click="openTrafficCapture"
              >
                <ChevronRight :size="14" aria-hidden="true" />
              </button>
            </div>
          </div>
        </div>
      </section>

      <!-- Recent Workspaces & Mock Projects -->
      <div class="home-bottom-grid">
        <section class="home-section" aria-labelledby="home-recent-ws">
          <div class="home-section-head">
            <h2 id="home-recent-ws" class="home-section-title home-section-title--with-icon">
              <FolderGit2 :size="13" :stroke-width="1.75" aria-hidden="true" />
              <span>{{ t('workbench.homeRecentWorkspaces') }}</span>
            </h2>
            <button type="button" class="home-action-link" data-testid="welcome-open-folder" @click="handleOpenFolder">
              <FolderOpen :size="12" :stroke-width="1.75" aria-hidden="true" />
              <span>{{ t('workbench.homeOpenFolderEllipsis') }}</span>
            </button>
          </div>
          <div class="home-list-box">
            <ul v-if="recentWorkspaces.length > 0" class="home-ul">
              <li v-for="item in recentWorkspaces" :key="item.record.id">
                <button
                  type="button"
                  class="home-item"
                  :title="item.record.root_path"
                  @click="handleOpenWorkspace(item.record.id, item.record.name || item.record.project_code)"
                >
                  <FolderGit2 class="home-item-icon" :size="14" :stroke-width="1.75" aria-hidden="true" />
                  <span class="home-item-text">
                    <span class="home-item-name">{{ item.record.name || item.record.project_code }}</span>
                    <span class="home-item-sub sm-mono">{{ formatDisplayPath(item.record.root_path) }}</span>
                  </span>
                  <ChevronRight class="home-row-chevron" :size="14" aria-hidden="true" />
                </button>
              </li>
            </ul>
            <p v-else class="home-empty">{{ t('workbench.homeEmptyWorkspaces') }}</p>
          </div>
        </section>

        <section class="home-section" aria-labelledby="home-mock-projects">
          <div class="home-section-head">
            <h2 id="home-mock-projects" class="home-section-title home-section-title--with-icon">
              <Server :size="13" :stroke-width="1.75" aria-hidden="true" />
              <span>{{ t('workbench.homeRecentMockProjects') }}</span>
            </h2>
            <button type="button" class="home-action-link" data-testid="welcome-new-mock-project" @click="openNewMockProject">
              <Plus :size="13" :stroke-width="1.75" aria-hidden="true" />
              <span>{{ t('workbench.homeNewProject') }}</span>
            </button>
          </div>
          <div class="home-list-box">
            <ul v-if="recentProjects.length > 0" class="home-ul">
              <li v-for="p in recentProjects" :key="p.record.id">
                <button
                  type="button"
                  class="home-item"
                  :title="projectMeta(p)"
                  @click="handleOpenProject(p)"
                >
                  <Server class="home-item-icon" :size="14" :stroke-width="1.75" aria-hidden="true" />
                  <span class="home-item-text">
                    <span class="home-item-name">{{ p.record.name || p.record.project_code }}</span>
                    <span class="home-item-sub sm-mono">{{ p.record.project_code }}</span>
                  </span>
                  <span class="home-item-meta sm-mono">{{ projectMeta(p) }}</span>
                  <ChevronRight class="home-row-chevron" :size="14" aria-hidden="true" />
                </button>
              </li>
            </ul>
            <p v-else class="home-empty">{{ t('workbench.homeEmptyProjects') }}</p>
          </div>
        </section>
      </div>

      <!-- Informational keyboard hints (static, non-duplicating) -->
      <footer class="home-footer">
        <div class="home-footer-hints">
          <span class="home-hint-item">
            <kbd class="sm-kbd">{{ shortcutPalette }}</kbd>
            <span>{{ t('workbench.homeFooterPalette') }}</span>
          </span>
          <span class="home-hint-item">
            <kbd class="sm-kbd">{{ shortcutOpen }}</kbd>
            <span>{{ t('workbench.homeFooterOpen') }}</span>
          </span>
          <span class="home-hint-item">
            <kbd class="sm-kbd">{{ shortcutSettings }}</kbd>
            <span>{{ t('workbench.homeFooterSettings') }}</span>
          </span>
        </div>
        <span class="home-footer-right">Git-friendly workspace · Local-first</span>
      </footer>
    </div>
  </section>
</template>

<style scoped>
.home-pane {
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  justify-content: center;
  align-items: flex-start;
  padding: 40px 40px 32px;
  background: var(--sm-wb-bg);
  overflow-y: auto;
}

.home-shell {
  width: 100%;
  max-width: 920px;
  display: flex;
  flex-direction: column;
  gap: 24px;
}

.home-header {
  display: flex;
  align-items: center;
  gap: 14px;
}

.home-brand-icon {
  width: 42px;
  height: 42px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--sm-wb-radius-md);
  background: var(--sm-wb-panel);
  border: 1px solid var(--sm-wb-border);
  color: var(--sm-wb-accent);
}

.home-brand-text {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.home-title {
  margin: 0;
  font-size: 20px;
  line-height: 1.3;
  font-weight: 600;
  color: var(--sm-wb-text);
}

.home-subtitle {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--sm-wb-text-secondary);
}

.home-section {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 9px;
}

.home-section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.home-section-title {
  margin: 0;
  font-size: 12px;
  font-weight: 600;
  color: var(--sm-wb-text-secondary);
}

.home-section-title--with-icon {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.home-list-box {
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel);
  overflow: hidden;
}

.home-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--sm-wb-border-subtle);
  transition: background-color var(--sm-wb-ease);
}

.home-row:last-child {
  border-bottom: 0;
}

.home-row:hover {
  background: var(--sm-wb-hover);
}

.home-row-main {
  appearance: none;
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 0;
  border: 0;
  background: transparent;
  text-align: left;
  font-family: inherit;
  color: inherit;
  cursor: pointer;
  border-radius: var(--sm-wb-radius-xs);
}

.home-row-main:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: 4px;
}

.home-row-icon {
  width: 34px;
  height: 34px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--sm-wb-radius-sm);
  background: var(--sm-wb-panel-alt);
  border: 1px solid var(--sm-wb-border);
  color: var(--sm-wb-text-secondary);
  transition: color var(--sm-wb-ease), border-color var(--sm-wb-ease), background-color var(--sm-wb-ease);
}

.home-row:hover .home-row-icon {
  color: var(--sm-wb-accent);
  border-color: var(--sm-wb-accent-border);
  background: var(--sm-wb-accent-soft);
}

.home-row-text {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
}

.home-row-title {
  font-size: 13.5px;
  font-weight: 600;
  color: var(--sm-wb-text);
}

.home-row-desc {
  font-size: 12px;
  line-height: 1.5;
  color: var(--sm-wb-text-secondary);
}

.home-row-side {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 12px;
}

.home-proto-hint {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
  letter-spacing: 0.01em;
}

.home-status {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--sm-wb-text-secondary);
  white-space: nowrap;
}

.home-status-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--sm-wb-text-muted);
  opacity: 0.55;
}

.home-status-dot.is-on {
  background: var(--sm-wb-success);
  opacity: 1;
}

.home-action-link {
  appearance: none;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  margin: -2px 0;
  border: 0;
  border-radius: var(--sm-wb-radius-sm);
  background: transparent;
  color: var(--sm-wb-accent);
  font-family: inherit;
  font-size: 12px;
  line-height: 1.5;
  white-space: nowrap;
  cursor: pointer;
  transition: background-color var(--sm-wb-ease), color var(--sm-wb-ease);
}

.home-action-link:hover:not(:disabled) {
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-accent-hover);
}

.home-action-link:focus-visible,
.home-go-btn:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: 1px;
}

.home-action-link:disabled {
  opacity: 0.55;
  cursor: default;
}

.home-section-head .home-action-link {
  color: var(--sm-wb-text-secondary);
  padding: 2px 6px;
}

.home-section-head .home-action-link:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.home-go-btn {
  appearance: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  margin: 0 -6px 0 0;
  padding: 0;
  border: 0;
  border-radius: var(--sm-wb-radius-xs);
  background: transparent;
  color: var(--sm-wb-text-muted);
  cursor: pointer;
  transition: color var(--sm-wb-ease), background-color var(--sm-wb-ease);
}

.home-go-btn:hover {
  color: var(--sm-wb-accent);
  background: var(--sm-wb-accent-soft);
}

.home-row:hover .home-row-chevron,
.home-item:hover .home-row-chevron {
  opacity: 0.9;
}

.home-row-chevron {
  flex-shrink: 0;
  color: var(--sm-wb-text-muted);
  opacity: 0.45;
}

.home-bottom-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 18px;
  align-items: start;
}

.home-ul {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
}

.home-ul > li {
  border-bottom: 1px solid var(--sm-wb-border-subtle);
}

.home-ul > li:last-child {
  border-bottom: 0;
}

.home-item {
  appearance: none;
  width: 100%;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  border: 0;
  background: transparent;
  text-align: left;
  font-family: inherit;
  color: var(--sm-wb-text);
  cursor: pointer;
  transition: background-color var(--sm-wb-ease);
}

.home-item:hover {
  background: var(--sm-wb-hover);
}

.home-item:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: -2px;
}

.home-item-icon {
  flex-shrink: 0;
  color: var(--sm-wb-text-muted);
}

.home-item-text {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.home-item-name {
  font-size: 12.5px;
  font-weight: 500;
  color: var(--sm-wb-text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.home-item-sub {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.home-item-meta {
  flex-shrink: 0;
  font-size: 11px;
  color: var(--sm-wb-text-muted);
}

.home-empty {
  margin: 0;
  padding: 20px 14px;
  font-size: 12px;
  line-height: 1.6;
  color: var(--sm-wb-text-muted);
}

.home-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
  padding-top: 16px;
  border-top: 1px solid var(--sm-wb-border-subtle);
}

.home-footer-hints {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px 18px;
}

.home-hint-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
  color: var(--sm-wb-text-muted);
}

.home-footer-right {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
  opacity: 0.8;
}

@media (max-width: 880px) {
  .home-pane {
    padding: 24px 20px;
  }

  .home-bottom-grid {
    grid-template-columns: 1fr;
  }

  .home-proto-hint,
  .home-footer-right {
    display: none;
  }
}

@media (prefers-reduced-motion: reduce) {
  .home-row,
  .home-row-icon,
  .home-item,
  .home-action-link {
    transition: none;
  }
}
</style>
