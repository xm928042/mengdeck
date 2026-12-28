<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  ChevronRight,
  FolderGit2,
  FolderOpen,
  Import,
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
import { useWorkbenchStore } from '../../stores/workbench.ts'
import { useWorkspaceStore } from '../../stores/workspace.ts'
import type { MockProjectSummary } from '../../types/host.ts'
import { formatShortcut } from '../../utils/shortcut.ts'
import { formatHostError } from '../../utils/hostError.ts'
import { joinStoragePath } from '../../utils/mockHub.ts'
import { formatDisplayPath, normalizePathForCompare } from '../../utils/workspacePath.ts'

const { t } = useI18n()
const workbench = useWorkbenchStore()
const workspace = useWorkspaceStore()
const mockProjects = useMockProjectsStore()
const storage = useStorageStore()
const capture = useCaptureStore()
const tabs = useTabsStore()

const pageError = ref('')

const shortcutNew = computed(() => formatShortcut('N'))
const shortcutPalette = computed(() => formatShortcut('K'))
const captureShortcutLabel = computed(() =>
  shortcutNew.value.startsWith('⌘') ? '⌘⇧C' : 'Ctrl+Shift+C',
)

const recentWorkspaces = computed(() => workspace.workspaces.slice(0, 5))
const recentProjects = computed(() => mockProjects.projects.slice(0, 4))

function openQuickRequest(): void {
  pageError.value = ''
  workbench.setActiveModule('api_caller')
  tabs.openQuickRequestTab('http')
}

function openMockHub(): void {
  pageError.value = ''
  mockProjects.backToHub()
  workbench.setActiveModule('mock_service')
}

function openTrafficCapture(): void {
  pageError.value = ''
  workbench.setActiveModule('traffic_capture')
}

function openNewMockProject(): void {
  pageError.value = ''
  mockProjects.backToHub()
  workbench.setActiveModule('mock_service')
  workbench.openCreateProjectModal()
}

function openImportExport(): void {
  workbench.setImportExportModalOpen(true)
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
  pageError.value = ''
  if (!isTauriRuntime()) {
    pageError.value = t('workbench.browserPreviewPickFolderHint')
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
      pageError.value = formatHostError(workspace.lastError, workbench.locale)
    }
  } catch (err: unknown) {
    pageError.value = formatHostError(err, workbench.locale)
  }
}

async function handleOpenWorkspace(workspaceId: string, label: string): Promise<void> {
  pageError.value = ''
  try {
    if (!(await confirmDiscardIfDirty(label))) return
    const prevId = workspace.activeWorkspaceId
    const snap = await workspace.selectWorkspace(workspaceId)
    if (snap) {
      if (prevId && prevId !== snap.record.id) tabs.closeWorkspaceTabs(prevId)
      workbench.setActiveModule('api_caller')
    } else if (workspace.lastError) {
      pageError.value = formatHostError(workspace.lastError, workbench.locale)
    }
  } catch (err: unknown) {
    pageError.value = formatHostError(err, workbench.locale)
  }
}

async function handleOpenProject(project: MockProjectSummary): Promise<void> {
  pageError.value = ''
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
      pageError.value = workspace.lastError
        ? formatHostError(workspace.lastError, workbench.locale)
        : ''
      openMockHub()
      return
    }
    if (prevId && prevId !== snap.record.id) tabs.closeWorkspaceTabs(prevId)
    mockProjects.enterProjectEditor(project.record.id)
    workbench.setActiveModule('mock_service')
  } catch (err: unknown) {
    pageError.value = formatHostError(err, workbench.locale)
  }
}

function projectMeta(project: MockProjectSummary): string {
  if (project.standalone_bound_port) {
    return t('workbench.homeStandalonePort', { port: project.standalone_bound_port })
  }
  if (project.mounted_on_gateway) return t('workbench.homeGatewayMounted')
  return t('workbench.homeStatusStopped')
}
</script>

<template>
  <section class="home-pane sm-scroll" data-testid="welcome-pane" aria-labelledby="home-title">
    <div class="home-shell">
      <header class="home-header">
        <div class="home-brand">
          <div class="home-logo" aria-hidden="true">
            <Layers :size="22" :stroke-width="1.8" />
          </div>
          <div class="home-brand-copy">
            <h1 id="home-title" class="home-title">{{ t('workbench.workspaceEmptyTitle') }}</h1>
            <p class="home-subtitle">{{ t('workbench.workspaceEmptyDesc') }}</p>
          </div>
        </div>

        <div class="home-runtime">
          <span class="home-status-pill">
            <span
              class="home-status-dot"
              :class="{ 'is-on': storage.isGatewayRunning }"
              aria-hidden="true"
            />
            <span class="home-status-label">{{ t('workbench.homeGatewayStatus') }}</span>
            <span class="home-status-value sm-mono">
              {{ storage.isGatewayRunning ? `:${storage.gatewayPort}` : t('workbench.homeStatusStopped') }}
            </span>
          </span>
          <span class="home-status-pill">
            <span
              class="home-status-dot"
              :class="{ 'is-on': capture.status.running }"
              aria-hidden="true"
            />
            <span class="home-status-label">{{ t('workbench.homeCaptureStatus') }}</span>
            <span class="home-status-value sm-mono">
              {{ capture.status.running ? `:${capture.status.port}` : t('workbench.homeStatusStopped') }}
            </span>
          </span>
        </div>
      </header>

      <div v-if="pageError" class="sm-alert sm-alert--danger home-error" role="alert">
        <AlertTriangle :size="14" />
        <span>{{ pageError }}</span>
      </div>

      <div class="home-bento">
        <!-- Left Column: Primary Hero + Recent Workspaces -->
        <div class="home-col home-col--main">
          <button
            type="button"
            class="home-hero"
            data-testid="welcome-quick-request"
            @click="openQuickRequest"
          >
            <div class="home-hero-head">
              <span class="home-hero-icon" aria-hidden="true">
                <Zap :size="22" :stroke-width="1.8" />
              </span>
              <span class="home-hero-title">{{ t('workbench.homeQuickTitle') }}</span>
              <ArrowUpRight class="home-hero-arrow" :size="18" aria-hidden="true" />
            </div>
            <p class="home-hero-desc">{{ t('workbench.homeQuickDesc') }}</p>
            <div class="home-hero-foot">
              <div class="home-protocols" aria-hidden="true">
                <span class="sm-proto-badge sm-proto-badge--get">HTTP</span>
                <span class="sm-proto-badge sm-proto-badge--graphql">GQL</span>
                <span class="sm-proto-badge sm-proto-badge--sse">SSE</span>
                <span class="sm-proto-badge sm-proto-badge--websocket">WS</span>
                <span class="sm-proto-badge sm-proto-badge--grpc">gRPC</span>
              </div>
              <span class="home-hero-cta">
                <span>{{ t('workbench.homeQuickCta') }}</span>
                <ArrowRight :size="13" aria-hidden="true" />
              </span>
            </div>
          </button>

          <section class="home-panel home-panel--grow" aria-labelledby="home-recent-ws">
            <div class="home-panel-head">
              <h2 id="home-recent-ws" class="home-panel-title">{{ t('workbench.homeRecentWorkspaces') }}</h2>
              <button type="button" class="home-text-btn" data-testid="welcome-open-folder" @click="handleOpenFolder">
                <FolderOpen :size="13" aria-hidden="true" />
                <span>{{ t('workbench.homeOpenFolderEllipsis') }}</span>
              </button>
            </div>

            <ul v-if="recentWorkspaces.length > 0" class="home-list">
              <li v-for="item in recentWorkspaces" :key="item.record.id">
                <button
                  type="button"
                  class="home-list-item"
                  :title="item.record.root_path"
                  @click="handleOpenWorkspace(item.record.id, item.record.name || item.record.project_code)"
                >
                  <FolderGit2 class="home-list-icon" :size="15" aria-hidden="true" />
                  <span class="home-list-main">
                    <span class="home-list-name">{{ item.record.name || item.record.project_code }}</span>
                    <span class="home-list-sub sm-mono">{{ formatDisplayPath(item.record.root_path) }}</span>
                  </span>
                  <span v-if="item.mock_running" class="home-mini-tag">{{ t('workbench.homeStatusRunning') }}</span>
                  <ChevronRight class="home-list-chevron" :size="14" aria-hidden="true" />
                </button>
              </li>
            </ul>
            <p v-else class="home-empty">{{ t('workbench.homeEmptyWorkspaces') }}</p>
          </section>
        </div>

        <!-- Right Column: Core Modules + Mock Projects -->
        <div class="home-col home-col--side">
          <section class="home-panel" aria-labelledby="home-modules">
            <div class="home-panel-head">
              <h2 id="home-modules" class="home-panel-title">{{ t('workbench.homeModulesTitle') }}</h2>
            </div>
            <div class="home-module-rows">
              <button
                type="button"
                class="home-module-row"
                data-testid="welcome-open-mock-hub"
                @click="openMockHub"
              >
                <span class="home-module-icon home-module-icon--mock" aria-hidden="true">
                  <Server :size="18" :stroke-width="1.8" />
                </span>
                <span class="home-module-copy">
                  <span class="home-module-title">{{ t('workbench.homeMockTitle') }}</span>
                  <span class="home-module-desc">{{ t('workbench.homeMockShortDesc') }}</span>
                </span>
                <ArrowUpRight class="home-module-arrow" :size="15" aria-hidden="true" />
              </button>

              <button
                type="button"
                class="home-module-row"
                data-testid="welcome-traffic-capture"
                @click="openTrafficCapture"
              >
                <span class="home-module-icon home-module-icon--capture" aria-hidden="true">
                  <Radar :size="18" :stroke-width="1.8" />
                </span>
                <span class="home-module-copy">
                  <span class="home-module-title">{{ t('workbench.homeCaptureTitle') }}</span>
                  <span class="home-module-desc">{{ t('workbench.homeCaptureShortDesc') }}</span>
                </span>
                <ArrowUpRight class="home-module-arrow" :size="15" aria-hidden="true" />
              </button>
            </div>
          </section>

          <section class="home-panel home-panel--grow" aria-labelledby="home-mock-projects">
            <div class="home-panel-head">
              <h2 id="home-mock-projects" class="home-panel-title">{{ t('workbench.homeRecentMockProjects') }}</h2>
              <button type="button" class="home-text-btn" data-testid="welcome-new-mock-project" @click="openNewMockProject">
                <Plus :size="14" aria-hidden="true" />
                <span>{{ t('workbench.homeNewProject') }}</span>
              </button>
            </div>

            <ul v-if="recentProjects.length > 0" class="home-list">
              <li v-for="p in recentProjects" :key="p.record.id">
                <button
                  type="button"
                  class="home-list-item"
                  :title="projectMeta(p)"
                  @click="handleOpenProject(p)"
                >
                  <Server class="home-list-icon" :size="15" aria-hidden="true" />
                  <span class="home-list-main">
                    <span class="home-list-name">{{ p.record.name || p.record.project_code }}</span>
                    <span class="home-list-sub sm-mono">{{ p.record.project_code }}</span>
                  </span>
                  <span class="home-list-port sm-mono">{{ projectMeta(p) }}</span>
                  <ChevronRight class="home-list-chevron" :size="14" aria-hidden="true" />
                </button>
              </li>
            </ul>
            <p v-else class="home-empty">{{ t('workbench.homeEmptyProjects') }}</p>
          </section>
        </div>
      </div>

      <footer class="home-footer">
        <div class="home-shortcuts">
          <button type="button" class="home-shortcut" @click="openQuickRequest">
            <kbd class="sm-kbd">{{ shortcutNew }}</kbd>
            <span>{{ t('workbench.quickRequest') }}</span>
          </button>
          <button
            type="button"
            class="home-shortcut"
            @click="workbench.setCommandPaletteOpen(true)"
          >
            <kbd class="sm-kbd">{{ shortcutPalette }}</kbd>
            <span>{{ t('workbench.homeCommandPalette') }}</span>
          </button>
          <button type="button" class="home-shortcut" @click="openTrafficCapture">
            <kbd class="sm-kbd">{{ captureShortcutLabel }}</kbd>
            <span>{{ t('settings.shortcutCaptureOpen') }}</span>
          </button>
          <button type="button" class="home-shortcut" @click="openImportExport">
            <Import :size="12" aria-hidden="true" />
            <span>{{ t('workbench.homeImportCollection') }}</span>
          </button>
        </div>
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
  padding: 36px 36px 24px;
  background:
    radial-gradient(ellipse 680px 320px at 30% 0%, var(--sm-wb-accent-soft), transparent 72%),
    var(--sm-wb-bg);
  overflow-y: auto;
}

.home-shell {
  width: 100%;
  max-width: 960px;
  display: flex;
  flex-direction: column;
  gap: 20px;
  margin: auto 0;
}

.home-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 20px;
  flex-wrap: wrap;
}

.home-brand {
  flex: 1 1 300px;
  display: flex;
  align-items: center;
  gap: 14px;
  min-width: 0;
}

.home-logo {
  width: 44px;
  height: 44px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--sm-wb-radius-lg);
  background: var(--sm-wb-panel);
  border: 1px solid var(--sm-wb-accent-border);
  color: var(--sm-wb-accent);
}

.home-brand-copy {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.home-title {
  margin: 0;
  font-size: 21px;
  line-height: 1.3;
  font-weight: 650;
  letter-spacing: -0.01em;
  color: var(--sm-wb-text);
}

.home-subtitle {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--sm-wb-text-secondary);
}

.home-runtime {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.home-status-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 10px;
  border-radius: var(--sm-wb-radius-pill);
  background: var(--sm-wb-panel);
  border: 1px solid var(--sm-wb-border);
  font-size: 11.5px;
  line-height: 1.4;
  white-space: nowrap;
}

.home-status-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--sm-wb-text-muted);
  opacity: 0.5;
}

.home-status-dot.is-on {
  background: var(--sm-wb-success);
  opacity: 1;
  box-shadow: 0 0 0 3px var(--sm-wb-success-soft);
}

.home-status-label {
  color: var(--sm-wb-text-secondary);
}

.home-status-value {
  color: var(--sm-wb-text-regular);
}

.home-error {
  text-align: left;
}

.home-bento {
  display: grid;
  grid-template-columns: minmax(0, 1.42fr) minmax(0, 1fr);
  gap: 16px;
  align-items: stretch;
}

.home-col {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.home-hero {
  appearance: none;
  width: 100%;
  text-align: left;
  font-family: inherit;
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 22px 22px 18px;
  border-radius: var(--sm-wb-radius-lg);
  background:
    radial-gradient(circle at 100% 0%, var(--sm-wb-accent-soft), transparent 55%),
    linear-gradient(180deg, var(--sm-wb-accent-soft) 0%, var(--sm-wb-panel) 75%);
  border: 1px solid var(--sm-wb-accent-border);
  color: var(--sm-wb-text);
  cursor: pointer;
  transition:
    border-color var(--sm-wb-ease),
    box-shadow var(--sm-wb-ease),
    transform var(--sm-wb-ease);
}

.home-hero:hover {
  border-color: var(--sm-wb-accent);
  box-shadow: 0 0 0 3px var(--sm-wb-accent-soft);
}

.home-hero:active {
  transform: scale(0.994);
}

.home-hero:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: 2px;
}

.home-hero-head {
  display: flex;
  align-items: center;
  gap: 12px;
}

.home-hero-icon {
  width: 44px;
  height: 44px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--sm-wb-radius-md);
  background: var(--sm-wb-accent);
  color: var(--sm-wb-on-accent);
}

.home-hero-title {
  flex: 1 1 auto;
  font-size: 19px;
  font-weight: 650;
  letter-spacing: -0.01em;
  color: var(--sm-wb-text);
}

.home-hero-arrow {
  color: var(--sm-wb-accent);
  opacity: 0.65;
  transition: opacity var(--sm-wb-ease), transform var(--sm-wb-ease);
}

.home-hero:hover .home-hero-arrow {
  opacity: 1;
  transform: translate(2px, -2px);
}

.home-hero-desc {
  margin: 0;
  font-size: 13px;
  line-height: 1.65;
  color: var(--sm-wb-text-secondary);
  max-width: 46em;
}

.home-hero-foot {
  margin-top: 4px;
  padding-top: 12px;
  border-top: 1px dashed var(--sm-wb-border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.home-protocols {
  display: flex;
  align-items: center;
  gap: 5px;
  flex-wrap: wrap;
}

.home-hero-cta {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--sm-wb-accent);
}

.home-panel {
  min-width: 0;
  display: flex;
  flex-direction: column;
  border-radius: var(--sm-wb-radius-lg);
  background: var(--sm-wb-panel);
  border: 1px solid var(--sm-wb-border);
  overflow: hidden;
}

.home-panel--grow {
  flex: 1 1 auto;
}

.home-panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 11px 14px;
  border-bottom: 1px solid var(--sm-wb-border-subtle);
  background: var(--sm-wb-panel-alt);
}

.home-panel-title {
  margin: 0;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--sm-wb-text-regular);
}

.home-text-btn {
  appearance: none;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 8px;
  margin: -4px -6px;
  border: 0;
  border-radius: var(--sm-wb-radius-sm);
  background: transparent;
  color: var(--sm-wb-accent);
  font-family: inherit;
  font-size: 12px;
  cursor: pointer;
  transition: background-color var(--sm-wb-ease);
}

.home-text-btn:hover {
  background: var(--sm-wb-accent-soft);
}

.home-text-btn:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: 1px;
}

.home-module-rows {
  display: flex;
  flex-direction: column;
  padding: 4px 0;
}

.home-module-row {
  appearance: none;
  width: 100%;
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 13px 14px;
  border: 0;
  border-bottom: 1px solid var(--sm-wb-border-subtle);
  background: transparent;
  text-align: left;
  font-family: inherit;
  cursor: pointer;
  transition: background-color var(--sm-wb-ease);
}

.home-module-row:last-child {
  border-bottom: 0;
}

.home-module-row:hover {
  background: var(--sm-wb-hover);
}

.home-module-row:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: -2px;
}

.home-module-icon {
  width: 36px;
  height: 36px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid transparent;
}

.home-module-icon--mock {
  background: var(--sm-wb-success-soft);
  border-color: var(--sm-wb-success-border);
  color: var(--sm-wb-success);
}

.home-module-icon--capture {
  background: var(--sm-wb-warning-soft);
  border-color: var(--sm-wb-warning-border);
  color: var(--sm-wb-warning);
}

.home-module-copy {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.home-module-title {
  font-size: 13.5px;
  font-weight: 600;
  color: var(--sm-wb-text);
}

.home-module-desc {
  font-size: 12px;
  line-height: 1.45;
  color: var(--sm-wb-text-secondary);
}

.home-module-arrow {
  flex-shrink: 0;
  color: var(--sm-wb-text-muted);
  opacity: 0.4;
  transition: opacity var(--sm-wb-ease), color var(--sm-wb-ease);
}

.home-module-row:hover .home-module-arrow {
  opacity: 1;
  color: var(--sm-wb-accent);
}

.home-list {
  list-style: none;
  margin: 0;
  padding: 4px 0;
  display: flex;
  flex-direction: column;
}

.home-list-item {
  appearance: none;
  width: 100%;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 9px 14px;
  border: 0;
  background: transparent;
  text-align: left;
  font-family: inherit;
  color: var(--sm-wb-text);
  cursor: pointer;
  transition: background-color var(--sm-wb-ease);
}

.home-list-item:hover {
  background: var(--sm-wb-hover);
}

.home-list-item:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: -2px;
}

.home-list-icon {
  flex-shrink: 0;
  color: var(--sm-wb-text-muted);
}

.home-list-main {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.home-list-name {
  font-size: 12.5px;
  font-weight: 500;
  color: var(--sm-wb-text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.home-list-sub {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.home-list-port {
  flex-shrink: 0;
  font-size: 11px;
  color: var(--sm-wb-text-secondary);
}

.home-mini-tag {
  flex-shrink: 0;
  padding: 2px 6px;
  border-radius: var(--sm-wb-radius-sm);
  background: var(--sm-wb-success-soft);
  color: var(--sm-wb-success);
  font-size: 10.5px;
}

.home-list-chevron {
  flex-shrink: 0;
  color: var(--sm-wb-text-muted);
  opacity: 0.45;
}

.home-list-item:hover .home-list-chevron {
  opacity: 1;
  color: var(--sm-wb-accent);
}

.home-empty {
  margin: 0;
  padding: 18px 14px;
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
}

.home-shortcuts {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px 12px;
}

.home-shortcut {
  appearance: none;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 8px;
  margin-left: -8px;
  border: 0;
  border-radius: var(--sm-wb-radius-sm);
  background: transparent;
  color: var(--sm-wb-text-muted);
  font-family: inherit;
  font-size: 11.5px;
  cursor: pointer;
  transition: color var(--sm-wb-ease), background-color var(--sm-wb-ease);
}

.home-shortcut:hover {
  color: var(--sm-wb-text);
  background: var(--sm-wb-hover);
}

.home-shortcut:focus-visible {
  outline: 2px solid var(--sm-wb-accent);
  outline-offset: 1px;
}

@media (max-width: 880px) {
  .home-pane {
    padding: 24px 20px;
  }

  .home-bento {
    grid-template-columns: 1fr;
  }
}

@media (prefers-reduced-motion: reduce) {
  .home-hero,
  .home-hero-arrow,
  .home-text-btn,
  .home-list-item,
  .home-module-row,
  .home-module-arrow {
    transition: none;
  }

  .home-hero:active {
    transform: none;
  }
}
</style>
