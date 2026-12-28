<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  AlertCircle,
  Cloud,
  CloudDownload,
  CloudUpload,
  FolderInput,
  FolderOpen,
  FolderPlus,
  HardDrive,
  Info,
  Network,
  RefreshCw,
  Search,
  Server,
  SlidersHorizontal,
  Trash2,
  X,
} from 'lucide-vue-next'
import { hostClient, isTauriRuntime } from '../../services/hostClient.ts'
import { useMockProjectsStore } from '../../stores/mockProjects.ts'
import { useStorageStore } from '../../stores/storage.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import type { MockProjectSummary } from '../../types/host.ts'
import { formatHostError } from '../../utils/hostError.ts'
import {
  buildLocalMockUrl,
  standalonePrefixMode,
  validateOptionalStandalonePort,
  type MockHubEntry,
  type MockHubSourceFilter,
} from '../../utils/mockHub.ts'
import { formatDisplayPath } from '../../utils/workspacePath.ts'

const emit = defineEmits<{
  (event: 'open-project', project: MockProjectSummary): void
}>()

const { t } = useI18n()
const workbench = useWorkbenchStore()
const storage = useStorageStore()
const mockProjects = useMockProjectsStore()

const toast = ref<{ tone: 'success' | 'danger'; text: string } | null>(null)
const standaloneOpenId = ref<string | null>(null)
const standalonePortInput = ref<string | number>('')
const standaloneKeepPrefixInput = ref(true)
const standaloneError = ref('')

const importModalOpen = ref(false)
const importSourcePath = ref('')
const importError = ref('')
const importNotice = ref('')
const importing = ref(false)

const deleteTarget = ref<MockProjectSummary | null>(null)
const deleteFilesChecked = ref(false)
const deleting = ref(false)

const sourceFilters = computed<Array<{ value: MockHubSourceFilter; label: string }>>(() => [
  { value: 'all', label: t('mockHub.filterAll') },
  { value: 'local_only', label: t('mockHub.filterLocalOnly') },
  { value: 'synced', label: t('mockHub.filterSynced') },
  { value: 'cloud_only', label: t('mockHub.filterCloudOnly') },
])

function openDeleteModal(project: MockProjectSummary): void {
  deleteTarget.value = project
  deleteFilesChecked.value = false
}

function closeDeleteModal(): void {
  if (deleting.value) return
  deleteTarget.value = null
}

async function handleConfirmDelete(): Promise<void> {
  const target = deleteTarget.value
  if (!target || deleting.value) return
  deleting.value = true
  try {
    const ok = await mockProjects.deleteProject(target.record.id, deleteFilesChecked.value)
    if (ok) {
      showToast('success', t('mockHub.deleteProjectSuccess', { code: target.record.project_code }))
      deleteTarget.value = null
    } else if (mockProjects.lastError) {
      showToast('danger', formatHostError(mockProjects.lastError, workbench.locale))
    }
  } finally {
    deleting.value = false
  }
}

function syncStatusDetailLabel(project: MockProjectSummary): string | null {
  const st = mockProjects.syncStatusById[project.record.id]
  if (!st) return null
  if (!st.has_baseline) return t('mockHub.syncStatusNoBaseline')
  if (st.is_dirty) return t('mockHub.syncStatusDirty', { n: st.dirty_count })
  return t('mockHub.syncStatusClean')
}

let toastTimer: ReturnType<typeof setTimeout> | null = null

function showToast(tone: 'success' | 'danger', text: string): void {
  toast.value = { tone, text }
  if (toastTimer) clearTimeout(toastTimer)
  toastTimer = setTimeout(() => {
    toast.value = null
  }, 3200)
}

const totalLocalCount = computed(() => mockProjects.projects.length)
const mountedCount = computed(() => mockProjects.mountedProjects.length)
const syncedCount = computed(
  () =>
    mockProjects.projects.filter(
      (item) => Boolean(item.record.remote_server_url?.trim() || item.record.remote_project_id?.trim()),
    ).length,
)
const cloudOnlyCount = computed(
  () => mockProjects.hubEntries.filter((entry) => entry.syncStatus === 'cloud_only').length,
)

const hasAnyEntries = computed(() => mockProjects.filteredHubEntries.length > 0)
const isSearching = computed(() => mockProjects.searchQuery.trim().length > 0)

function statusBadgeLabel(entry: MockHubEntry): string {
  if (entry.syncStatus === 'synced') return t('mockHub.statusSynced')
  if (entry.syncStatus === 'cloud_only') return t('mockHub.statusCloudOnly')
  return t('mockHub.statusLocalOnly')
}

function statusBadgeClass(entry: MockHubEntry): string {
  if (entry.syncStatus === 'synced') return 'sm-pill-badge--success'
  if (entry.syncStatus === 'cloud_only') return 'sm-pill-badge--accent'
  return ''
}

function gatewayUrlPreview(project: MockProjectSummary): string {
  const port = project.gateway_port ?? storage.gatewayPort
  return buildLocalMockUrl(port, project.record.local_route_slug || project.record.project_code)
}

function standaloneHintText(code: string, keepPrefix: boolean): string {
  return standalonePrefixMode(keepPrefix) === 'prefix_only'
    ? t('mockHub.standalonePrefixOnlyHint', { code })
    : t('mockHub.standaloneDualMatchHint', { code })
}

async function handleRefresh(): Promise<void> {
  await mockProjects.refreshAll()
}

async function handleToggleGateway(project: MockProjectSummary, event: Event): Promise<void> {
  const input = event.target instanceof HTMLInputElement ? event.target : null
  const nextEnabled = !project.record.enabled
  const updated = await mockProjects.toggleGateway(project.record.id, nextEnabled)
  if (!updated) {
    if (input) {
      input.checked = project.record.enabled
    }
    if (mockProjects.lastError) {
      showToast('danger', formatHostError(mockProjects.lastError, workbench.locale))
    }
    return
  }
  if (input) {
    input.checked = updated.record.enabled
  }
}

function toggleStandaloneEditor(project: MockProjectSummary): void {
  if (standaloneOpenId.value === project.record.id) {
    standaloneOpenId.value = null
    return
  }
  standaloneOpenId.value = project.record.id
  standalonePortInput.value =
    project.record.standalone_port !== null ? String(project.record.standalone_port) : ''
  standaloneKeepPrefixInput.value = project.record.standalone_keep_prefix
  standaloneError.value = ''
}

async function handleSaveStandalone(project: MockProjectSummary): Promise<void> {
  standaloneError.value = ''
  const check = validateOptionalStandalonePort(standalonePortInput.value)
  if (!check.valid) {
    standaloneError.value = t('mockHub.standalonePortInvalid')
    return
  }
  const updated = await mockProjects.setStandalone(
    project.record.id,
    check.port,
    standaloneKeepPrefixInput.value,
  )
  if (!updated) {
    standaloneError.value = mockProjects.lastError
      ? formatHostError(mockProjects.lastError, workbench.locale)
      : t('mockHub.standalonePortInvalid')
    return
  }
  standaloneOpenId.value = null
  showToast('success', t('mockHub.actionStandaloneSavedToast'))
}

async function handleClearStandalone(project: MockProjectSummary): Promise<void> {
  standaloneError.value = ''
  const updated = await mockProjects.setStandalone(
    project.record.id,
    null,
    standaloneKeepPrefixInput.value,
  )
  if (!updated) {
    standaloneError.value = mockProjects.lastError
      ? formatHostError(mockProjects.lastError, workbench.locale)
      : t('mockHub.standalonePortInvalid')
    return
  }
  standaloneOpenId.value = null
  showToast('success', t('mockHub.actionStandaloneSavedToast'))
}

async function handlePullCloud(code: string): Promise<void> {
  const pulled = await mockProjects.pullCloudProject(code)
  if (!pulled) {
    if (mockProjects.lastError) {
      showToast('danger', formatHostError(mockProjects.lastError, workbench.locale))
    }
    return
  }
  showToast('success', t('mockHub.actionPulledToast', { code: pulled.record.project_code }))
}

async function handlePublishLocal(project: MockProjectSummary): Promise<void> {
  if (!storage.isServerSignedIn) {
    workbench.setActiveModule('sync')
    return
  }
  const published = await mockProjects.publishLocalProject(project.record.id)
  if (!published) {
    if (mockProjects.lastError) {
      showToast('danger', formatHostError(mockProjects.lastError, workbench.locale))
    }
    return
  }
  showToast('success', t('mockHub.actionPublishedToast', { code: published.record.project_code }))
}

function openImportModal(): void {
  importSourcePath.value = ''
  importError.value = ''
  importNotice.value = ''
  importModalOpen.value = true
}

function closeImportModal(): void {
  if (importing.value) return
  importModalOpen.value = false
}

async function handleBrowseImportFolder(): Promise<void> {
  importNotice.value = ''
  importError.value = ''
  if (!isTauriRuntime()) {
    importNotice.value = t('mockHub.importBrowserHint')
    return
  }
  try {
    const picked = await hostClient.pickFolder()
    if (picked) {
      importSourcePath.value = picked
    }
  } catch (err: unknown) {
    importError.value = formatHostError(err, workbench.locale)
  }
}

async function handleSubmitImport(): Promise<void> {
  if (importing.value) return
  importError.value = ''
  const trimmed = importSourcePath.value.trim()
  if (!trimmed) {
    importError.value = t('mockHub.importPathRequired')
    return
  }
  importing.value = true
  try {
    const imported = await mockProjects.importLegacyProject(trimmed)
    if (!imported) {
      importError.value = mockProjects.lastError
        ? formatHostError(mockProjects.lastError, workbench.locale)
        : t('mockHub.importPathRequired')
      return
    }
    importModalOpen.value = false
    showToast('success', t('mockHub.actionImportedToast', { code: imported.record.project_code }))
  } finally {
    importing.value = false
  }
}

function handleKeyDown(event: KeyboardEvent): void {
  if (importModalOpen.value && event.key === 'Escape') {
    event.preventDefault()
    event.stopPropagation()
    closeImportModal()
  }
}

onMounted(() => {
  document.addEventListener('keydown', handleKeyDown, true)
  void mockProjects.refreshAll()
})

onBeforeUnmount(() => {
  if (toastTimer) clearTimeout(toastTimer)
  document.removeEventListener('keydown', handleKeyDown, true)
})
</script>

<template>
  <section class="mock-hub" data-testid="mock-hub-view">
    <header class="hub-header">
      <div class="hub-heading">
        <div class="hub-title-row">
          <Server :size="18" class="hub-title-icon" />
          <h1 class="hub-title">{{ t('mockHub.title') }}</h1>
        </div>
        <p class="hub-subtitle">{{ t('mockHub.subtitle') }}</p>
      </div>

      <div class="hub-header-actions">
        <button
          type="button"
          class="sm-btn sm-btn--sm"
          data-testid="mock-hub-refresh-btn"
          :disabled="mockProjects.loading || mockProjects.cloudLoading"
          @click="handleRefresh"
        >
          <RefreshCw :size="13" />
          <span>{{ t('mockHub.refresh') }}</span>
        </button>

        <button
          type="button"
          class="sm-btn sm-btn--sm"
          data-testid="mock-hub-import-btn"
          @click="openImportModal"
        >
          <FolderInput :size="13" />
          <span>{{ t('mockHub.importLegacy') }}</span>
        </button>

        <button
          type="button"
          class="sm-btn sm-btn--sm sm-btn--primary"
          data-testid="mock-hub-create-btn"
          @click="workbench.openCreateProjectModal()"
        >
          <FolderPlus :size="13" />
          <span>{{ t('mockHub.createProject') }}</span>
        </button>
      </div>
    </header>

    <div class="hub-toolbar">
      <div class="hub-search-wrap">
        <Search :size="13" class="hub-search-icon" />
        <input
          v-model="mockProjects.searchQuery"
          type="text"
          class="sm-input hub-search-input"
          data-testid="mock-hub-search-input"
          :placeholder="t('mockHub.searchPlaceholder')"
        />
        <button
          v-if="mockProjects.searchQuery"
          type="button"
          class="search-clear-btn"
          :aria-label="t('mockHub.clearSearch')"
          @click="mockProjects.searchQuery = ''"
        >
          <X :size="12" />
        </button>
      </div>

      <div class="hub-stats" role="group" data-testid="mock-hub-source-filters">
        <button
          v-for="opt in sourceFilters"
          :key="opt.value"
          type="button"
          class="sm-btn sm-btn--sm"
          :class="mockProjects.sourceFilter === opt.value ? 'sm-btn--primary' : ''"
          :data-testid="`mock-hub-filter-${opt.value}`"
          @click="mockProjects.sourceFilter = opt.value"
        >
          {{ opt.label }}
        </button>
      </div>

      <div class="hub-stats">
        <span class="stat-chip">
          <HardDrive :size="12" />
          <span>{{ t('mockHub.statLocal') }}</span>
          <strong class="sm-mono">{{ totalLocalCount }}</strong>
        </span>
        <span class="stat-chip">
          <Network :size="12" />
          <span>{{ t('mockHub.statMounted') }}</span>
          <strong class="sm-mono">{{ mountedCount }}</strong>
        </span>
        <span class="stat-chip">
          <Cloud :size="12" />
          <span>{{ t('mockHub.statSynced') }}</span>
          <strong class="sm-mono">{{ syncedCount }}</strong>
        </span>
        <span v-if="storage.isServerSignedIn" class="stat-chip">
          <CloudDownload :size="12" />
          <span>{{ t('mockHub.statCloudOnly') }}</span>
          <strong class="sm-mono">{{ cloudOnlyCount }}</strong>
        </span>
      </div>

      <div
        v-if="storage.root"
        class="storage-root-chip sm-mono"
        :title="`${t('mockHub.storageRootLabel')}: ${formatDisplayPath(storage.root)}`"
      >
        <FolderOpen :size="12" />
        <span class="truncate">{{ formatDisplayPath(storage.root) }}</span>
      </div>
    </div>

    <div v-if="toast" class="hub-toast" :class="`hub-toast--${toast.tone}`" role="status">
      <span>{{ toast.text }}</span>
      <button type="button" class="toast-close-btn" @click="toast = null">
        <X :size="12" />
      </button>
    </div>

    <div v-if="mockProjects.cloudError" class="sm-alert sm-alert--warning hub-banner" role="alert">
      <AlertCircle :size="14" class="alert-icon" />
      <span>
        <strong>{{ t('mockHub.cloudNoticeTitle') }}:</strong>
        {{ formatHostError(mockProjects.cloudError, workbench.locale) }}
      </span>
    </div>

    <div class="hub-body sm-scroll">
      <div v-if="!hasAnyEntries" class="hub-empty" data-testid="mock-hub-empty">
        <Server :size="28" class="empty-icon" />
        <h2 class="empty-title">
          {{ isSearching ? t('mockHub.emptySearchTitle') : t('mockHub.emptyTitle') }}
        </h2>
        <p class="empty-desc">
          {{ isSearching ? t('mockHub.emptySearchDesc') : t('mockHub.emptyDesc') }}
        </p>
        <div class="empty-actions">
          <button
            v-if="isSearching"
            type="button"
            class="sm-btn"
            @click="mockProjects.searchQuery = ''"
          >
            {{ t('mockHub.clearSearch') }}
          </button>
          <template v-else>
            <button
              type="button"
              class="sm-btn sm-btn--primary"
              @click="workbench.openCreateProjectModal()"
            >
              <FolderPlus :size="14" />
              <span>{{ t('mockHub.createProject') }}</span>
            </button>
            <button type="button" class="sm-btn" @click="openImportModal">
              <FolderInput :size="14" />
              <span>{{ t('mockHub.importLegacy') }}</span>
            </button>
          </template>
        </div>
      </div>

      <div v-else class="hub-list" data-testid="mock-hub-list">
        <article
          v-for="entry in mockProjects.filteredHubEntries"
          :key="entry.key"
          class="hub-card"
          :data-testid="`mock-hub-card-${entry.code}`"
        >
          <div class="card-main">
            <div class="card-header-row">
              <span
                v-if="entry.local"
                class="sm-status-dot"
                :class="{ 'sm-status-dot--running': entry.local.mounted_on_gateway }"
              />
              <h2 class="card-title truncate">{{ entry.name }}</h2>
              <span class="card-code sm-mono">{{ entry.code }}</span>
              <span
                class="sm-pill-badge"
                :class="statusBadgeClass(entry)"
                :data-testid="`mock-hub-badge-${entry.code}`"
              >
                {{ statusBadgeLabel(entry) }}
              </span>
              <span
                v-if="entry.local && syncStatusDetailLabel(entry.local)"
                class="sm-pill-badge"
                :class="mockProjects.syncStatusById[entry.local.record.id]?.is_dirty ? 'sm-pill-badge--warning' : ''"
                :data-testid="`mock-hub-sync-state-${entry.code}`"
              >
                {{ syncStatusDetailLabel(entry.local) }}
              </span>
              <span v-if="entry.cloud?.my_role" class="sm-pill-badge">
                {{ t('mockHub.actionRoleLabel', { role: entry.cloud.my_role }) }}
              </span>
            </div>

            <div class="card-meta-row">
              <template v-if="entry.local">
                <span class="meta-item sm-mono" :title="entry.local.record.relative_path">
                  <FolderOpen :size="12" />
                  <span>{{ entry.local.record.relative_path }}</span>
                </span>
                <span v-if="entry.local.mounted_on_gateway" class="meta-item meta-item--success sm-mono">
                  <Network :size="12" />
                  <span>{{ t('mockHub.gatewayMountedUrl', { url: gatewayUrlPreview(entry.local) }) }}</span>
                </span>
                <span v-else-if="entry.local.record.enabled" class="meta-item">
                  <Network :size="12" />
                  <span>{{ t('mockHub.gatewayOfflineHint') }}</span>
                </span>
                <span v-else class="meta-item">
                  <Network :size="12" />
                  <span>{{ t('mockHub.gatewayDisabledHint') }}</span>
                </span>
                <span
                  v-if="entry.local.record.standalone_port !== null"
                  class="meta-item sm-mono"
                  :title="standaloneHintText(entry.code, entry.local.record.standalone_keep_prefix)"
                >
                  <SlidersHorizontal :size="12" />
                  <span>
                    :{{ entry.local.record.standalone_port }}
                    ({{
                      entry.local.record.standalone_keep_prefix
                        ? t('topbar.gatewayPrefixKept')
                        : t('topbar.gatewayDualMatch')
                    }})
                  </span>
                </span>
              </template>
              <template v-else-if="entry.cloud">
                <span v-if="entry.cloud.base_path" class="meta-item sm-mono">
                  {{ entry.cloud.base_path }}
                </span>
                <span v-if="entry.cloud.description" class="meta-item truncate">
                  {{ entry.cloud.description }}
                </span>
              </template>
            </div>

            <div v-if="entry.local?.last_error" class="sm-alert sm-alert--danger card-error" role="alert">
              <AlertCircle :size="13" class="alert-icon" />
              <span>{{ formatHostError(entry.local.last_error, workbench.locale) }}</span>
            </div>
          </div>

          <div class="card-actions">
            <template v-if="entry.local">
              <label
                class="gateway-switch"
                :title="
                  entry.local.record.enabled
                    ? t('mockHub.gatewayToggleDisable')
                    : t('mockHub.gatewayToggleEnable')
                "
              >
                <input
                  type="checkbox"
                  class="sm-checkbox"
                  :checked="entry.local.record.enabled"
                  :disabled="mockProjects.isProjectBusy(entry.local.record.id)"
                  :data-testid="`mock-hub-gateway-toggle-${entry.code}`"
                  @change="handleToggleGateway(entry.local, $event)"
                />
                <span>{{ t('topbar.gatewayLabel') }}</span>
              </label>

              <button
                type="button"
                class="sm-btn sm-btn--sm"
                :data-testid="`mock-hub-standalone-btn-${entry.code}`"
                @click="toggleStandaloneEditor(entry.local)"
              >
                <SlidersHorizontal :size="12" />
                <span>
                  {{
                    entry.local.record.standalone_port !== null
                      ? `:${entry.local.record.standalone_port}`
                      : t('mockHub.standaloneConfigure')
                  }}
                </span>
              </button>

              <button
                type="button"
                class="sm-btn sm-btn--sm"
                :disabled="mockProjects.isProjectBusy(entry.local.record.id)"
                :title="
                  storage.isServerSignedIn
                    ? t('mockHub.actionSignedInHint', { server: storage.activeServerProfile?.server_url ?? '' })
                    : t('mockHub.actionSignInToPublish')
                "
                :data-testid="`mock-hub-publish-btn-${entry.code}`"
                @click="handlePublishLocal(entry.local)"
              >
                <CloudUpload :size="12" />
                <span>
                  {{
                    entry.syncStatus === 'synced'
                      ? t('mockHub.actionPushUpdate')
                      : t('mockHub.actionPublish')
                  }}
                </span>
              </button>

              <button
                type="button"
                class="sm-btn sm-btn--sm sm-btn--primary"
                :data-testid="`mock-hub-open-btn-${entry.code}`"
                @click="emit('open-project', entry.local)"
              >
                <span>{{ t('mockHub.actionOpenRoutes') }}</span>
              </button>

              <button
                type="button"
                class="sm-btn sm-btn--sm sm-btn--danger"
                :disabled="mockProjects.isProjectBusy(entry.local.record.id)"
                :title="t('mockHub.deleteProjectBtn')"
                :data-testid="`mock-hub-delete-btn-${entry.code}`"
                @click="openDeleteModal(entry.local)"
              >
                <Trash2 :size="12" />
              </button>
            </template>

            <template v-else-if="entry.cloud">
              <button
                type="button"
                class="sm-btn sm-btn--sm sm-btn--primary"
                :disabled="mockProjects.isProjectBusy(`cloud:${entry.cloud.code}`)"
                :data-testid="`mock-hub-pull-btn-${entry.code}`"
                @click="handlePullCloud(entry.cloud.code)"
              >
                <CloudDownload :size="12" />
                <span>{{ t('mockHub.actionPullCloud') }}</span>
              </button>
            </template>
          </div>

          <!-- Per-Project Standalone Port & Prefix Configuration Drawer -->
          <div
            v-if="entry.local && standaloneOpenId === entry.local.record.id"
            class="standalone-drawer"
            :data-testid="`mock-hub-standalone-drawer-${entry.code}`"
          >
            <div class="standalone-row">
              <label class="standalone-field">
                <span class="field-label">{{ t('mockHub.standaloneLabel') }}</span>
                <input
                  v-model="standalonePortInput"
                  type="number"
                  min="1"
                  max="65535"
                  class="sm-input sm-mono standalone-port-input"
                  :placeholder="t('mockHub.standalonePortPlaceholder')"
                  @keydown.enter.prevent="handleSaveStandalone(entry.local)"
                />
              </label>

              <label class="sm-checkbox-label standalone-checkbox">
                <input
                  v-model="standaloneKeepPrefixInput"
                  type="checkbox"
                  class="sm-checkbox"
                  :data-testid="`mock-hub-prefix-toggle-${entry.code}`"
                />
                <span>{{ t('mockHub.standaloneKeepPrefix', { code: entry.code }) }}</span>
              </label>

              <div class="standalone-actions">
                <button
                  type="button"
                  class="sm-btn sm-btn--sm sm-btn--primary"
                  :disabled="mockProjects.isProjectBusy(entry.local.record.id)"
                  @click="handleSaveStandalone(entry.local)"
                >
                  {{ t('mockHub.standaloneSave') }}
                </button>
                <button
                  v-if="entry.local.record.standalone_port !== null"
                  type="button"
                  class="sm-btn sm-btn--sm sm-btn--ghost"
                  :disabled="mockProjects.isProjectBusy(entry.local.record.id)"
                  @click="handleClearStandalone(entry.local)"
                >
                  {{ t('mockHub.standaloneClear') }}
                </button>
              </div>
            </div>

            <p class="standalone-hint">
              <Info :size="13" class="hint-icon" />
              <span>{{ standaloneHintText(entry.code, standaloneKeepPrefixInput) }}</span>
            </p>

            <div v-if="standaloneError" class="sm-alert sm-alert--danger" role="alert">
              <AlertCircle :size="13" class="alert-icon" />
              <span>{{ standaloneError }}</span>
            </div>
          </div>
        </article>
      </div>
    </div>

    <!-- Delete Mock Project Confirm Modal -->
    <Teleport to="body">
      <Transition name="sm-modal">
        <div
          v-if="deleteTarget"
          class="sm-modal-backdrop"
          role="alertdialog"
          aria-modal="true"
          :aria-label="t('mockHub.deleteProjectTitle')"
          data-testid="mock-hub-delete-modal"
          @mousedown.self="closeDeleteModal"
        >
          <div class="sm-modal-card import-card">
            <div class="sm-modal-header">
              <h2 class="sm-modal-title">
                <Trash2 :size="16" class="hub-title-icon" />
                <span>{{ t('mockHub.deleteProjectTitle') }}</span>
              </h2>
              <button
                type="button"
                class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm"
                :disabled="deleting"
                :aria-label="t('modals.cancel')"
                @click="closeDeleteModal"
              >
                <X :size="15" />
              </button>
            </div>
            <div class="sm-modal-body">
              <p class="import-desc">
                {{
                  t('mockHub.deleteProjectConfirmMsg', {
                    name: deleteTarget.record.name || deleteTarget.record.project_code,
                    code: deleteTarget.record.project_code,
                  })
                }}
              </p>
              <label class="sm-checkbox-label">
                <input
                  v-model="deleteFilesChecked"
                  type="checkbox"
                  class="sm-checkbox"
                  data-testid="mock-hub-delete-files-checkbox"
                  :disabled="deleting"
                />
                <span>{{ t('mockHub.deleteFilesCheckbox') }}</span>
              </label>
              <div class="sm-modal-footer import-footer">
                <button
                  type="button"
                  class="sm-btn"
                  :disabled="deleting"
                  @click="closeDeleteModal"
                >
                  {{ t('modals.cancel') }}
                </button>
                <button
                  type="button"
                  class="sm-btn sm-btn--danger"
                  :disabled="deleting"
                  data-testid="mock-hub-delete-confirm-btn"
                  @click="handleConfirmDelete"
                >
                  {{ t('mockHub.deleteProjectBtn') }}
                </button>
              </div>
            </div>
          </div>
        </div>
      </Transition>
    </Teleport>

    <!-- Import Legacy Project Folder Modal -->
    <Teleport to="body">
      <Transition name="sm-modal">
        <div
          v-if="importModalOpen"
          class="sm-modal-backdrop"
          role="dialog"
          aria-modal="true"
          :aria-label="t('mockHub.importTitle')"
          data-testid="mock-hub-import-modal"
          @mousedown.self="closeImportModal"
        >
          <div class="sm-modal-card import-card">
            <div class="sm-modal-header">
              <h2 class="sm-modal-title">
                <FolderInput :size="16" class="hub-title-icon" />
                <span>{{ t('mockHub.importTitle') }}</span>
              </h2>
              <button
                type="button"
                class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm"
                :disabled="importing"
                :aria-label="t('modals.cancel')"
                @click="closeImportModal"
              >
                <X :size="15" />
              </button>
            </div>

            <form class="sm-modal-body" @submit.prevent="handleSubmitImport">
              <p class="import-desc">{{ t('mockHub.importDesc') }}</p>

              <div class="form-field">
                <label class="field-label" for="sm-import-legacy-dir">
                  {{ t('mockHub.importPathLabel') }}
                </label>
                <div class="import-path-row">
                  <input
                    id="sm-import-legacy-dir"
                    v-model="importSourcePath"
                    type="text"
                    class="sm-input sm-mono import-path-input"
                    data-testid="mock-hub-import-path-input"
                    :placeholder="t('mockHub.importPathPlaceholder')"
                    :disabled="importing"
                  />
                  <button
                    type="button"
                    class="sm-btn"
                    :disabled="importing"
                    @click="handleBrowseImportFolder"
                  >
                    <FolderOpen :size="14" />
                    <span>{{ t('mockHub.importBrowse') }}</span>
                  </button>
                </div>
              </div>

              <div v-if="importNotice" class="sm-alert sm-alert--info" role="status">
                <Info :size="14" class="alert-icon" />
                <span>{{ importNotice }}</span>
              </div>

              <div v-if="importError" class="sm-alert sm-alert--danger" role="alert">
                <AlertCircle :size="14" class="alert-icon" />
                <span>{{ importError }}</span>
              </div>

              <div class="sm-modal-footer import-footer">
                <button
                  type="button"
                  class="sm-btn"
                  :disabled="importing"
                  @click="closeImportModal"
                >
                  {{ t('modals.cancel') }}
                </button>
                <button
                  type="submit"
                  class="sm-btn sm-btn--primary"
                  data-testid="mock-hub-import-submit-btn"
                  :disabled="importing"
                >
                  {{ importing ? t('mockHub.importSubmitting') : t('mockHub.importSubmit') }}
                </button>
              </div>
            </form>
          </div>
        </div>
      </Transition>
    </Teleport>
  </section>
</template>

<style scoped>
.mock-hub {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-width: 0;
  min-height: 0;
  background: var(--sm-wb-bg);
  overflow: hidden;
}

.hub-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  padding: 16px 20px 12px;
  border-bottom: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel);
  flex-wrap: wrap;
}

.hub-heading {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.hub-title-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.hub-title-icon {
  color: var(--sm-wb-accent);
  flex-shrink: 0;
}

.hub-title {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  color: var(--sm-wb-text);
}

.hub-subtitle {
  margin: 0;
  font-size: 12.5px;
  color: var(--sm-wb-text-secondary);
}

.hub-header-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.hub-toolbar {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 20px;
  border-bottom: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  flex-wrap: wrap;
}

.hub-search-wrap {
  position: relative;
  display: flex;
  align-items: center;
  flex: 1 1 260px;
  max-width: 420px;
}

.hub-search-icon {
  position: absolute;
  left: 9px;
  color: var(--sm-wb-text-muted);
  pointer-events: none;
}

.hub-search-input {
  width: 100%;
  height: 30px;
  padding-left: 28px;
  padding-right: 26px;
  font-size: 12px;
}

.search-clear-btn {
  position: absolute;
  right: 6px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 2px;
  border: none;
  border-radius: var(--sm-wb-radius-sm);
  background: transparent;
  color: var(--sm-wb-text-muted);
  cursor: pointer;
}

.hub-stats {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.stat-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border-radius: var(--sm-wb-radius-pill);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-bg);
  color: var(--sm-wb-text-secondary);
  font-size: 11.5px;
}

.stat-chip strong {
  color: var(--sm-wb-text);
}

.storage-root-chip {
  margin-left: auto;
  max-width: 300px;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 8px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-bg);
  color: var(--sm-wb-text-muted);
  font-size: 11px;
}

.hub-toast {
  margin: 10px 20px 0;
  padding: 7px 12px;
  border-radius: var(--sm-wb-radius-sm);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  font-size: 12px;
  font-weight: 600;
}

.hub-toast--success {
  background: var(--sm-wb-success-soft);
  color: var(--sm-wb-success);
  border: 1px solid var(--sm-wb-success-border);
}

.hub-toast--danger {
  background: var(--sm-wb-danger-soft);
  color: var(--sm-wb-danger);
  border: 1px solid var(--sm-wb-danger);
}

.toast-close-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 2px;
  border: none;
  background: transparent;
  color: inherit;
  cursor: pointer;
}

.hub-banner {
  margin: 10px 20px 0;
}

.hub-body {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  padding: 16px 20px 24px;
}

.hub-empty {
  max-width: 480px;
  margin: 48px auto 0;
  padding: 32px 24px;
  border-radius: var(--sm-wb-radius-lg);
  border: 1px dashed var(--sm-wb-border-strong);
  background: var(--sm-wb-panel);
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  gap: 12px;
}

.empty-icon {
  color: var(--sm-wb-accent);
}

.empty-title {
  margin: 0;
  font-size: 15px;
  font-weight: 700;
  color: var(--sm-wb-text);
}

.empty-desc {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--sm-wb-text-secondary);
}

.empty-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  justify-content: center;
}

.hub-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.hub-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 14px 16px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel);
  transition: border-color var(--sm-wb-ease);
}

.hub-card:hover {
  border-color: var(--sm-wb-border-strong);
}

.card-main {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.card-header-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.card-title {
  margin: 0;
  font-size: 14px;
  font-weight: 700;
  color: var(--sm-wb-text);
}

.card-code {
  padding: 1px 6px;
  border-radius: var(--sm-wb-radius-sm);
  background: var(--sm-wb-bg);
  border: 1px solid var(--sm-wb-border);
  color: var(--sm-wb-text-secondary);
  font-size: 11px;
}

.card-meta-row {
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
  font-size: 11.5px;
  color: var(--sm-wb-text-muted);
}

.meta-item {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
}

.meta-item--success {
  color: var(--sm-wb-success);
}

.card-error {
  margin-top: 2px;
}

.card-actions {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
  padding-top: 8px;
  border-top: 1px solid var(--sm-wb-border);
}

.gateway-switch {
  margin-right: auto;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--sm-wb-text-regular);
  cursor: pointer;
}

.standalone-drawer {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.standalone-row {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.standalone-field {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.field-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--sm-wb-text-regular);
  white-space: nowrap;
}

.standalone-port-input {
  width: 170px;
  height: 28px;
  font-size: 12px;
}

.standalone-checkbox {
  font-size: 12px;
}

.standalone-actions {
  margin-left: auto;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.standalone-hint {
  margin: 0;
  display: flex;
  align-items: flex-start;
  gap: 6px;
  font-size: 11.5px;
  line-height: 1.45;
  color: var(--sm-wb-text-muted);
}

.hint-icon {
  flex-shrink: 0;
  margin-top: 2px;
  color: var(--sm-wb-accent);
}

.alert-icon {
  flex-shrink: 0;
}

.import-card {
  max-width: 520px;
}

.import-desc {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--sm-wb-text-secondary);
}

.form-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.import-path-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.import-path-input {
  flex: 1 1 auto;
  min-width: 0;
}

.import-footer {
  padding: 12px 0 0;
  border-top: 1px solid var(--sm-wb-border);
  background: transparent;
}

.truncate {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
