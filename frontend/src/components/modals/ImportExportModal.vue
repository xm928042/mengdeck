<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  AlertTriangle,
  ArrowDownToLine,
  ArrowUpFromLine,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  FolderOpen,
  Info,
  ShieldAlert,
  X,
} from 'lucide-vue-next'
import { hostClient } from '../../services/hostClient.ts'
import { useNotificationsStore } from '../../stores/notifications.ts'
import { useRequestsStore } from '../../stores/requests.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import { useWorkspaceStore } from '../../stores/workspace.ts'
import type {
  ExportFormatInput,
  ImportDiagnostic,
  ImportFormat,
  ImportReport,
  PersonalRequestImportReport,
  SkippedScriptReport,
} from '../../types/host.ts'
import {
  computeApiKey,
  summarizeImportReport,
  type ImportReportSummary,
} from '../../utils/apiDraft.ts'
import { formatHostError } from '../../utils/hostError.ts'
import { looksLikePostmanCollection } from '../../utils/postmanRequestImport.ts'
import {
  exportRequestsCollection,
  looksLikeMengdeckRequestsBundle,
  parseMengdeckRequestsBundle,
  selectRequestsForExportScope,
  type RequestExportFormat,
  type RequestExportScope,
} from '../../utils/requestCollectionExport.ts'
import type { SmSelectOption } from '../../utils/selectMenu.ts'
import SmSelect from '../common/SmSelect.vue'

type ModalTab = 'import' | 'export'
type ImportFormatSelection = 'auto' | ImportFormat
type ImportTargetMode = 'mock_only' | 'both' | 'requests_only'

const MAX_IMPORT_FILE_MB = 10
const MAX_IMPORT_FILE_BYTES = MAX_IMPORT_FILE_MB * 1024 * 1024

const { t } = useI18n()
const requests = useRequestsStore()
const workbench = useWorkbenchStore()
const workspace = useWorkspaceStore()
const notifications = useNotificationsStore()

const activeTab = ref<ModalTab>('import')
const errorMessage = ref('')
const statusMessage = ref('')

watch(errorMessage, (msg) => {
  if (msg) notifications.notify({ level: 'error', source: 'workspace', title: msg })
})
watch(statusMessage, (msg) => {
  if (msg) notifications.notify({ level: 'success', source: 'workspace', title: msg })
})

// Import Tab State
const importFormat = ref<ImportFormatSelection>('auto')
const importTargetMode = ref<ImportTargetMode>('mock_only')
const importTargetDir = ref('')
const importPayload = ref('')
const loadedFileName = ref('')
const parsing = ref(false)
const importReport = shallowRef<ImportReport | null>(null)
const personalImportReport = shallowRef<PersonalRequestImportReport | null>(null)
const fileInputRef = ref<HTMLInputElement | null>(null)

// Export Tab State
const exportScope = ref<RequestExportScope>({ kind: 'mock_project' })
const exportFormat = ref<ExportFormatInput>('native')
const requestExportFormat = ref<RequestExportFormat>('postman')
const exportApiKey = ref('')
const exporting = ref(false)
const exportOutput = ref('')
const exportScrubbedCount = ref(0)
const exportFilenameBase = ref('')
const exportFileExt = ref('')
const copiedExport = ref(false)
let copiedExportTimer: ReturnType<typeof setTimeout> | null = null

const IMPORT_FORMATS: Array<{ value: ImportFormatSelection; labelKey: string }> = [
  { value: 'auto', labelKey: 'importExport.formatAuto' },
  { value: 'native', labelKey: 'importExport.formatNative' },
  { value: 'postman_collection', labelKey: 'importExport.formatPostman' },
  { value: 'open_api', labelKey: 'importExport.formatOpenApi' },
  { value: 'curl', labelKey: 'importExport.formatCurl' },
  { value: 'har', labelKey: 'importExport.formatHar' },
  { value: 'proto', labelKey: 'importExport.formatProto' },
  { value: 'websocat', labelKey: 'importExport.formatWebsocat' },
]

const EXPORT_FORMATS: Array<{ value: ExportFormatInput; labelKey: string; ext: string }> = [
  { value: 'native', labelKey: 'importExport.formatNative', ext: 'simmock.json' },
  { value: 'openapi_json', labelKey: 'importExport.formatOpenApiJson', ext: 'openapi.json' },
  { value: 'openapi_yaml', labelKey: 'importExport.formatOpenApiYaml', ext: 'openapi.yaml' },
  { value: 'postman', labelKey: 'importExport.formatPostman', ext: 'postman_collection.json' },
  { value: 'curl', labelKey: 'importExport.formatCurl', ext: 'curl.sh' },
  { value: 'proto', labelKey: 'importExport.formatProto', ext: 'service.proto' },
]

const reportSummary = computed<ImportReportSummary | null>(() =>
  importReport.value ? summarizeImportReport(importReport.value) : null,
)

const hasAnyImportReport = computed<boolean>(() =>
  Boolean(importReport.value || personalImportReport.value),
)

const canParseImport = computed<boolean>(
  () =>
    !parsing.value &&
    Boolean(importPayload.value.trim()) &&
    (importTargetMode.value === 'requests_only' || Boolean(workspace.activeWorkspaceId)),
)

const activeSkippedScripts = computed<SkippedScriptReport[]>(() => {
  if (importTargetMode.value === 'requests_only' && personalImportReport.value) {
    return personalImportReport.value.skipped_scripts
  }
  return reportSummary.value?.skippedScripts ?? personalImportReport.value?.skipped_scripts ?? []
})

const activeDiagnostics = computed<ImportDiagnostic[]>(() => {
  const list: ImportDiagnostic[] = []
  if (importReport.value) {
    list.push(...importReport.value.diagnostics)
  }
  if (personalImportReport.value) {
    const seen = new Set(list.map((d) => `${d.code}|${d.location ?? ''}|${d.message_en}`))
    for (const d of personalImportReport.value.diagnostics) {
      const k = `${d.code}|${d.location ?? ''}|${d.message_en}`
      if (!seen.has(k)) {
        seen.add(k)
        list.push(d)
      }
    }
  }
  return list
})

const importFormatOptions = computed<SmSelectOption[]>(() =>
  IMPORT_FORMATS.map((opt) => ({
    value: opt.value,
    label: t(opt.labelKey),
  })),
)

const importTargetModeOptions = computed<SmSelectOption[]>(() => [
  {
    value: 'mock_only',
    label: t('importExport.targetMockOnly'),
    disabled: !workspace.activeWorkspaceId,
  },
  {
    value: 'both',
    label: t('importExport.targetBoth'),
    disabled: !workspace.activeWorkspaceId,
  },
  { value: 'requests_only', label: t('importExport.targetRequestsOnly') },
])

const isRequestExportMode = computed<boolean>(() => exportScope.value.kind !== 'mock_project')

function serializeExportScope(scope: RequestExportScope): string {
  if (scope.kind === 'directory') return `dir:${scope.dirPath}`
  if (scope.kind === 'single_request') return `req:${scope.requestId}`
  return scope.kind
}

function parseExportScopeKey(key: string): RequestExportScope {
  if (key.startsWith('dir:')) return { kind: 'directory', dirPath: key.slice(4) }
  if (key.startsWith('req:')) return { kind: 'single_request', requestId: key.slice(4) }
  if (key === 'root_requests') return { kind: 'root_requests' }
  if (key === 'all_requests') return { kind: 'all_requests' }
  return { kind: 'mock_project' }
}

const exportScopeKey = computed<string>(() => serializeExportScope(exportScope.value))

const requestExportFormatOptions = computed<SmSelectOption[]>(() => [
  { value: 'postman', label: t('importExport.formatPostman') },
  { value: 'mengdeck_requests', label: t('importExport.formatMengdeckRequests') },
  { value: 'curl', label: t('importExport.formatCurl') },
])

const exportScopeOptions = computed<SmSelectOption[]>(() => {
  const opts: SmSelectOption[] = []
  const allCount = requests.activeRequests.length
  const rootCount = selectRequestsForExportScope(
    requests.activeRequests,
    requests.activeDirectories,
    { kind: 'root_requests' },
  ).requests.length

  if (exportScope.value.kind === 'directory') {
    const dirPath = exportScope.value.dirPath
    const dirCount = selectRequestsForExportScope(
      requests.activeRequests,
      requests.activeDirectories,
      exportScope.value,
    ).requests.length
    opts.push({
      value: `dir:${dirPath}`,
      label: t('importExport.exportSourceDirectory', { dir: dirPath, count: dirCount }),
    })
  } else if (exportScope.value.kind === 'single_request') {
    const targetReqId = exportScope.value.requestId
    const req = requests.activeRequests.find((r) => r.id === targetReqId)
    opts.push({
      value: `req:${targetReqId}`,
      label: t('importExport.exportSourceSingleRequest', {
        name: req?.name || targetReqId,
      }),
    })
  }

  opts.push({
    value: 'all_requests',
    label: t('importExport.exportSourceAllRequests', { count: allCount }),
  })
  opts.push({
    value: 'root_requests',
    label: t('importExport.exportSourceRootRequests', { count: rootCount }),
  })
  opts.push({
    value: 'mock_project',
    label: t('importExport.exportSourceMock'),
    disabled: !workspace.activeWorkspaceId,
  })
  return opts
})

const exportFormatOptions = computed<SmSelectOption[]>(() =>
  EXPORT_FORMATS.map((opt) => ({
    value: opt.value,
    label: t(opt.labelKey),
  })),
)

const exportApiSelectOptions = computed<SmSelectOption[]>(() => [
  { value: '', label: t('importExport.exportAllApis') },
  ...apiOptions.value.map((opt) => ({
    value: opt.key,
    label: opt.label,
  })),
])

const apiOptions = computed<Array<{ key: string; label: string }>>(() =>
  workspace.activeApis.map((api) => ({
    key: computeApiKey(api),
    label: `[${api.protocol.toUpperCase()}] ${api.method} ${api.path}${api.name ? ` · ${api.name}` : ''}`,
  })),
)

function closeModal(): void {
  workbench.setImportExportModalOpen(false)
}

function resetNotices(): void {
  errorMessage.value = ''
  statusMessage.value = ''
}

function runRequestExportPreview(): void {
  resetNotices()
  exporting.value = true
  try {
    const result = exportRequestsCollection(
      requests.activeRequests,
      requests.activeDirectories,
      exportScope.value,
      requestExportFormat.value,
      {
        allName: 'mengdeck-requests',
        rootName: t('workbench.ungroupedRequests'),
      },
    )
    exportScrubbedCount.value = result.scrubbedSecretCount
    exportFilenameBase.value = result.filenameBase
    exportFileExt.value = result.ext
    if (result.requestCount === 0 && result.directoryCount === 0) {
      exportOutput.value = ''
      errorMessage.value = t('importExport.exportEmptyRequestsWarning')
      return
    }
    exportOutput.value = result.content
  } catch (err: unknown) {
    exportOutput.value = ''
    exportScrubbedCount.value = 0
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    exporting.value = false
  }
}

function handleSwitchModalTab(nextTab: ModalTab): void {
  activeTab.value = nextTab
  if (nextTab === 'export' && isRequestExportMode.value && !exportOutput.value) {
    runRequestExportPreview()
  }
}

function handleExportScopeChange(key: string): void {
  if (!workspace.activeWorkspaceId && key === 'mock_project') {
    return
  }
  exportScope.value = parseExportScopeKey(key)
  copiedExport.value = false
  if (isRequestExportMode.value) {
    runRequestExportPreview()
  } else {
    exportOutput.value = ''
    exportScrubbedCount.value = 0
    exportFilenameBase.value = ''
    exportFileExt.value = ''
  }
}

function handleRequestExportFormatChange(next: RequestExportFormat): void {
  requestExportFormat.value = next
  copiedExport.value = false
  runRequestExportPreview()
}

watch(
  () => workbench.importExportModalOpen,
  (open) => {
    if (open) {
      resetNotices()
      copiedExport.value = false
      activeTab.value = workbench.importExportDefaultTab
      importTargetDir.value = workbench.importExportTargetDir
      importTargetMode.value = !workspace.activeWorkspaceId
        ? 'requests_only'
        : workbench.importExportDefaultTarget
      const requestedScope = workbench.importExportScope
      exportScope.value =
        requestedScope.kind === 'mock_project' && !workspace.activeWorkspaceId
          ? { kind: 'all_requests' }
          : requestedScope
      requestExportFormat.value = 'postman'
      importReport.value = null
      personalImportReport.value = null
      exportOutput.value = ''
      exportScrubbedCount.value = 0
      exportFilenameBase.value = ''
      exportFileExt.value = ''
      exportApiKey.value = ''
      if (activeTab.value === 'export' && isRequestExportMode.value) {
        runRequestExportPreview()
      }
    }
  },
)

watch(
  () => workspace.activeWorkspaceId,
  (nextId) => {
    importReport.value = null
    personalImportReport.value = null
    exportOutput.value = ''
    exportScrubbedCount.value = 0
    exportFilenameBase.value = ''
    exportFileExt.value = ''
    exportApiKey.value = ''
    copiedExport.value = false
    if (!nextId && importTargetMode.value !== 'requests_only') {
      importTargetMode.value = 'requests_only'
    }
    if (!nextId && exportScope.value.kind === 'mock_project') {
      exportScope.value = { kind: 'all_requests' }
    }
  },
)

function handleImportFormatChange(next: ImportFormatSelection): void {
  importFormat.value = next
  importReport.value = null
  personalImportReport.value = null
}

function handleImportTargetModeChange(next: ImportTargetMode): void {
  if (!workspace.activeWorkspaceId && next !== 'requests_only') {
    return
  }
  importTargetMode.value = next
  importReport.value = null
  personalImportReport.value = null
}

function triggerFileInput(): void {
  fileInputRef.value?.click()
}

async function handleFileChange(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  resetNotices()
  if (file.size > MAX_IMPORT_FILE_BYTES) {
    errorMessage.value = t('importExport.fileTooLargeError', { maxMb: MAX_IMPORT_FILE_MB })
    input.value = ''
    return
  }
  try {
    const text = await file.text()
    importPayload.value = text
    loadedFileName.value = file.name
    importReport.value = null
    personalImportReport.value = null

    if (importFormat.value === 'auto') {
      const lower = file.name.toLowerCase()
      if (lower.endsWith('.proto')) importFormat.value = 'proto'
      else if (lower.endsWith('.har')) importFormat.value = 'har'
      else if (lower.endsWith('.yaml') || lower.endsWith('.yml')) importFormat.value = 'open_api'
    }
    statusMessage.value = t('importExport.fileLoaded', { name: file.name })
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    input.value = ''
  }
}

async function handleParseImport(): Promise<void> {
  resetNotices()
  const wsId = workspace.activeWorkspaceId
  const content = importPayload.value.trim()
  if (!content) {
    errorMessage.value = t('importExport.emptyPayloadError')
    return
  }
  if (importTargetMode.value !== 'requests_only' && !wsId) {
    errorMessage.value = t('importExport.noWorkspaceWarning')
    return
  }

  const isPostman =
    importFormat.value === 'postman_collection' ||
    (importFormat.value === 'auto' && looksLikePostmanCollection(content))
  const isMengdeckBundle =
    (importFormat.value === 'auto' || importFormat.value === 'native') &&
    looksLikeMengdeckRequestsBundle(content)

  parsing.value = true
  importReport.value = null
  personalImportReport.value = null
  try {
    if (importTargetMode.value === 'requests_only' && isMengdeckBundle) {
      personalImportReport.value = parseMengdeckRequestsBundle(content)
      statusMessage.value = t('importExport.parseSuccess')
      return
    }
    if (importTargetMode.value === 'requests_only' && isPostman) {
      personalImportReport.value = await hostClient.personalRequestImportPostman(content)
      statusMessage.value = t('importExport.parseSuccess')
      return
    }
    if (importTargetMode.value === 'both' && isPostman && wsId) {
      const [mockReport, reqReport] = await Promise.all([
        hostClient.workspaceImportContent(wsId, content, 'postman_collection'),
        hostClient.personalRequestImportPostman(content),
      ])
      importReport.value = mockReport
      personalImportReport.value = reqReport
      statusMessage.value = t('importExport.parseSuccess')
      return
    }
    const fmtArg: ImportFormat | null =
      importFormat.value === 'auto' ? null : importFormat.value
    const report = await hostClient.workspaceImportContent(wsId ?? '', content, fmtArg)
    importReport.value = report
    statusMessage.value = t('importExport.parseSuccess')
  } catch (err: unknown) {
    importReport.value = null
    personalImportReport.value = null
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    parsing.value = false
  }
}

async function handleMergeImported(): Promise<void> {
  const report = importReport.value
  const personalReport = personalImportReport.value
  if (!report && !personalReport) return
  resetNotices()

  if (importTargetMode.value === 'requests_only') {
    if (personalReport) {
      const { added, skippedDuplicates } = requests.importSavedRequests(
        personalReport.requests,
        personalReport.directories,
        { targetDir: importTargetDir.value },
      )
      const saved = await requests.saveRequests()
      if (!saved && requests.lastError) {
        errorMessage.value = formatHostError(requests.lastError, workbench.locale)
        return
      }
      statusMessage.value =
        skippedDuplicates > 0
          ? t('importExport.mergeRequestsNativeWithSkipped', {
              count: added.length,
              skipped: skippedDuplicates,
            })
          : t('importExport.mergeRequestsNativeSuccess', {
              count: added.length,
            })
    } else if (report) {
      const added = requests.copyFromMockApis(report.project.apis, workspace.activeBaseUrl, {
        targetDir: importTargetDir.value,
      })
      const saved = await requests.saveRequests()
      if (!saved && requests.lastError) {
        errorMessage.value = formatHostError(requests.lastError, workbench.locale)
        return
      }
      statusMessage.value = t('importExport.mergeRequestsOnlySuccess', {
        count: added.length,
      })
    }
  } else if (report) {
    let mergedReport = report
    if (report.format === 'proto') {
      const wsId = workspace.activeWorkspaceId
      if (!wsId) {
        errorMessage.value = t('importExport.noWorkspaceWarning')
        return
      }
      const protoContent = importPayload.value.trim()
      const protoEntries = report.project.assets_manifest.filter(
        (entry) => entry.kind === 'proto',
      )
      if (protoEntries.length > 0) {
        try {
          const savedEntries = await Promise.all(
            protoEntries.map((entry) =>
              hostClient.workspaceSaveProtoAsset(
                wsId,
                entry.asset_key,
                entry.relative_path,
                protoContent,
              ),
            ),
          )
          const savedByKey = new Map(savedEntries.map((entry) => [entry.asset_key, entry]))
          mergedReport = {
            ...report,
            project: {
              ...report.project,
              assets_manifest: report.project.assets_manifest.map(
                (entry) => savedByKey.get(entry.asset_key) ?? entry,
              ),
            },
          }
        } catch (err: unknown) {
          errorMessage.value = formatHostError(err, workbench.locale)
          return
        }
      }
    }
    const outcome = workspace.mergeImportedProject(mergedReport)
    if (importTargetMode.value === 'both') {
      if (personalReport) {
        requests.importSavedRequests(personalReport.requests, personalReport.directories, {
          targetDir: importTargetDir.value,
        })
      } else {
        requests.copyFromMockApis(mergedReport.project.apis, workspace.activeBaseUrl, {
          targetDir: importTargetDir.value,
        })
      }
      const saved = await requests.saveRequests()
      if (!saved && requests.lastError) {
        errorMessage.value = formatHostError(requests.lastError, workbench.locale)
        return
      }
    }
    statusMessage.value = t('importExport.mergeSuccess', {
      added: outcome.addedApis,
      updated: outcome.updatedApis,
      envs: outcome.addedEnvironments,
    })
  }
  importReport.value = null
  personalImportReport.value = null
  importPayload.value = ''
  loadedFileName.value = ''
  closeModal()
}

async function handleGenerateExport(): Promise<void> {
  if (isRequestExportMode.value) {
    runRequestExportPreview()
    return
  }
  resetNotices()
  const wsId = workspace.activeWorkspaceId
  if (!wsId) {
    errorMessage.value = t('importExport.noWorkspaceWarning')
    return
  }

  exporting.value = true
  exportScrubbedCount.value = 0
  try {
    const apiKeyArg =
      exportFormat.value === 'curl' && exportApiKey.value ? exportApiKey.value : null
    exportOutput.value = await hostClient.workspaceExportBundle(
      wsId,
      exportFormat.value,
      apiKeyArg,
    )
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    exporting.value = false
  }
}

async function handleCopyExport(): Promise<void> {
  if (!exportOutput.value) return
  try {
    await navigator.clipboard.writeText(exportOutput.value)
    copiedExport.value = true
    statusMessage.value = t('importExport.exportCopied')
    if (copiedExportTimer) clearTimeout(copiedExportTimer)
    copiedExportTimer = setTimeout(() => {
      copiedExport.value = false
      copiedExportTimer = null
    }, 1800)
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  }
}

function handleDownloadExport(): void {
  if (!exportOutput.value) return
  let filename: string
  if (isRequestExportMode.value && exportFilenameBase.value && exportFileExt.value) {
    filename = `${exportFilenameBase.value}.${exportFileExt.value}`
  } else {
    const meta = EXPORT_FORMATS.find((item) => item.value === exportFormat.value)
    const code = workspace.draftProject?.project.code || 'mengdeck-workspace'
    filename = `${code}.${meta?.ext ?? 'txt'}`
  }

  const blob = new Blob([exportOutput.value], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  document.body.removeChild(link)
  URL.revokeObjectURL(url)
  statusMessage.value = t('importExport.exportDownloaded')
}

function handleKeyDown(event: KeyboardEvent): void {
  if (workbench.importExportModalOpen && event.key === 'Escape') {
    closeModal()
  }
}

onMounted(() => {
  document.addEventListener('keydown', handleKeyDown)
})

onBeforeUnmount(() => {
  if (copiedExportTimer) clearTimeout(copiedExportTimer)
  document.removeEventListener('keydown', handleKeyDown)
})
</script>

<template>
  <Teleport to="body">
    <Transition name="sm-modal">
      <div
        v-if="workbench.importExportModalOpen"
      class="sm-modal-backdrop"
      role="dialog"
      aria-modal="true"
      :aria-label="t('importExport.title')"
      @mousedown.self="closeModal"
    >
      <div class="sm-modal-card ie-modal-card">
        <div class="sm-modal-header">
          <h2 class="sm-modal-title">
            <FileCode2 :size="16" class="title-icon" />
            <span>{{ t('importExport.title') }}</span>
          </h2>
          <button
            type="button"
            class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm"
            :aria-label="t('modals.cancel')"
            @click="closeModal"
          >
            <X :size="15" />
          </button>
        </div>

        <!-- Dual Tabs: Import / Export -->
        <div class="sm-subtabs ie-tabs">
          <button
            type="button"
            class="sm-subtab"
            :class="{ 'is-active': activeTab === 'import' }"
            @click="handleSwitchModalTab('import')"
          >
            <ArrowDownToLine :size="13" />
            <span>{{ t('importExport.tabImport') }}</span>
          </button>
          <button
            type="button"
            class="sm-subtab"
            :class="{ 'is-active': activeTab === 'export' }"
            @click="handleSwitchModalTab('export')"
          >
            <ArrowUpFromLine :size="13" />
            <span>{{ t('importExport.tabExport') }}</span>
          </button>
        </div>

        <div class="sm-modal-body ie-body sm-scroll">
          <div
            v-if="
              !workspace.activeWorkspaceId &&
              ((activeTab === 'export' && !isRequestExportMode) ||
                (activeTab === 'import' && importTargetMode !== 'requests_only'))
            "
            class="sm-alert sm-alert--warning"
          >
            <AlertTriangle :size="15" class="alert-icon" />
            <span>{{ t('importExport.noWorkspaceWarning') }}</span>
          </div>
          <div
            v-else-if="!workspace.activeWorkspaceId && activeTab === 'import'"
            class="sm-alert sm-alert--info"
            data-testid="import-no-workspace-info"
          >
            <Info :size="15" class="alert-icon" />
            <span>{{ t('importExport.noWorkspaceMockHint') }}</span>
          </div>
          <div
            v-else-if="!workspace.activeWorkspaceId && activeTab === 'export' && isRequestExportMode"
            class="sm-alert sm-alert--info"
            data-testid="export-no-workspace-info"
          >
            <Info :size="15" class="alert-icon" />
            <span>{{ t('importExport.noWorkspaceExportHint') }}</span>
          </div>

          <!-- IMPORT TAB -->
          <template v-if="activeTab === 'import'">
            <div class="ie-controls-row">
              <label class="sm-field format-field">
                <span class="sm-field-label">{{ t('importExport.formatLabel') }}</span>
                <SmSelect
                  :model-value="importFormat"
                  :options="importFormatOptions"
                  @change="handleImportFormatChange($event as ImportFormatSelection)"
                />
              </label>

              <label class="sm-field target-field" data-testid="import-target-selector">
                <span class="sm-field-label">{{ t('importExport.targetLabel') }}</span>
                <SmSelect
                  :model-value="importTargetMode"
                  :options="importTargetModeOptions"
                  @change="handleImportTargetModeChange($event as ImportTargetMode)"
                />
              </label>

              <div class="file-picker-wrap">
                <input
                  ref="fileInputRef"
                  type="file"
                  class="hidden-file-input"
                  accept=".json,.yaml,.yml,.har,.proto,.txt,.sh,.curl"
                  @change="handleFileChange"
                />
                <button type="button" class="sm-btn" @click="triggerFileInput">
                  <FolderOpen :size="13" />
                  <span>{{ t('importExport.pickFile') }}</span>
                </button>
              </div>
            </div>

            <div
              v-if="importTargetDir && importTargetMode !== 'mock_only'"
              class="sm-alert sm-alert--info target-dir-banner"
              data-testid="import-target-dir-banner"
            >
              <Info :size="14" class="alert-icon" />
              <span class="target-dir-text">
                {{ t('importExport.targetDirBadge', { dir: importTargetDir }) }}
              </span>
              <button
                type="button"
                class="sm-btn sm-btn--ghost sm-btn--sm"
                data-testid="import-clear-target-dir-btn"
                @click="importTargetDir = ''"
              >
                {{ t('importExport.clearTargetDir') }}
              </button>
            </div>

            <label class="sm-field" :class="{ 'ie-payload-field': !hasAnyImportReport }">
              <span class="sm-field-label">
                {{ t('modals.contentLabel') }}
                <span v-if="loadedFileName" class="sm-mono loaded-name">({{ loadedFileName }})</span>
              </span>
              <textarea
                v-model="importPayload"
                rows="7"
                class="sm-textarea sm-mono ie-payload-textarea"
                :placeholder="t('importExport.payloadPlaceholder')"
              />
            </label>

            <div class="ie-action-row">
              <button
                type="button"
                class="sm-btn sm-btn--primary"
                :disabled="!canParseImport"
                data-testid="import-parse-btn"
                @click="handleParseImport"
              >
                <span>{{ t('importExport.parsePreview') }}</span>
              </button>
            </div>

            <!-- Structured ImportReport Preview -->
            <div v-if="hasAnyImportReport" class="report-panel">
              <div v-if="importTargetMode === 'requests_only' && personalImportReport" class="stats-grid">
                <div class="stat-card">
                  <span class="stat-val sm-mono">{{ personalImportReport.requests.length }}</span>
                  <span class="stat-lbl">{{ t('importExport.statRequests') }}</span>
                </div>
                <div class="stat-card">
                  <span class="stat-val sm-mono">{{ personalImportReport.directories.length }}</span>
                  <span class="stat-lbl">{{ t('importExport.statDirs') }}</span>
                </div>
                <div
                  class="stat-card"
                  :class="{ 'stat-card--warn': activeSkippedScripts.length > 0 }"
                >
                  <span class="stat-val sm-mono">{{ activeSkippedScripts.length }}</span>
                  <span class="stat-lbl">{{ t('importExport.statSkippedScripts') }}</span>
                </div>
              </div>
              <div v-else-if="reportSummary" class="stats-grid">
                <div class="stat-card">
                  <span class="stat-val sm-mono">{{ reportSummary.totalApis }}</span>
                  <span class="stat-lbl">{{ t('importExport.statApis') }}</span>
                </div>
                <div v-if="personalImportReport" class="stat-card">
                  <span class="stat-val sm-mono">{{ personalImportReport.requests.length }}</span>
                  <span class="stat-lbl">{{ t('importExport.statRequests') }}</span>
                </div>
                <div class="stat-card">
                  <span class="stat-val sm-mono">{{ reportSummary.totalExamples }}</span>
                  <span class="stat-lbl">{{ t('importExport.statStubs') }}</span>
                </div>
                <div class="stat-card">
                  <span class="stat-val sm-mono">{{ reportSummary.totalDirectories }}</span>
                  <span class="stat-lbl">{{ t('importExport.statDirs') }}</span>
                </div>
                <div class="stat-card">
                  <span class="stat-val sm-mono">{{ reportSummary.totalEnvironments }}</span>
                  <span class="stat-lbl">{{ t('importExport.statEnvs') }}</span>
                </div>
                <div
                  class="stat-card"
                  :class="{ 'stat-card--warn': activeSkippedScripts.length > 0 }"
                >
                  <span class="stat-val sm-mono">{{ activeSkippedScripts.length }}</span>
                  <span class="stat-lbl">{{ t('importExport.statSkippedScripts') }}</span>
                </div>
              </div>

              <div
                v-if="importTargetMode !== 'mock_only'"
                class="sm-alert sm-alert--info target-mapping-hint"
              >
                <Info :size="14" class="alert-icon" />
                <span>
                  {{
                    personalImportReport
                      ? t('importExport.targetRequestsNativeHint')
                      : t('importExport.targetRequestsMappingHint')
                  }}
                </span>
              </div>

              <!-- Prominent Postman pm.* Skipped Scripts Report -->
              <section v-if="activeSkippedScripts.length > 0" class="skipped-scripts-box">
                <div class="skipped-header">
                  <ShieldAlert :size="15" class="warn-icon" />
                  <h4 class="skipped-title">
                    {{
                      t('importExport.skippedScriptsTitle', {
                        n: activeSkippedScripts.length,
                      })
                    }}
                  </h4>
                </div>
                <p class="skipped-desc">{{ t('importExport.skippedScriptsDesc') }}</p>

                <div class="skipped-list">
                  <div
                    v-for="(script, idx) in activeSkippedScripts"
                    :key="idx"
                    class="skipped-card"
                  >
                    <div class="skipped-meta">
                      <span class="sm-pill-badge sm-pill-badge--warning">{{ script.event }}</span>
                      <span class="skipped-api-name">{{ script.api_name }}</span>
                    </div>
                    <pre class="sm-code-pre skipped-code">{{ script.script }}</pre>
                    <div class="skipped-suggestion">
                      <strong>{{ t('importExport.skippedScriptSuggestion') }}:</strong>
                      <span>
                        {{
                          workbench.locale === 'en-US'
                            ? script.suggestion_en
                            : script.suggestion_zh
                        }}
                      </span>
                    </div>
                  </div>
                </div>
              </section>

              <!-- Diagnostics List -->
              <section class="diagnostics-box">
                <h4 class="diag-title">
                  {{ t('importExport.diagnosticsTitle', { n: activeDiagnostics.length }) }}
                </h4>
                <div v-if="activeDiagnostics.length === 0" class="empty-muted">
                  {{ t('importExport.noDiagnostics') }}
                </div>
                <div v-else class="diag-list">
                  <div
                    v-for="(diag, idx) in activeDiagnostics"
                    :key="idx"
                    class="diag-row"
                  >
                    <AlertTriangle
                      v-if="diag.severity === 'warning'"
                      :size="13"
                      class="warn-icon"
                    />
                    <Info v-else :size="13" class="info-icon" />
                    <span class="sm-mono diag-code">{{ diag.code }}</span>
                    <span class="diag-msg">
                      {{
                        workbench.locale === 'en-US' ? diag.message_en : diag.message_zh
                      }}
                    </span>
                    <span v-if="diag.location" class="sm-mono diag-loc">{{ diag.location }}</span>
                  </div>
                </div>
              </section>
            </div>
          </template>

          <!-- EXPORT TAB -->
          <template v-else>
            <div class="ie-controls-row">
              <label class="sm-field target-field" data-testid="export-scope-selector">
                <span class="sm-field-label">{{ t('importExport.exportSourceLabel') }}</span>
                <SmSelect
                  :model-value="exportScopeKey"
                  :options="exportScopeOptions"
                  @change="handleExportScopeChange($event as string)"
                />
              </label>

              <label v-if="isRequestExportMode" class="sm-field format-field">
                <span class="sm-field-label">{{ t('importExport.formatLabel') }}</span>
                <SmSelect
                  :model-value="requestExportFormat"
                  :options="requestExportFormatOptions"
                  @change="handleRequestExportFormatChange($event as RequestExportFormat)"
                />
              </label>

              <label v-else class="sm-field format-field">
                <span class="sm-field-label">{{ t('importExport.formatLabel') }}</span>
                <SmSelect
                  :model-value="exportFormat"
                  :options="exportFormatOptions"
                  @change="exportFormat = $event as ExportFormatInput"
                />
              </label>

              <label
                v-if="!isRequestExportMode && exportFormat === 'curl'"
                class="sm-field api-select-field"
              >
                <span class="sm-field-label">{{ t('importExport.exportApiSelect') }}</span>
                <SmSelect
                  v-model="exportApiKey"
                  :options="exportApiSelectOptions"
                  :menu-min-width="240"
                />
              </label>
            </div>

            <div class="ie-action-row">
              <button
                type="button"
                class="sm-btn sm-btn--primary"
                :disabled="exporting || (!isRequestExportMode && !workspace.activeWorkspaceId)"
                @click="handleGenerateExport"
              >
                <span>{{ t('importExport.exportGenerate') }}</span>
              </button>

              <button
                type="button"
                class="sm-btn"
                :disabled="!exportOutput"
                @click="handleCopyExport"
              >
                <Check v-if="copiedExport" :size="13" />
                <Copy v-else :size="13" />
                <span>{{ copiedExport ? t('api.copied') : t('importExport.exportCopy') }}</span>
              </button>

              <button
                type="button"
                class="sm-btn"
                :disabled="!exportOutput"
                @click="handleDownloadExport"
              >
                <Download :size="13" />
                <span>{{ t('importExport.exportSaveFile') }}</span>
              </button>
            </div>

            <div
              v-if="isRequestExportMode && exportScrubbedCount > 0"
              class="sm-alert sm-alert--info target-mapping-hint"
              data-testid="export-secret-scrubbed-hint"
            >
              <Info :size="14" class="alert-icon" />
              <span>{{ t('importExport.exportSecretScrubbedHint') }}</span>
            </div>

            <div v-if="exportOutput" class="sm-field export-preview-field">
              <span class="sm-field-label">{{ t('importExport.exportPreviewLabel') }}</span>
              <pre class="sm-code-pre sm-scroll export-pre">{{ exportOutput }}</pre>
            </div>
          </template>
        </div>

        <div class="sm-modal-footer">
          <button type="button" class="sm-btn" @click="closeModal">
            {{ t('modals.cancel') }}
          </button>
          <button
            v-if="activeTab === 'import' && hasAnyImportReport"
            type="button"
            class="sm-btn sm-btn--primary"
            data-testid="import-merge-btn"
            @click="handleMergeImported"
          >
            <Check :size="13" />
            <span>{{ t('importExport.mergeIntoWorkspace') }}</span>
          </button>
        </div>
      </div>
    </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.ie-modal-card {
  width: min(740px, calc(100vw - 48px));
  max-width: 740px;
  height: min(640px, calc(100vh - 64px));
  max-height: calc(100vh - 64px);
}

.title-icon {
  color: var(--sm-wb-accent);
}

.ie-tabs {
  padding: 0 16px;
}

.ie-body {
  flex: 1 1 auto;
  min-height: 0;
  gap: 12px;
}

.alert-icon {
  flex-shrink: 0;
  margin-top: 2px;
}

.ie-controls-row {
  display: flex;
  align-items: flex-end;
  gap: 10px;
  flex-wrap: wrap;
}

.format-field {
  flex: 1 1 180px;
}

.target-field {
  flex: 1.3 1 240px;
}

.api-select-field {
  flex: 1.4 1 260px;
}

.file-picker-wrap {
  display: flex;
  align-items: center;
}

.hidden-file-input {
  display: none;
}

.loaded-name {
  margin-left: 6px;
  color: var(--sm-wb-accent);
}

.ie-action-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.report-panel {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-bg);
}

.stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(100px, 1fr));
  gap: 8px;
}

.stat-card {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 2px;
  padding: 8px 6px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel);
}

.stat-card--warn {
  border-color: var(--sm-wb-warning-border);
  background: var(--sm-wb-warning-soft);
}

.target-mode-panel {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.target-mapping-hint {
  font-size: 11.5px;
}

.target-dir-banner {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 11.5px;
}

.target-dir-text {
  flex: 1 1 auto;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.stat-val {
  font-size: 16px;
  font-weight: 700;
  color: var(--sm-wb-text);
}

.stat-lbl {
  font-size: 11px;
  color: var(--sm-wb-text-secondary);
}

.skipped-scripts-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-warning-border);
  background: var(--sm-wb-warning-soft);
}

.skipped-header {
  display: flex;
  align-items: center;
  gap: 6px;
}

.warn-icon {
  color: var(--sm-wb-warning);
  flex-shrink: 0;
}

.info-icon {
  color: var(--sm-wb-accent);
  flex-shrink: 0;
}

.skipped-title {
  margin: 0;
  font-size: 12.5px;
  font-weight: 700;
  color: var(--sm-wb-warning);
}

.skipped-desc {
  margin: 0;
  font-size: 11.5px;
  color: var(--sm-wb-text-regular);
}

.skipped-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 220px;
  overflow-y: auto;
}

.skipped-card {
  padding: 8px 10px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel);
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.skipped-meta {
  display: flex;
  align-items: center;
  gap: 8px;
}

.skipped-api-name {
  font-size: 12px;
  font-weight: 600;
  color: var(--sm-wb-text);
}

.skipped-code {
  max-height: 90px;
  font-size: 11px;
}

.skipped-suggestion {
  display: flex;
  gap: 6px;
  font-size: 11.5px;
  color: var(--sm-wb-text-regular);
  line-height: 1.45;
}

.diagnostics-box {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.diag-title {
  margin: 0;
  font-size: 12px;
  font-weight: 600;
  color: var(--sm-wb-text);
}

.diag-list {
  display: flex;
  flex-direction: column;
  gap: 5px;
  max-height: 160px;
  overflow-y: auto;
}

.diag-row {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 5px 8px;
  border-radius: var(--sm-wb-radius-xs);
  background: var(--sm-wb-panel);
  border: 1px solid var(--sm-wb-border-subtle);
  font-size: 11.5px;
  flex-wrap: wrap;
}

.diag-code {
  font-weight: 600;
  color: var(--sm-wb-text);
}

.diag-msg {
  color: var(--sm-wb-text-regular);
}

.diag-loc {
  margin-left: auto;
  font-size: 10.5px;
  color: var(--sm-wb-text-muted);
}

.ie-payload-field {
  flex: 1 1 auto;
  min-height: 180px;
  display: flex;
  flex-direction: column;
}

.ie-payload-field .ie-payload-textarea {
  flex: 1 1 auto;
  min-height: 150px;
  resize: none;
}

.ie-payload-textarea {
  min-height: 132px;
  resize: vertical;
}

.export-preview-field {
  flex: 1 1 auto;
  min-height: 180px;
  display: flex;
  flex-direction: column;
}

.export-pre {
  flex: 1 1 auto;
  min-height: 160px;
  max-height: none;
  overflow: auto;
}

.empty-muted {
  font-size: 12px;
  color: var(--sm-wb-text-muted);
}
</style>
