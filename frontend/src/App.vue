<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  AlertTriangle,
  Copy,
  Plus,
  RefreshCw,
  Send,
} from 'lucide-vue-next'
import CaptureCertGuideModal from './components/capture/CaptureCertGuideModal.vue'
import TrafficCaptureWorkbenchPane from './components/capture/TrafficCaptureWorkbenchPane.vue'
import GlobalTooltipOverlay from './components/common/GlobalTooltipOverlay.vue'
import ModuleErrorBoundary from './components/common/ModuleErrorBoundary.vue'
import NotificationCenterDrawer from './components/notifications/NotificationCenterDrawer.vue'
import ToastViewport from './components/notifications/ToastViewport.vue'
import ApiWorkbenchPane from './components/api/ApiWorkbenchPane.vue'
import DataBankWorkbenchPane from './components/bank/DataBankWorkbenchPane.vue'
import LoadNonLoopbackConfirmModal from './components/load/LoadNonLoopbackConfirmModal.vue'
import LoadRunnerWorkbenchPane from './components/load/LoadRunnerWorkbenchPane.vue'
import MockRoutesSidebar from './components/mock/MockRoutesSidebar.vue'
import MockServiceWorkbenchPane from './components/mock/MockServiceWorkbenchPane.vue'
import CreateMockProjectModal from './components/mock/CreateMockProjectModal.vue'
import CommandPaletteModal from './components/modals/CommandPaletteModal.vue'
import AboutModal from './components/modals/AboutModal.vue'
import ConfirmDialogModal from './components/modals/ConfirmDialogModal.vue'
import EnvironmentManagerModal from './components/modals/EnvironmentManagerModal.vue'
import ImportExportModal from './components/modals/ImportExportModal.vue'
import PortConflictDialog from './components/modals/PortConflictDialog.vue'
import SettingsModal from './components/modals/SettingsModal.vue'
import ScenarioWorkbenchPane from './components/scenarios/ScenarioWorkbenchPane.vue'
import SyncWorkbenchPane from './components/sync/SyncWorkbenchPane.vue'
import ActivityRail from './components/workbench/ActivityRail.vue'
import HomeWelcomePane from './components/workbench/HomeWelcomePane.vue'
import DesktopWindowBar from './components/workbench/DesktopWindowBar.vue'
import RequestCollectionSidebar from './components/workbench/RequestCollectionSidebar.vue'
import StatusBar from './components/workbench/StatusBar.vue'
import TopWorkbenchBar from './components/workbench/TopWorkbenchBar.vue'
import WorkbenchTabStrip from './components/workbench/WorkbenchTabStrip.vue'
import { setLocale as setI18nLocale } from './i18n/index.ts'
import { hostClient } from './services/hostClient.ts'
import { useBankStore } from './stores/bank.ts'
import { useCaptureStore } from './stores/capture.ts'
import { useDebugStore } from './stores/debug.ts'
import { useDomainContextStore } from './stores/domainContext.ts'
import { useLoadStore } from './stores/load.ts'
import { useMockProjectsStore } from './stores/mockProjects.ts'
import { useNotificationsStore, type LiveIssueDescriptor } from './stores/notifications.ts'
import { PERSONAL_REQUEST_SCOPE, useRequestsStore } from './stores/requests.ts'
import { useScenariosStore } from './stores/scenarios.ts'
import { useStorageStore } from './stores/storage.ts'
import { useSyncStore } from './stores/sync.ts'
import { useTabsStore } from './stores/tabs.ts'
import { useTrafficStore } from './stores/traffic.ts'
import { useUndoHistoryStore } from './stores/undoHistory.ts'
import { useUpdaterStore } from './stores/updater.ts'
import { useWorkbenchStore } from './stores/workbench.ts'
import { useWorkspaceStore } from './stores/workspace.ts'
import type { ProtocolKind, SavedRequestSpec, UnlistenFn } from './types/host.ts'
import { protocolDisplayBadge } from './utils/apiDraft.ts'
import { installGlobalContextMenuGuard } from './utils/contextMenu.ts'
import { formatHostError } from './utils/hostError.ts'
import { detectClientPlatform, type PlatformOS } from './utils/shortcut.ts'
import type { DesktopMenuAction } from './utils/appMenuModel.ts'
import {
  getSidebarUndoScope,
  isEditableTextElement,
  isInsideMonacoElement,
  shouldHandleGlobalUndoShortcut,
} from './utils/undoStack.ts'
import { formatCaptureUndoLabel } from './utils/captureHelpers.ts'
import { applyThemeToDocument } from './utils/themeTransition.ts'
import {
  setCompletionEnvVars,
  setCompletionVarSets,
  setCompletionWorkspaceVars,
} from './utils/tplCompletionProvider.ts'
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
} from './utils/captureActions.ts'
import { collectWorkspaceVarCatalog } from './utils/varContext.ts'

const { t } = useI18n()
const workbench = useWorkbenchStore()
const workspace = useWorkspaceStore()
const storage = useStorageStore()
const mockProjects = useMockProjectsStore()
const notifications = useNotificationsStore()
const requests = useRequestsStore()
const tabs = useTabsStore()
const debug = useDebugStore()
const domainContext = useDomainContextStore()
const sync = useSyncStore()
const bank = useBankStore()
const capture = useCaptureStore()
const scenarios = useScenariosStore()
const load = useLoadStore()
const traffic = useTrafficStore()
const undoHistory = useUndoHistoryStore()
const updater = useUpdaterStore()

let startupUpdateTimer: ReturnType<typeof setTimeout> | null = null

let activeInputEl: EventTarget | null = null
let activeInputHasLocalEdits = false

function handleDocumentFocusIn(event: FocusEvent): void {
  activeInputEl = event.target
  activeInputHasLocalEdits = false
}

function handleDocumentInput(event: Event): void {
  if (event.target === activeInputEl && isEditableTextElement(event.target)) {
    activeInputHasLocalEdits = true
  }
}

function handleDocumentFocusOut(event: FocusEvent): void {
  if (event.target === activeInputEl) {
    undoHistory.sealCoalesce(tabs.activeTab?.id)
    activeInputEl = null
    activeInputHasLocalEdits = false
  }
}

watch(
  () => capture.mutationSeq,
  () => {
    activeInputHasLocalEdits = false
  },
)

const reloadingExternal = ref(false)
const clientPlatform = ref<PlatformOS>(detectClientPlatform())

let unmounted = false
let offTabsClosed: (() => void) | null = null
let offContextMenuGuard: (() => void) | null = null
const unlistenFns: UnlistenFn[] = []

const hasWorkbenchSidebar = computed(
  () =>
    !workbench.homePageOpen &&
    (workbench.activeModule === 'api_caller' ||
      (workbench.activeModule === 'mock_service' &&
        Boolean(workspace.activeWorkspaceId) &&
        Boolean(mockProjects.editingProjectId))),
)

const hasSidebar = computed(
  () =>
    !workbench.homePageOpen &&
    (workbench.activeModule === 'traffic_capture' || hasWorkbenchSidebar.value),
)

const activeModuleViewKey = computed(() =>
  workbench.homePageOpen ? 'home' : workbench.activeModule,
)

const SIDEBAR_ANIMATION_FALLBACK_MS = 300
const SIDEBAR_REDUCED_FALLBACK_MS = 140
const sidebarAnimating = ref(false)
let sidebarAnimTimer: ReturnType<typeof setTimeout> | null = null

function clearSidebarAnimTimer(): void {
  if (sidebarAnimTimer !== null) {
    clearTimeout(sidebarAnimTimer)
    sidebarAnimTimer = null
  }
}

function handleSidebarTransitionEnd(event: TransitionEvent): void {
  if (event.target !== event.currentTarget || event.propertyName !== 'width') return
  clearSidebarAnimTimer()
  sidebarAnimating.value = false
}

watch(
  () => workbench.sidebarCollapsed,
  () => {
    if (!hasWorkbenchSidebar.value) {
      clearSidebarAnimTimer()
      sidebarAnimating.value = false
      return
    }
    clearSidebarAnimTimer()
    sidebarAnimating.value = true
    const prefersReduced =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const fallbackMs = prefersReduced
      ? SIDEBAR_REDUCED_FALLBACK_MS
      : SIDEBAR_ANIMATION_FALLBACK_MS
    sidebarAnimTimer = setTimeout(() => {
      sidebarAnimTimer = null
      sidebarAnimating.value = false
    }, fallbackMs)
  },
)

watch(hasWorkbenchSidebar, (visible) => {
  if (!visible) {
    clearSidebarAnimTimer()
    sidebarAnimating.value = false
  }
})

const showSidebar = computed(() => {
  if (!hasSidebar.value) return false
  if (workbench.activeModule === 'traffic_capture') {
    return capture.showDomainTree
  }
  return !workbench.sidebarCollapsed
})

function handleToggleActiveSidebar(): void {
  if (!hasSidebar.value) return
  if (workbench.activeModule === 'traffic_capture') {
    capture.toggleDomainTree()
  } else {
    workbench.toggleSidebar()
  }
}

const externalConflictPaths = computed(() => {
  const conflict = workspace.externalChangeConflict
  if (!conflict) return ''
  return conflict.changed_relative_paths.length > 0
    ? conflict.changed_relative_paths.join(', ')
    : conflict.root_path
})

function buildLiveIssueDescriptors(): LiveIssueDescriptor[] {
  const items: LiveIssueDescriptor[] = []
  const inCaptureView = !workbench.homePageOpen && workbench.activeModule === 'traffic_capture'

  if (capture.status.stale_proxy_snapshot) {
    const snap = capture.status.stale_proxy_snapshot
    items.push({
      key: 'capture_stale_proxy',
      signature: `${snap.captured_port}:${snap.service_or_scope}`,
      level: 'error',
      source: 'capture',
      title: t('capture.sysProxy.staleBannerTitle'),
      detail: t('capture.sysProxy.staleBannerDesc', {
        port: snap.captured_port,
        scope: snap.service_or_scope,
      }),
      shouldToast: true,
      durationMs: 0,
      actions: [
        {
          id: 'restore-stale',
          label: t('capture.sysProxy.restoreNow'),
          variant: 'primary',
          onClick: () => executeRestoreStaleProxy(t),
        },
        {
          id: 'dismiss-stale',
          label: t('capture.sysProxy.dismissStale'),
          variant: 'ghost',
          onClick: () => executeDismissStaleProxy(t),
        },
      ],
    })
  }

  if (
    capture.status.active_upstream_proxy &&
    capture.status.upstream_proxy_error &&
    !capture.upstreamErrorBannerDismissed
  ) {
    const proxy = capture.status.active_upstream_proxy
    const detail = capture.status.upstream_proxy_error
    items.push({
      key: 'capture_upstream_error',
      signature: `${proxy}|${detail}`,
      level: 'error',
      source: 'capture',
      title: t('capture.guide.upstreamErrorTitle', { proxy }),
      detail: t('capture.guide.upstreamErrorDesc', { detail }),
      shouldToast: true,
      actions: [
        {
          id: 'switch-direct',
          label: t('capture.guide.switchDirectBtn'),
          variant: 'primary',
          onClick: () => executeSwitchUpstreamToDirect(t),
        },
        ...(capture.settings.upstream_proxy_mode !== 'manual'
          ? [
              {
                id: 'redetect-upstream',
                label: t('capture.guide.redetectUpstreamBtn'),
                variant: 'default' as const,
                onClick: () => executeRedetectUpstream(t),
              },
            ]
          : []),
        {
          id: 'open-proxy-settings',
          label: t('capture.guide.openProxySettingsBtn'),
          variant: 'ghost',
          onClick: () => openCaptureSettings(),
        },
      ],
    })
  }

  if (
    capture.status.system_proxy_enabled &&
    capture.status.sys_proxy_override_interface &&
    !capture.tunBannerDismissed
  ) {
    const iface = capture.status.sys_proxy_override_interface
    const topCandidate =
      capture.settings.upstream_proxy_mode !== 'manual'
        ? capture.status.tun_detected_upstream_candidates?.[0]
        : undefined
    items.push({
      key: 'capture_tun_override',
      signature: `${iface}:${topCandidate?.url ?? ''}`,
      level: 'warning',
      source: 'capture',
      title: t('capture.guide.tunOverrideTitle', { iface }),
      detail: t('capture.guide.tunOverrideDesc'),
      shouldToast: inCaptureView,
      actions: [
        ...(topCandidate
          ? [
              {
                id: 'apply-tun-upstream',
                label: t('capture.guide.applyTunUpstreamBtn', { proxy: topCandidate.url }),
                variant: 'primary' as const,
                onClick: () => executeApplyTunUpstream(topCandidate.url, t),
              },
            ]
          : []),
        {
          id: 'launch-browser',
          label: t('capture.guide.launchBrowserNowBtn'),
          variant: 'default',
          onClick: () => executeLaunchCaptureBrowser(t),
        },
        {
          id: 'launch-terminal',
          label: t('capture.guide.launchTerminalNowBtn'),
          variant: 'ghost',
          onClick: () => executeLaunchCaptureTerminal(t),
        },
      ],
    })
  }

  if (capture.status.proxy_restore_skipped_reason) {
    const reason = capture.status.proxy_restore_skipped_reason
    items.push({
      key: 'capture_proxy_restore_skipped',
      signature: reason,
      level: 'info',
      source: 'capture',
      title: t('capture.guide.proxyRestoreSkippedTitle'),
      detail: t('capture.toast.proxyRestoreSkipped', { reason }),
      shouldToast: true,
      actions: [
        {
          id: 'open-proxy-settings',
          label: t('capture.guide.openProxySettingsBtn'),
          variant: 'ghost',
          onClick: () => openCaptureSettings(),
        },
      ],
    })
  }

  if (
    capture.status.running &&
    !capture.status.system_proxy_enabled &&
    !capture.sysProxyOffBannerDismissed
  ) {
    const host = capture.status.bind_host
    const port = capture.status.port
    items.push({
      key: 'capture_sysproxy_off',
      signature: `${host}:${port}`,
      level: 'info',
      source: 'capture',
      title: t('capture.guide.sysProxyOffTitle', { host, port }),
      detail: t('capture.guide.sysProxyOffDesc'),
      shouldToast: inCaptureView,
      actions: [
        {
          id: 'enable-sysproxy',
          label: t('capture.guide.enableSysProxyBtn'),
          variant: 'primary',
          onClick: () => executeStartAndEnableSystemProxy(t),
        },
        {
          id: 'launch-browser',
          label: t('capture.guide.launchBrowserNowBtn'),
          variant: 'default',
          onClick: () => executeLaunchCaptureBrowser(t),
        },
        {
          id: 'copy-env',
          label: t('capture.guide.copyEnvBtn'),
          variant: 'ghost',
          onClick: () => executeCopyTerminalProxyCmd(t),
        },
      ],
    })
  }

  if (
    capture.status.running &&
    !capture.status.https_mitm_active &&
    !capture.httpOnlyBannerDismissed
  ) {
    const isManual = capture.settings.https_decrypt_mode === 'http_only'
    items.push({
      key: 'capture_http_only',
      signature: `${capture.settings.https_decrypt_mode}:${capture.status.port}`,
      level: 'warning',
      source: 'capture',
      title: isManual
        ? t('capture.guide.httpOnlyManualTitle')
        : t('capture.guide.httpOnlyTitle'),
      detail: isManual
        ? t('capture.guide.httpOnlyManualDesc')
        : t('capture.guide.httpOnlyDesc'),
      shouldToast: inCaptureView,
      actions: isManual
        ? [
            {
              id: 'view-details',
              label: t('notifications.viewDetails'),
              variant: 'ghost',
              onClick: () => notifications.openDrawer('issues'),
            },
          ]
        : [
            {
              id: 'open-cert-guide',
              label: t('capture.guide.openCertGuideBtn'),
              variant: 'default',
              onClick: () => openCaptureCertGuide(),
            },
            {
              id: 'recheck-trust',
              label: t('capture.guide.recheckTrustBtn'),
              variant: 'ghost',
              onClick: () => executeRecheckCaTrust(t),
            },
          ],
    })
  }

  if (workspace.externalChangeConflict) {
    items.push({
      key: 'external_conflict',
      signature: externalConflictPaths.value,
      level: 'warning',
      source: 'workspace',
      title: t('workbench.externalReloadTitle'),
      detail: t('workbench.externalReloadDesc', { paths: externalConflictPaths.value }),
      shouldToast: true,
      actions: [
        {
          id: 'accept-reload',
          label: t('workbench.externalReloadAccept'),
          variant: 'primary',
          onClick: () => handleAcceptExternalReload(),
        },
        {
          id: 'keep-draft',
          label: t('workbench.externalReloadKeep'),
          variant: 'default',
          onClick: () => handleDismissExternalReload(),
        },
      ],
    })
  }

  if (workspace.parseErrors.length > 0) {
    const sig = workspace.parseErrors.map((e) => `${e.relative_path}:${e.error.code}`).join('|')
    items.push({
      key: 'parse_errors_mock',
      signature: sig,
      level: 'error',
      source: 'mock',
      title: t('workbench.parseErrorBannerTitle', { n: workspace.parseErrors.length }),
      detail: t('parseErrors.subtitle'),
      shouldToast: true,
      actions: [
        {
          id: 'view-mock-parse-errors',
          label: t('notifications.viewDetails'),
          variant: 'primary',
          onClick: () => notifications.openDrawer('issues'),
        },
      ],
    })
  }

  if (requests.parseErrors.length > 0) {
    const sig = requests.parseErrors.map((e) => `${e.relative_path}:${e.error.code}`).join('|')
    items.push({
      key: 'parse_errors_personal',
      signature: sig,
      level: 'error',
      source: 'api',
      title: t('notifications.parseErrorPersonalToast', { n: requests.parseErrors.length }),
      detail: t('parseErrors.subtitle'),
      shouldToast: true,
      actions: [
        {
          id: 'view-personal-parse-errors',
          label: t('notifications.viewDetails'),
          variant: 'primary',
          onClick: () => notifications.openDrawer('issues'),
        },
      ],
    })
  }

  return items
}

watch(
  () => [
    workbench.homePageOpen,
    workbench.activeModule,
    workbench.locale,
    capture.status.stale_proxy_snapshot?.captured_port,
    capture.status.stale_proxy_snapshot?.service_or_scope,
    capture.status.active_upstream_proxy,
    capture.status.upstream_proxy_error,
    capture.status.system_proxy_enabled,
    capture.status.sys_proxy_override_interface,
    capture.status.tun_detected_upstream_candidates?.map((c) => c.url).join('|') ?? '',
    capture.status.proxy_restore_skipped_reason ?? '',
    capture.status.running,
    capture.status.bind_host,
    capture.status.port,
    capture.status.https_mitm_active,
    capture.settings.upstream_proxy_mode,
    capture.settings.https_decrypt_mode,
    capture.upstreamErrorBannerDismissed,
    capture.tunBannerDismissed,
    capture.sysProxyOffBannerDismissed,
    capture.httpOnlyBannerDismissed,
    workspace.externalChangeConflict?.root_path,
    externalConflictPaths.value,
    workspace.parseErrors.map((e) => `${e.relative_path}:${e.error.code}`).join('|'),
    requests.parseErrors.map((e) => `${e.relative_path}:${e.error.code}`).join('|'),
  ],
  () => {
    notifications.syncLiveIssues(buildLiveIssueDescriptors())
  },
  { immediate: true },
)

const quickCreateProtocols: Array<{
  protocol: ProtocolKind
  labelKey: string
  badgeClass: string
  badgeLabel: string
}> = [
  { protocol: 'http', labelKey: 'api.protocolHttp', badgeClass: 'sm-proto-badge--get', badgeLabel: 'HTTP' },
  {
    protocol: 'graphql',
    labelKey: 'api.protocolGraphql',
    badgeClass: 'sm-proto-badge--graphql',
    badgeLabel: 'GQL',
  },
  { protocol: 'sse', labelKey: 'api.protocolSse', badgeClass: 'sm-proto-badge--sse', badgeLabel: 'SSE' },
  {
    protocol: 'websocket',
    labelKey: 'api.protocolWebsocket',
    badgeClass: 'sm-proto-badge--websocket',
    badgeLabel: 'WS',
  },
  { protocol: 'grpc', labelKey: 'api.protocolGrpc', badgeClass: 'sm-proto-badge--grpc', badgeLabel: 'gRPC' },
]

function hasBlockingModalOpen(): boolean {
  return (
    workbench.hasOpenModal ||
    capture.hasOpenModal ||
    Boolean(workspace.portConflict) ||
    Boolean(load.pendingNonLoopbackConfirm)
  )
}

watch(
  () => workbench.locale,
  (nextLocale) => {
    setI18nLocale(nextLocale)
  },
)

watch(
  () => workbench.theme,
  (nextTheme) => {
    applyThemeToDocument(nextTheme, { animate: true })
  },
)

watch(
  () => workspace.activeWorkspaceId,
  (nextWsId, prevWsId) => {
    if (nextWsId !== prevWsId) {
      mockProjects.syncEditingProjectWithWorkspace(workspace.snapshot?.record.root_path ?? null)
      workbench.selectMockApiKey(null)
      sync.syncFromActiveWorkspace()
      bank.resetForWorkspace()
      scenarios.resetForWorkspace()
      load.resetForWorkspace()
      traffic.resetForWorkspace()
      setCompletionEnvVars([])
      setCompletionWorkspaceVars([])
      setCompletionVarSets([])
    }
  },
)

const activeTabExtractVarNames = computed<string[]>(() => {
  const tabId = tabs.activeTabId
  if (!tabId) return []
  const rules = debug.tabStates[tabId]?.extractRules ?? []
  const seen = new Set<string>()
  const names: string[] = []
  for (const rule of rules) {
    const name = rule.variable_name?.trim()
    if (!name || seen.has(name)) continue
    seen.add(name)
    names.push(name)
  }
  return names
})

watch(
  () => [
    workspace.activeWorkspaceId,
    workspace.draftProject,
    workspace.activeEnvSlug,
    workspace.secretKeyCache,
    storage.activePersonalEnvSlug,
    storage.personalEnvs,
  ] as const,
  ([wsId, project, wsEnvSlug, secretKeys, personalEnvSlug, personalEnvs]) => {
    const effectiveEnvSlug = wsId ? wsEnvSlug : personalEnvSlug
    const catalog = collectWorkspaceVarCatalog(
      project,
      effectiveEnvSlug,
      secretKeys,
      [],
      personalEnvs,
    )
    setCompletionEnvVars(
      catalog.envVars.map((item) => ({
        key: item.key,
        envName: item.envName,
        scope: catalog.activeEnvScope ?? undefined,
        description: item.description,
        isSecret: item.isSecret,
      })),
    )
    setCompletionWorkspaceVars(
      catalog.globalVars.map((item) => ({
        name: item.name,
        description: item.description,
        isSecret: item.isSecret,
      })),
    )
    setCompletionVarSets(catalog.varSets)
  },
  { immediate: true, deep: true },
)

function handleQuickCreateRequest(protocol: ProtocolKind): void {
  const draft = requests.createDefaultSavedRequest(protocol)
  const port = workspace.activeMockStatus?.port ?? storage.gatewayPort
  if (draft.url.includes('127.0.0.1:9000')) {
    draft.url = draft.url.replace('127.0.0.1:9000', `127.0.0.1:${port}`)
  }
  const beforeTree = requests.captureTreeSnapshot()
  const created = requests.upsertRequest(draft)
  if (created) {
    undoHistory.recordTreeMutation(
      PERSONAL_REQUEST_SCOPE,
      beforeTree,
      requests.captureTreeSnapshot(),
      'undo.createRequest',
    )
    workbench.setActiveModule('api_caller')
    const opened = tabs.openRequestTab(PERSONAL_REQUEST_SCOPE, created)
    tabs.markTabDirty(opened.id, true)
  }
}

function handleCopyFromMockInEmptyState(): void {
  if (workspace.activeApis.length === 0) return
  const beforeTree = requests.captureTreeSnapshot()
  const copied = requests.copyFromMockApis(workspace.activeApis, workspace.activeBaseUrl)
  if (copied.length > 0) {
    undoHistory.recordTreeMutation(
      PERSONAL_REQUEST_SCOPE,
      beforeTree,
      requests.captureTreeSnapshot(),
      'undo.copyFromMockRoutes',
    )
    const firstTab = tabs.openRequestTab(PERSONAL_REQUEST_SCOPE, copied[0])
    tabs.markTabDirty(firstTab.id, true)
  }
}

async function handleOpenStorageFolder(): Promise<void> {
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

async function handleOpenMockProjectFromWelcome(projectRecordId: string): Promise<void> {
  const target = mockProjects.projects.find((item) => item.record.id === projectRecordId)
  if (!target) return
  mockProjects.editingProjectId = target.record.id
  workbench.setActiveModule('mock_service')
}

async function handleAcceptExternalReload(): Promise<void> {
  if (reloadingExternal.value) return
  reloadingExternal.value = true
  try {
    await workspace.acceptExternalReload()
    undoHistory.clearTreeHistory()
  } finally {
    reloadingExternal.value = false
  }
}

function handleDismissExternalReload(): void {
  workspace.dismissExternalReload()
}

async function executeCaptureUndoOrRedo(direction: 'undo' | 'redo'): Promise<void> {
  const translate = (k: string, params?: Record<string, string | number>) =>
    params ? t(k, params) : t(k)
  const res =
    direction === 'undo' ? await capture.undoEntries() : await capture.redoEntries()
  if (!res) {
    if (capture.lastError) {
      undoHistory.showUndoToast(
        'danger',
        t(direction === 'undo' ? 'undo.capturePersistFailed' : 'undo.captureRedoPersistFailed'),
        4000,
      )
    }
    return
  }
  if (!res.performed || !res.action_kind) return
  const actionLabel = formatCaptureUndoLabel(
    {
      action_kind: res.action_kind,
      affected_count: res.affected_count,
      host: res.host,
    },
    translate,
  )
  undoHistory.showUndoToast(
    'info',
    t(direction === 'undo' ? 'undo.undoneToast' : 'undo.redoneToast', { action: actionLabel }),
  )
}

function handleGlobalKeyDown(event: KeyboardEvent): void {
  if (workbench.activeModule === 'api_caller' || workbench.activeModule === 'traffic_capture') {
    const undoDir = shouldHandleGlobalUndoShortcut({
      key: event.key,
      metaKey: event.metaKey,
      ctrlKey: event.ctrlKey,
      shiftKey: event.shiftKey,
      altKey: event.altKey,
      isComposing: event.isComposing,
      hasBlockingModal: hasBlockingModalOpen(),
      inMonaco: isInsideMonacoElement(event.target),
      inEditableTextControl: isEditableTextElement(event.target),
      activeInputHasLocalEdits:
        event.target === activeInputEl && activeInputHasLocalEdits,
    })
    if (undoDir) {
      if (workbench.activeModule === 'traffic_capture') {
        const canRun = undoDir === 'undo' ? capture.canUndo : capture.canRedo
        if (canRun) {
          event.preventDefault()
          void executeCaptureUndoOrRedo(undoDir)
        }
        return
      }
      const sidebarScope = getSidebarUndoScope(event.target)
      const opts = {
        activeTabId: tabs.activeTab?.id ?? null,
        focusInSidebar: sidebarScope !== null,
        sidebarScope: sidebarScope ?? undefined,
        translate: (k: string, params?: Record<string, string | number>) =>
          params ? t(k, params) : t(k),
      }
      if (undoHistory.getNextAction(undoDir, opts)) {
        event.preventDefault()
        if (undoDir === 'undo') {
          void undoHistory.executeUndo(opts)
        } else {
          void undoHistory.executeRedo(opts)
        }
      }
      return
    }
  }

  const isMod = event.metaKey || event.ctrlKey
  if (!isMod) return

  const key = event.key.toLowerCase()
  const inEditableOrMonaco =
    event.isComposing ||
    isInsideMonacoElement(event.target) ||
    isEditableTextElement(event.target)
  if (event.shiftKey && !event.altKey && !hasBlockingModalOpen() && !inEditableOrMonaco) {
    if (key === 'c') {
      event.preventDefault()
      workbench.setActiveModule('traffic_capture')
      return
    }
    if (key === 'p') {
      event.preventDefault()
      void capture.toggleProxy().then((ok) => {
        if (!ok && capture.lastError && workbench.activeModule !== 'traffic_capture') {
          notifications.notify({
            level: 'error',
            source: 'capture',
            title: formatHostError(capture.lastError, workbench.locale),
            durationMs: 4000,
          })
        }
      })
      return
    }
    if (key === 'y') {
      event.preventDefault()
      void capture.setSystemProxy(!capture.status.system_proxy_enabled).then((ok) => {
        if (!ok && capture.lastError && workbench.activeModule !== 'traffic_capture') {
          notifications.notify({
            level: 'error',
            source: 'capture',
            title: formatHostError(capture.lastError, workbench.locale),
            durationMs: 4000,
          })
        }
      })
      return
    }
    if (key === 'b') {
      event.preventDefault()
      void capture.setBreakpointsEnabled(!capture.status.breakpoints_enabled).then((ok) => {
        if (!ok && capture.lastError && workbench.activeModule !== 'traffic_capture') {
          notifications.notify({
            level: 'error',
            source: 'capture',
            title: formatHostError(capture.lastError, workbench.locale),
            durationMs: 4000,
          })
        }
      })
      return
    }
  }

  if (key === ',') {
    if (capture.hasOpenModal) return
    event.preventDefault()
    workbench.setSettingsModalOpen(!workbench.settingsModalOpen)
    return
  }

  if (key === '\\') {
    event.preventDefault()
    handleToggleActiveSidebar()
    return
  }

  if (key === 'k') {
    if (capture.hasOpenModal) return
    event.preventDefault()
    workbench.setCommandPaletteOpen(!workbench.commandPaletteOpen)
    return
  }

  if (key === 'j') {
    if (capture.hasOpenModal) return
    event.preventDefault()
    workbench.toggleTrafficDrawer()
    return
  }

  if (key === 'n') {
    if (hasBlockingModalOpen()) return
    event.preventDefault()
    handleQuickCreateRequest('http')
    return
  }

  if (key === 'q' && clientPlatform.value !== 'macos' && !event.shiftKey && !event.altKey) {
    event.preventDefault()
    void hostClient.appQuit().catch(() => {})
    return
  }

  if (key === 'w') {
    if (hasBlockingModalOpen()) return
    const active = tabs.activeTab
    if (!active || active.pinned) return
    event.preventDefault()
    tabs.closeTab(active.id)
  }
}

async function executeMenuUndoOrRedo(direction: 'undo' | 'redo'): Promise<void> {
  const active = document.activeElement
  const hasLocalInputEdits =
    isEditableTextElement(active) &&
    (active !== activeInputEl || activeInputHasLocalEdits)
  if (isInsideMonacoElement(active) || hasLocalInputEdits) {
    try {
      document.execCommand(direction)
    } catch {
      // Ignore unsupported execCommand fallbacks.
    }
    return
  }
  if (workbench.activeModule === 'traffic_capture') {
    const canRun = direction === 'undo' ? capture.canUndo : capture.canRedo
    if (canRun) {
      await executeCaptureUndoOrRedo(direction)
    }
    return
  }
  if (workbench.activeModule === 'api_caller') {
    const sidebarScope = getSidebarUndoScope(active)
    const opts = {
      activeTabId: tabs.activeTab?.id ?? null,
      focusInSidebar: sidebarScope !== null,
      sidebarScope: sidebarScope ?? undefined,
      translate: (k: string, params?: Record<string, string | number>) =>
        params ? t(k, params) : t(k),
    }
    if (undoHistory.getNextAction(direction, opts)) {
      if (direction === 'undo') {
        await undoHistory.executeUndo(opts)
      } else {
        await undoHistory.executeRedo(opts)
      }
    }
  }
}

async function handleDesktopMenuAction(action: DesktopMenuAction): Promise<void> {
  switch (action) {
    case 'edit_undo':
      await executeMenuUndoOrRedo('undo')
      return
    case 'edit_redo':
      await executeMenuUndoOrRedo('redo')
      return
    case 'edit_cut':
      try {
        document.execCommand('cut')
      } catch {
        // Ignore unsupported execCommand fallbacks.
      }
      return
    case 'edit_copy':
      try {
        document.execCommand('copy')
      } catch {
        // Ignore unsupported execCommand fallbacks.
      }
      return
    case 'edit_paste': {
      const active = document.activeElement
      if (active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement) {
        try {
          const text = await navigator.clipboard.readText()
          const start = active.selectionStart ?? active.value.length
          const end = active.selectionEnd ?? active.value.length
          active.setRangeText(text, start, end, 'end')
          active.dispatchEvent(new Event('input', { bubbles: true }))
          return
        } catch {
          // Fall back to execCommand when clipboard readText is blocked.
        }
      }
      try {
        document.execCommand('paste')
      } catch {
        // Ignore unsupported execCommand fallbacks.
      }
      return
    }
    case 'edit_select_all': {
      const active = document.activeElement
      if (active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement) {
        active.select()
        return
      }
      try {
        document.execCommand('selectAll')
      } catch {
        // Ignore unsupported execCommand fallbacks.
      }
      return
    }
    case 'toggle_theme':
      await workbench.toggleTheme()
      return
    case 'open_logs_dir':
      try {
        await hostClient.openLogsDir()
      } catch {
        // Non-fatal in browser preview environments.
      }
      return
    case 'open_shortcuts':
      workbench.openSettingsModal('shortcuts')
      return
    case 'check_updates':
      workbench.setAboutModalOpen(true)
      void updater.checkForUpdates({ silent: false, forceIgnoreSkipped: true })
      return
    case 'open_about':
      workbench.setAboutModalOpen(true)
      return
    case 'app_quit':
      try {
        await hostClient.appQuit()
      } catch {
        // Non-fatal in browser preview environments.
      }
      return
    case 'window_minimize':
    case 'window_toggle_maximize':
    case 'window_close':
      return
    default:
      await handleMenuAction(action)
      break
  }
}

async function handleMenuAction(action: string): Promise<void> {
  switch (action) {
    case 'settings':
      workbench.openSettingsModal('general')
      break
    case 'new_request':
      if (!hasBlockingModalOpen()) handleQuickCreateRequest('http')
      break
    case 'open_folder':
      await handleOpenStorageFolder()
      break
    case 'import_export':
      workbench.setImportExportModalOpen(true)
      break
    case 'command_palette':
      workbench.setCommandPaletteOpen(true)
      break
    case 'toggle_sidebar':
      handleToggleActiveSidebar()
      break
    case 'toggle_traffic':
      workbench.toggleTrafficDrawer()
      break
    case 'toggle_mock': {
      if (!workspace.activeWorkspaceId) break
      if (workspace.activeMockStatus?.running) {
        await workspace.stopMock()
      } else {
        await workspace.startMock()
      }
      break
    }
    case 'capture_open_module':
      workbench.setActiveModule('traffic_capture')
      break
    case 'capture_toggle_proxy':
      await capture.toggleProxy()
      break
    case 'capture_toggle_system_proxy':
      await capture.setSystemProxy(!capture.status.system_proxy_enabled)
      break
    case 'capture_toggle_recording':
      await capture.toggleRecording()
      break
    case 'capture_toggle_breakpoints':
      await capture.setBreakpointsEnabled(!capture.status.breakpoints_enabled)
      break
    case 'capture_resume_all':
      await capture.resumeAllIntercepts()
      break
    case 'capture_clear':
      await capture.clearEntries()
      break
    case 'capture_cert_guide':
      workbench.setActiveModule('traffic_capture')
      capture.certGuideOpen = true
      break
    case 'capture_settings':
      workbench.openSettingsModal('capture')
      break
    default:
      break
  }
}

async function registerHostListeners(): Promise<void> {
  try {
    const unlistenTraffic = await hostClient.onMockTraffic((notif) => {
      workbench.pushTrafficEvent(notif)
    })
    if (unmounted) {
      unlistenTraffic()
    } else {
      unlistenFns.push(unlistenTraffic)
    }
  } catch {
    // Non-fatal outside Tauri runtime.
  }

  try {
    const unlistenChanged = await hostClient.onWorkspaceChanged((notif) => {
      void workspace.handleExternalWorkspaceChanged(notif)
    })
    if (unmounted) {
      unlistenChanged()
    } else {
      unlistenFns.push(unlistenChanged)
    }
  } catch {
    // Non-fatal outside Tauri runtime.
  }

  try {
    const unlistenMenu = await hostClient.onMenuAction((evt) => {
      void handleMenuAction(evt.action)
    })
    if (unmounted) {
      unlistenMenu()
    } else {
      unlistenFns.push(unlistenMenu)
    }
  } catch {
    // Non-fatal outside Tauri runtime.
  }

async function refreshAfterStorageRootChanged(): Promise<void> {
  sync.resetForStorageRootChange()
  storage.setActivePersonalEnvSlug(null)
  await Promise.all([
    requests.loadPersonalCollection(true),
    storage.refreshPersonalEnvs(),
    bank.refreshPersonalSets(),
    bank.refreshPersonalDatasources(),
    mockProjects.refreshAll(),
  ])
}

  try {
    const unlistenRoot = await hostClient.onStorageRootChanged((nextStatus) => {
      storage.applyStorageStatus(nextStatus)
      void refreshAfterStorageRootChanged()
    })
    if (unmounted) {
      unlistenRoot()
    } else {
      unlistenFns.push(unlistenRoot)
    }
  } catch {
    // Non-fatal outside Tauri runtime.
  }
}

onMounted(async () => {
  if (typeof document !== 'undefined' && document.documentElement && !document.documentElement.dataset.platform) {
    document.documentElement.dataset.platform = detectClientPlatform()
  }
  window.addEventListener('keydown', handleGlobalKeyDown)
  document.addEventListener('focusin', handleDocumentFocusIn, true)
  document.addEventListener('input', handleDocumentInput, true)
  document.addEventListener('focusout', handleDocumentFocusOut, true)
  offContextMenuGuard = installGlobalContextMenuGuard(window)
  offTabsClosed = tabs.onTabsClosed((closedTabIds) => {
    for (const tabId of closedTabIds) {
      debug.disposeTabState(tabId)
      undoHistory.disposeTab(tabId)
    }
  })
  workbench.onLocaleChange((nextLocale) => {
    setI18nLocale(nextLocale)
  })

  await workbench.hydratePreferences()
  applyThemeToDocument(workbench.theme, { animate: false })
  setI18nLocale(workbench.locale)

  try {
    const platform = await hostClient.getPlatformInfo()
    clientPlatform.value = platform.os
    if (typeof document !== 'undefined' && document.documentElement) {
      document.documentElement.dataset.platform = platform.os
    }
  } catch {
    // Fallback to navigator detection in shortcut helper.
  }

  await registerHostListeners()
  void capture.hydrate()
  void capture.subscribeEvents()
  void updater.bindProgressListener()
  startupUpdateTimer = setTimeout(() => {
    startupUpdateTimer = null
    if (!unmounted) {
      void updater.maybeAutoCheckOnStartup()
    }
  }, 3500)

  domainContext.enterPersonal()
  await storage.initialize()
  await Promise.all([
    requests.loadPersonalCollection(true),
    storage.refreshPersonalEnvs(),
    bank.refreshPersonalSets(),
    bank.refreshPersonalDatasources(),
    mockProjects.refreshProjects(),
    mockProjects.refreshSyncStatuses(),
  ])
  if (!unmounted && storage.isServerSignedIn) {
    void mockProjects.refreshCloudProjects()
  }

  await workspace.refreshWorkspaces()
  await workspace.refreshMockStatuses()
})

onBeforeUnmount(() => {
  unmounted = true
  if (startupUpdateTimer !== null) {
    clearTimeout(startupUpdateTimer)
    startupUpdateTimer = null
  }
  updater.disposeProgressListener()
  clearSidebarAnimTimer()
  window.removeEventListener('keydown', handleGlobalKeyDown)
  document.removeEventListener('focusin', handleDocumentFocusIn, true)
  document.removeEventListener('input', handleDocumentInput, true)
  document.removeEventListener('focusout', handleDocumentFocusOut, true)
  offContextMenuGuard?.()
  offContextMenuGuard = null
  offTabsClosed?.()
  offTabsClosed = null
  capture.unsubscribeEvents()
  workbench.onLocaleChange(null)
  while (unlistenFns.length > 0) {
    const dispose = unlistenFns.pop()
    try {
      dispose?.()
    } catch {
      // Ignore cleanup errors.
    }
  }
})

function badgeForRequest(req: SavedRequestSpec) {
  return protocolDisplayBadge(req.protocol, req.method)
}
</script>

<template>
  <div class="sm-workbench-shell" data-testid="workbench-shell">
    <!-- Zone 0: Integrated Frameless Title + Menu Bar (Windows & Linux only) -->
    <DesktopWindowBar
      v-if="clientPlatform !== 'macos'"
      :has-sidebar="hasSidebar"
      :sidebar-visible="showSidebar"
      @action="handleDesktopMenuAction"
    />

    <!-- Zone 1: Top Workbench Bar -->
    <TopWorkbenchBar />

    <!-- Non-blocking External Disk Change Draft Conflict Banner -->
    <div
      v-if="workspace.externalChangeConflict"
      class="external-conflict-banner"
      role="alert"
      data-testid="external-conflict-banner"
    >
      <div class="conflict-copy">
        <AlertTriangle :size="15" class="conflict-icon" />
        <div class="conflict-text">
          <strong class="conflict-title">{{ t('workbench.externalReloadTitle') }}</strong>
          <span class="conflict-desc">
            {{ t('workbench.externalReloadDesc', { paths: externalConflictPaths }) }}
          </span>
        </div>
      </div>
      <div class="conflict-actions">
        <button
          type="button"
          class="sm-btn sm-btn--sm sm-btn--primary"
          :disabled="reloadingExternal"
          data-testid="external-reload-accept"
          @click="handleAcceptExternalReload"
        >
          <RefreshCw :size="12" />
          <span>{{ t('workbench.externalReloadAccept') }}</span>
        </button>
        <button
          type="button"
          class="sm-btn sm-btn--sm"
          :disabled="reloadingExternal"
          data-testid="external-reload-keep"
          @click="handleDismissExternalReload"
        >
          <span>{{ t('workbench.externalReloadKeep') }}</span>
        </button>
      </div>
    </div>

    <!-- Zones 2, 3 & 4: Activity Rail + Collapsible Collection Sidebar + Main Canvas -->
    <div class="sm-workbench-body">
      <ActivityRail :show-sidebar-toggle="hasSidebar" />

      <div
        v-if="hasWorkbenchSidebar"
        class="sm-sidebar-slot"
        :class="{
          'is-collapsed': workbench.sidebarCollapsed,
          'is-animating': sidebarAnimating,
        }"
        :style="{ '--sm-sidebar-w': `${workbench.sidebarWidth}px` }"
        :inert="workbench.sidebarCollapsed || undefined"
        :aria-hidden="workbench.sidebarCollapsed ? 'true' : undefined"
        data-testid="workbench-sidebar-slot"
        data-sm-motion-preserve
        @transitionend="handleSidebarTransitionEnd"
      >
        <div class="sm-sidebar-slot-inner" data-sm-motion-preserve>
          <ModuleErrorBoundary :reset-key="activeModuleViewKey">
            <RequestCollectionSidebar v-if="workbench.activeModule === 'api_caller'" />
            <MockRoutesSidebar v-else-if="workbench.activeModule === 'mock_service'" />
          </ModuleErrorBoundary>
        </div>
      </div>

      <main class="sm-workbench-main" data-testid="workbench-main">
        <ModuleErrorBoundary :reset-key="activeModuleViewKey">
        <!-- Home / Welcome Screen (explicit home view at cold start or via rail Home) -->
        <HomeWelcomePane v-if="workbench.homePageOpen" />

        <!-- Three-Way Sync & Conflict Diff Workbench -->
        <SyncWorkbenchPane v-else-if="workbench.activeModule === 'sync'" />

        <!-- Data Bank Manager Workbench -->
        <DataBankWorkbenchPane v-else-if="workbench.activeModule === 'bank'" />

        <!-- Three-Phase Scenario Orchestration Workbench -->
        <ScenarioWorkbenchPane v-else-if="workbench.activeModule === 'scenarios'" />

        <!-- Load Runner Module -->
        <LoadRunnerWorkbenchPane v-else-if="workbench.activeModule === 'load'" />

        <!-- HTTP/HTTPS Traffic Capture Workbench (independent of active workspace) -->
        <TrafficCaptureWorkbenchPane v-else-if="workbench.activeModule === 'traffic_capture'" />

        <!-- Mock Service Workbench (Hub list view by default, route editor when a project is selected) -->
        <MockServiceWorkbenchPane
          v-else-if="workbench.activeModule === 'mock_service'"
        />

        <!-- Active Workspace or Open Request Tabs (API Caller) -->
        <template v-else>
          <WorkbenchTabStrip />

          <ApiWorkbenchPane v-if="tabs.activeTab" />

          <!-- Workspace Ready Empty State (Workspace Open, Zero Open Tabs) -->
          <section
            v-else
            class="workspace-empty-pane sm-scroll"
            data-testid="workspace-empty-tabs"
          >
            <div class="workspace-empty-card">
              <div class="empty-header">
                <Send :size="24" class="empty-icon" />
                <h2 class="empty-title">{{ t('api.noActiveTabTitle') }}</h2>
                <p class="empty-desc">{{ t('api.noActiveTabDesc') }}</p>
              </div>

              <div class="protocol-quick-grid">
                <button
                  v-for="item in quickCreateProtocols"
                  :key="item.protocol"
                  type="button"
                  class="protocol-quick-btn"
                  @click="handleQuickCreateRequest(item.protocol)"
                >
                  <span class="sm-proto-badge" :class="item.badgeClass">
                    {{ item.badgeLabel }}
                  </span>
                  <span class="protocol-quick-label">
                    <Plus :size="12" />
                    <span>{{ t(item.labelKey) }}</span>
                  </span>
                </button>
              </div>

              <div
                v-if="requests.activeRequests.length === 0 && workspace.activeApis.length > 0"
                class="empty-secondary-actions"
              >
                <button
                  type="button"
                  class="sm-btn"
                  @click="handleCopyFromMockInEmptyState"
                >
                  <Copy :size="14" />
                  <span>{{ t('workbench.copyFromMockRoutes') }}</span>
                </button>
              </div>

              <div v-if="requests.activeRequests.length > 0" class="recent-apis-block">
                <div class="recent-apis-heading">{{ t('workbench.commandGroupRequests') }}</div>
                <div class="recent-apis-list">
                  <button
                    v-for="req in requests.activeRequests.slice(0, 6)"
                    :key="req.id"
                    type="button"
                    class="recent-api-chip"
                    @click="tabs.openRequestTab(PERSONAL_REQUEST_SCOPE, req)"
                  >
                    <span
                      class="sm-proto-badge sm-proto-badge--sm"
                      :class="`sm-proto-badge--${badgeForRequest(req).tone}`"
                    >
                      {{ badgeForRequest(req).label }}
                    </span>
                    <span class="recent-api-name">{{ req.name || req.url }}</span>
                    <span class="recent-api-path sm-mono">{{ req.url }}</span>
                  </button>
                </div>
              </div>
            </div>
          </section>
        </template>
        </ModuleErrorBoundary>
      </main>
    </div>

    <!-- Zone 5: Bottom Status Bar & Collapsible Live Traffic Drawer -->
    <StatusBar />

    <!-- Global Modals & Drawers -->
    <CreateMockProjectModal />
    <PortConflictDialog />
    <NotificationCenterDrawer />
    <CommandPaletteModal />
    <SettingsModal />
    <AboutModal />
    <ImportExportModal />
    <EnvironmentManagerModal />
    <LoadNonLoopbackConfirmModal />
    <ConfirmDialogModal />
    <CaptureCertGuideModal />
    <ToastViewport />
    <GlobalTooltipOverlay />
  </div>
</template>

<style scoped>
.external-conflict-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 14px;
  background: var(--sm-wb-warning-soft);
  border-bottom: 1px solid var(--sm-wb-warning-border);
  color: var(--sm-wb-warning);
  flex-shrink: 0;
}

.conflict-copy {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex: 1 1 auto;
}

.conflict-icon {
  flex-shrink: 0;
}

.conflict-text {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 6px;
  min-width: 0;
  font-size: 12px;
  line-height: 1.4;
}

.conflict-title {
  font-weight: 600;
  white-space: nowrap;
}

.conflict-desc {
  color: var(--sm-wb-text-regular);
  word-break: break-all;
}

.conflict-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}

.workspace-empty-pane {
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 28px 24px;
  background: var(--sm-wb-bg);
}

.workspace-empty-card {
  width: 100%;
  max-width: 620px;
  padding: 28px 30px;
  border-radius: var(--sm-wb-radius-lg);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel);
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  gap: 12px;
}

.empty-title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
  color: var(--sm-wb-text);
}

.empty-desc {
  margin: 0;
  max-width: 480px;
  font-size: 13px;
  line-height: 1.6;
  color: var(--sm-wb-text-secondary);
}

.empty-secondary-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: center;
  gap: 8px;
  margin-top: 6px;
}

.empty-header {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
}

.empty-icon {
  color: var(--sm-wb-accent);
}

.protocol-quick-grid {
  width: 100%;
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(104px, 1fr));
  gap: 8px;
  margin-top: 6px;
}

.protocol-quick-btn {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 10px 8px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  color: var(--sm-wb-text-regular);
  font-size: 12px;
  cursor: pointer;
  transition:
    background var(--sm-wb-ease),
    border-color var(--sm-wb-ease),
    color var(--sm-wb-ease);
}

.protocol-quick-btn:hover {
  background: var(--sm-wb-hover);
  border-color: var(--sm-wb-accent-border);
  color: var(--sm-wb-text);
}

.protocol-quick-label {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-weight: 500;
}

.recent-apis-block {
  width: 100%;
  margin-top: 8px;
  padding-top: 14px;
  border-top: 1px solid var(--sm-wb-border-subtle);
  display: flex;
  flex-direction: column;
  gap: 8px;
  text-align: left;
}

.recent-apis-heading {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--sm-wb-text-muted);
}

.recent-apis-list {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 6px;
}

.recent-api-chip {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  padding: 6px 8px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  color: var(--sm-wb-text-regular);
  font-size: 12px;
  cursor: pointer;
  text-align: left;
  transition:
    background var(--sm-wb-ease),
    border-color var(--sm-wb-ease);
}

.recent-api-chip:hover {
  background: var(--sm-wb-hover);
  border-color: var(--sm-wb-border-strong);
}

.recent-api-name {
  font-weight: 500;
  color: var(--sm-wb-text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.recent-api-path {
  margin-left: auto;
  font-size: 11px;
  color: var(--sm-wb-text-muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
