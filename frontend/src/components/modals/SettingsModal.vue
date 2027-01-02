<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  CheckCircle2,
  Cloud,
  Copy,
  ExternalLink,
  FolderOpen,
  HardDrive,
  KeyRound,
  Keyboard,
  LogOut,
  Moon,
  Plus,
  Radar,
  RefreshCw,
  Save,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Trash2,
  X,
} from 'lucide-vue-next'
import SmSelect from '../common/SmSelect.vue'
import { setLocale as setI18nLocale } from '../../i18n/index.ts'
import { hostClient, openExternalUrl } from '../../services/hostClient.ts'
import { useBankStore } from '../../stores/bank.ts'
import { useCaptureStore } from '../../stores/capture.ts'
import { useMockProjectsStore } from '../../stores/mockProjects.ts'
import { useRequestsStore } from '../../stores/requests.ts'
import { useStorageStore } from '../../stores/storage.ts'
import { useSyncStore } from '../../stores/sync.ts'
import { useUpdaterStore } from '../../stores/updater.ts'
import {
  useWorkbenchStore,
  type SettingsModalTab,
  type WorkbenchLocale,
  type WorkbenchTheme,
} from '../../stores/workbench.ts'
import { useWorkspaceStore } from '../../stores/workspace.ts'
import type {
  BreakpointScope,
  CaptureSettings,
  DetectedLocalProxyCandidate,
  HttpsDecryptMode,
  KeyringStatus,
  PkceStartResult,
  PlatformInfo,
  ReverseProxyRule,
  ServerProfileSummary,
  UpstreamProxyMode,
  UpstreamRouteRule,
} from '../../types/host.ts'
import { suggestedPinningDomains } from '../../utils/captureHelpers.ts'
import { formatHostError, parseHostError } from '../../utils/hostError.ts'
import { useNotificationsStore } from '../../stores/notifications.ts'
import type { SmSelectOption } from '../../utils/selectMenu.ts'
import { formatShortcut } from '../../utils/shortcut.ts'

const { t } = useI18n()
const workbench = useWorkbenchStore()
const workspace = useWorkspaceStore()
const capture = useCaptureStore()
const storage = useStorageStore()
const mockProjects = useMockProjectsStore()
const notifications = useNotificationsStore()
const requests = useRequestsStore()
const bank = useBankStore()
const sync = useSyncStore()
const updater = useUpdaterStore()

const platformInfo = ref<PlatformInfo | null>(null)
const keyringStatus = ref<KeyringStatus | null>(null)
const keyringMigrating = ref(false)
const keyringNotice = ref('')
const minimizeToTray = ref(true)
const settingsBodyRef = ref<HTMLElement | null>(null)
const statusMessage = ref('')
const errorMessage = ref('')

watch(errorMessage, (msg) => {
  if (msg) notifications.notify({ level: 'error', source: 'system', title: msg })
})
watch(statusMessage, (msg) => {
  if (msg) notifications.notify({ level: 'success', source: 'system', title: msg })
})

// Capture settings local editable draft
const captureDraft = ref<CaptureSettings>({ ...capture.settings })
const captureDraftDirty = ref(false)
const whitelistInput = ref('')
const blacklistInput = ref('')
const bypassInput = ref('')
const upstreamBypassInput = ref('')
const pacWhitelistInput = ref('')
const pacExtractInput = ref('')
const pacExtractBusy = ref(false)
const pacExtractedCandidates = ref<DetectedLocalProxyCandidate[]>([])
const detectedUpstream = ref<string | null>(null)
const upstreamProbeWarning = ref('')
const upstreamProbeBusy = ref(false)
const localProxyScanBusy = ref(false)
const mihomoDomainsInput = ref('')
const mihomoProcessesInput = ref('')
const mihomoPortsInput = ref('443, 8443')
const mihomoReturnPort = ref(17891)
const mihomoBlockQuic = ref(true)
const mihomoGeneratedYaml = ref('')
const mihomoGeneratedReturnUrl = ref('')
const mihomoBusy = ref(false)
const mihomoControllerBusy = ref(false)
const mihomoControllerHint = ref('')

// OS Keychain Credentials State (NEVER caches or echoes secret values)
const secretScope = ref('server-sync')
const newSecretKey = ref('')
const newSecretValue = ref('')
const secretBusy = ref(false)

interface QuickScopeChip {
  scope: string
  label: string
  tag?: 'local' | 'server'
}

// Storage Location state
const storageTargetPath = ref('')
const storageMigrate = ref(true)

// Cloud Accounts & PKCE Auth state (NEVER retain plaintext password or token after submit)
type CloudAuthMethod = 'pkce' | 'password' | 'token'
const cloudAuthMethod = ref<CloudAuthMethod>('pkce')
const cloudServerUrl = ref('')
const cloudProfileName = ref('')
const cloudAllowInsecureHttp = ref(false)
const cloudUsername = ref('')
const cloudPassword = ref('')
const cloudToken = ref('')
const cloudProjectCode = ref('')
const cloudBusy = ref(false)
const cloudPasswordChangeRequired = ref(false)
const cloudPkceSession = ref<PkceStartResult | null>(null)
let pkcePollTimer: ReturnType<typeof setInterval> | null = null
let pkcePollInFlight = false

const isSmpTokenInput = computed<boolean>(() => cloudToken.value.trim().startsWith('smp_'))

const navTabs = computed<Array<{ id: SettingsModalTab; label: string }>>(() => [
  { id: 'general', label: t('settings.tabGeneral') },
  { id: 'cloud', label: t('settings.tabCloud') },
  { id: 'capture', label: t('settings.tabCapture') },
  { id: 'keychain', label: t('settings.tabKeychain') },
  { id: 'shortcuts', label: t('settings.tabShortcuts') },
])

const upstreamOptions = computed<SmSelectOption[]>(() => [
  { value: 'auto_follow_original', label: t('capture.settings.upstreamAutoFollow') },
  { value: 'direct', label: t('capture.settings.upstreamDirect') },
  { value: 'manual', label: t('capture.settings.upstreamManual') },
])

const decryptModeOptions = computed<SmSelectOption[]>(() => [
  { value: 'all', label: t('capture.settings.decryptAll') },
  { value: 'whitelist', label: t('capture.settings.decryptWhitelist') },
  { value: 'http_only', label: t('capture.settings.decryptHttpOnly') },
])

const throttleProfileOptions = computed<SmSelectOption[]>(() => [
  { value: 'off', label: t('capture.toolbar.throttleOff') },
  { value: 'fast4g', label: t('capture.toolbar.throttleFast4g') },
  { value: 'regular3g', label: t('capture.toolbar.throttleRegular3g') },
  { value: 'slow3g', label: t('capture.toolbar.throttleSlow3g') },
  { value: 'high_latency', label: t('capture.toolbar.throttleHighLatency') },
  { value: 'custom', label: t('capture.toolbar.throttleCustom') },
])

const bpScopeOptions = computed<SmSelectOption[]>(() => [
  { value: 'all', label: t('capture.settings.bpScopeAll') },
  { value: 'rules_only', label: t('capture.settings.bpScopeRulesOnly') },
])

const bpBodyOptions: SmSelectOption[] = [
  { value: String(1024 * 1024), label: '1 MB' },
  { value: String(2 * 1024 * 1024), label: '2 MB' },
  { value: String(4 * 1024 * 1024), label: '4 MB' },
  { value: String(8 * 1024 * 1024), label: '8 MB' },
  { value: String(16 * 1024 * 1024), label: '16 MB' },
]

const memoryWindowOptions: SmSelectOption[] = [
  { value: '500', label: '500' },
  { value: '2000', label: '2,000' },
  { value: '5000', label: '5,000' },
  { value: '10000', label: '10,000' },
  { value: '20000', label: '20,000' },
]

const sqliteMaxOptions: SmSelectOption[] = [
  { value: '5000', label: '5,000' },
  { value: '10000', label: '10,000' },
  { value: '50000', label: '50,000' },
  { value: '100000', label: '100,000' },
  { value: '200000', label: '200,000' },
]

const previewLimitOptions: SmSelectOption[] = [
  { value: String(512 * 1024), label: '512 KB' },
  { value: String(1024 * 1024), label: '1 MB' },
  { value: String(2 * 1024 * 1024), label: '2 MB' },
  { value: String(4 * 1024 * 1024), label: '4 MB' },
  { value: String(8 * 1024 * 1024), label: '8 MB' },
  { value: String(16 * 1024 * 1024), label: '16 MB' },
]

const quickScopes = computed<QuickScopeChip[]>(() => {
  const chips: QuickScopeChip[] = []
  for (const env of workspace.activeEnvironments) {
    chips.push({
      scope: `env/${env.slug}`,
      label: `env/${env.slug}`,
      tag: env.scope,
    })
  }
  const datasources = workspace.draftProject?.bank.datasources ?? []
  for (const ds of datasources) {
    chips.push({
      scope: `bank/${ds.key}`,
      label: `bank/${ds.key}`,
      tag: ds.scope,
    })
  }
  chips.push({ scope: 'capture/upstream-proxy', label: 'capture/upstream-proxy' })
  chips.push({ scope: 'capture/mihomo-controller', label: 'capture/mihomo-controller' })
  chips.push({ scope: 'server-sync', label: 'server-sync' })
  return chips
})

const currentScopeKeys = computed<string[]>(() => {
  const normalized = secretScope.value.trim()
  if (!normalized) return []
  return workspace.secretKeyCache[normalized] ?? []
})

const shortcuts = computed(() => [
  { label: t('settings.shortcutSave'), keys: formatShortcut('S') },
  { label: t('settings.shortcutSend'), keys: formatShortcut('Enter') },
  { label: t('settings.shortcutCommandPalette'), keys: formatShortcut('K') },
  { label: t('settings.shortcutNewRequest'), keys: formatShortcut('N') },
  { label: t('settings.shortcutToggleSidebar'), keys: formatShortcut('\\') },
  { label: t('settings.shortcutSettings'), keys: formatShortcut(',') },
  { label: t('settings.shortcutCloseTab'), keys: formatShortcut('W') },
  { label: t('settings.shortcutTrafficDrawer'), keys: formatShortcut('J') },
  { label: t('settings.shortcutCaptureOpen'), keys: formatShortcut('Shift+C') },
  { label: t('settings.shortcutCaptureToggleProxy'), keys: formatShortcut('Shift+P') },
  { label: t('settings.shortcutCaptureToggleSysProxy'), keys: formatShortcut('Shift+Y') },
  { label: t('settings.shortcutCaptureToggleBreakpoints'), keys: formatShortcut('Shift+B') },
])

function wipeCloudSecrets(): void {
  cloudPassword.value = ''
  cloudToken.value = ''
}

function clearPkcePollTimer(): void {
  if (pkcePollTimer !== null) {
    clearInterval(pkcePollTimer)
    pkcePollTimer = null
  }
  pkcePollInFlight = false
}

async function cancelAndClearPkceSession(notifyCancelled = false): Promise<void> {
  const session = cloudPkceSession.value
  clearPkcePollTimer()
  cloudPkceSession.value = null
  if (!session) return
  try {
    await hostClient.serverAuthCancelPkce(session.session_id)
    if (notifyCancelled) {
      statusMessage.value = t('settings.cloudPkceCancelledMsg')
    }
  } catch (err: unknown) {
    if (notifyCancelled) {
      errorMessage.value = formatHostError(err, workbench.locale)
    }
  }
}

function closeModal(): void {
  newSecretValue.value = ''
  wipeCloudSecrets()
  void cancelAndClearPkceSession(false)
  cloudPasswordChangeRequired.value = false
  workbench.setSettingsModalOpen(false)
}

function syncCaptureDraft(): void {
  captureDraft.value = {
    ...capture.settings,
    decrypt_whitelist: [...capture.settings.decrypt_whitelist],
    decrypt_blacklist: [...capture.settings.decrypt_blacklist],
    bypass_domains: [...capture.settings.bypass_domains],
    always_bypass_upstream_for_local: capture.settings.always_bypass_upstream_for_local ?? true,
    upstream_bypass_domains: [...(capture.settings.upstream_bypass_domains ?? [])],
    strip_alt_svc_header: capture.settings.strip_alt_svc_header ?? true,
    capture_raw_tcp_preview: capture.settings.capture_raw_tcp_preview ?? false,
    pac_whitelist_domains: [...(capture.settings.pac_whitelist_domains ?? [])],
    takeover_system_socks_proxy: capture.settings.takeover_system_socks_proxy ?? false,
    upstream_routing_rules: (capture.settings.upstream_routing_rules ?? []).map((r) => ({
      ...r,
      domains: [...r.domains],
    })),
    reverse_proxy_rules: (capture.settings.reverse_proxy_rules ?? []).map((r) => ({ ...r })),
    mihomo_controller_enabled: capture.settings.mihomo_controller_enabled ?? false,
    mihomo_controller_url: capture.settings.mihomo_controller_url ?? null,
    mihomo_switch_group: capture.settings.mihomo_switch_group ?? 'MengDeck-Switch',
    mihomo_capture_proxy_name: capture.settings.mihomo_capture_proxy_name ?? 'MengDeck-Capture',
    mihomo_fallback_proxy_name: capture.settings.mihomo_fallback_proxy_name ?? 'DIRECT',
    hidden_hosts: [...(capture.settings.hidden_hosts ?? [])],
    hidden_apps: [...(capture.settings.hidden_apps ?? [])],
    pinned_bookmarks: [...(capture.settings.pinned_bookmarks ?? [])],
  }
  captureDraftDirty.value = false
  detectedUpstream.value = capture.status.active_upstream_proxy
  upstreamProbeWarning.value =
    capture.status.active_upstream_proxy && capture.status.upstream_proxy_error
      ? t('capture.settings.upstreamUnreachableWarn', {
          proxy: capture.status.active_upstream_proxy,
          error: capture.status.upstream_proxy_error,
        })
      : ''
}

async function loadPlatformAndSecrets(): Promise<void> {
  statusMessage.value = ''
  errorMessage.value = ''
  cloudPasswordChangeRequired.value = false
  syncCaptureDraft()
  void updater.loadVersionInfo()
  try {
    platformInfo.value = await hostClient.getPlatformInfo()
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  }

  try {
    keyringStatus.value = await hostClient.keyringGetStatus()
  } catch {
    keyringStatus.value = null
  }

  await Promise.all([
    storage.refreshStorageStatus(),
    storage.refreshServerProfiles(),
  ])
  if (!storageTargetPath.value && storage.root) {
    storageTargetPath.value = storage.root
  }

  if (workspace.activeEnvSlug) {
    secretScope.value = `env/${workspace.activeEnvSlug}`
  } else if (quickScopes.value.length > 0) {
    secretScope.value = quickScopes.value[0].scope
  } else {
    secretScope.value = 'server-sync'
  }
  await refreshCurrentScope(true)
}

async function refreshCurrentScope(preserveExistingError = false): Promise<void> {
  const scope = secretScope.value.trim()
  if (!scope) return
  workspace.clearError()
  if (!preserveExistingError) {
    errorMessage.value = ''
  }
  secretBusy.value = true
  try {
    await workspace.refreshSecretKeys(scope)
    if (workspace.lastError) {
      errorMessage.value = formatHostError(workspace.lastError, workbench.locale)
    }
  } finally {
    secretBusy.value = false
  }
}

async function selectQuickScope(scope: string): Promise<void> {
  secretScope.value = scope
  await refreshCurrentScope()
}

async function handleSetTheme(nextTheme: WorkbenchTheme): Promise<void> {
  await workbench.setTheme(nextTheme)
}

function handleSetLocale(nextLocale: WorkbenchLocale): void {
  workbench.setLocale(nextLocale)
  setI18nLocale(nextLocale)
}

async function handleCloseBehaviorChange(minimize: boolean): Promise<void> {
  minimizeToTray.value = minimize
  statusMessage.value = ''
  errorMessage.value = ''
  try {
    await hostClient.setCloseBehavior(minimize)
    statusMessage.value = t('settings.closeBehaviorSaved')
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  }
}

async function handleOpenLogsDir(): Promise<void> {
  statusMessage.value = ''
  errorMessage.value = ''
  try {
    await hostClient.openLogsDir()
    statusMessage.value = t('settings.logsDirOpened')
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  }
}

async function handleBrowseStoragePath(): Promise<void> {
  errorMessage.value = ''
  try {
    const picked = await hostClient.pickFolder()
    if (picked) {
      storageTargetPath.value = picked
    }
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  }
}

async function handleApplyStorageChange(): Promise<void> {
  const target = storageTargetPath.value.trim()
  if (!target) {
    errorMessage.value = t('settings.storageInvalidPathErr')
    return
  }
  const confirmed = await workbench.requestConfirm({
    title: t('settings.storageConfirmTitle'),
    message: storageMigrate.value
      ? t('settings.storageConfirmMigrateMsg', { path: target })
      : t('settings.storageConfirmSwitchMsg', { path: target }),
    tone: 'warning',
  })
  if (!confirmed) return

  statusMessage.value = ''
  errorMessage.value = ''
  const next = await storage.changeRoot(target, storageMigrate.value)
  if (!next) {
    if (storage.lastError) {
      errorMessage.value = formatHostError(storage.lastError, workbench.locale)
    }
    return
  }
  storageTargetPath.value = next.root
  statusMessage.value = t('settings.storageChangedMsg', { path: next.root })
  sync.resetForStorageRootChange()
  storage.setActivePersonalEnvSlug(null)
  await Promise.all([
    mockProjects.refreshAll(),
    storage.refreshPersonalEnvs(),
    requests.refreshPersonalRequests(),
    bank.refreshPersonalSets(),
    bank.refreshPersonalDatasources(),
  ])
}

async function handleMigrateKeyringToOs(): Promise<void> {
  if (keyringMigrating.value) return
  keyringMigrating.value = true
  keyringNotice.value = ''
  errorMessage.value = ''
  try {
    const report = await hostClient.keyringMigrateFallbackToOs()
    if (report.remaining_fallback_count === 0) {
      keyringNotice.value = t('settings.keyringMigrateSuccess', { n: report.migrated_count })
    } else {
      keyringNotice.value = t('settings.keyringMigratePartial', {
        migrated: report.migrated_count,
        remaining: report.remaining_fallback_count,
        warnings: report.warnings.join('; '),
      })
    }
    keyringStatus.value = await hostClient.keyringGetStatus()
    platformInfo.value = await hostClient.getPlatformInfo()
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    keyringMigrating.value = false
  }
}

async function refreshCloudStateAfterAuth(): Promise<void> {
  await Promise.all([
    storage.refreshServerProfiles(),
    mockProjects.refreshCloudProjects(true),
    storage.refreshPersonalEnvs(),
  ])
}

async function handleSwitchServerProfile(profile: ServerProfileSummary): Promise<void> {
  if (cloudBusy.value || profile.is_active) return
  cloudBusy.value = true
  statusMessage.value = ''
  errorMessage.value = ''
  try {
    const active = await hostClient.serverProfileActivate(profile.id)
    await refreshCloudStateAfterAuth()
    statusMessage.value = t('settings.cloudSwitchedMsg', {
      name: active.display_name || active.username || active.name || active.server_url,
    })
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    cloudBusy.value = false
  }
}

async function handleLogoutServerProfile(profile: ServerProfileSummary): Promise<void> {
  if (cloudBusy.value) return
  const displayName = profile.display_name || profile.username || profile.name || profile.server_url
  const confirmed = await workbench.requestConfirm({
    title: t('settings.cloudConfirmLogoutTitle'),
    message: t('settings.cloudConfirmLogoutMsg', {
      name: displayName,
      url: profile.server_url,
    }),
    tone: 'danger',
  })
  if (!confirmed) return

  cloudBusy.value = true
  statusMessage.value = ''
  errorMessage.value = ''
  try {
    await hostClient.serverProfileLogout(profile.id)
    await refreshCloudStateAfterAuth()
    statusMessage.value = t('settings.cloudLoggedOutMsg', { name: displayName })
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    cloudBusy.value = false
  }
}

function openAuthorizeUrl(url: string): void {
  void openExternalUrl(url).catch((err: unknown) => {
    errorMessage.value = formatHostError(err, workbench.locale)
  })
}

async function handleCopyAuthorizeUrl(url: string): Promise<void> {
  statusMessage.value = ''
  errorMessage.value = ''
  try {
    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      errorMessage.value = t('settings.cloudPkceCopyFailedErr')
      return
    }
    await navigator.clipboard.writeText(url)
    statusMessage.value = t('settings.cloudPkceCopiedMsg')
  } catch {
    errorMessage.value = t('settings.cloudPkceCopyFailedErr')
  }
}

async function pollPkceStatusOnce(sessionId: string): Promise<void> {
  if (pkcePollInFlight) return
  pkcePollInFlight = true
  try {
    const status = await hostClient.serverAuthPkceStatus(sessionId)
    if (!status || cloudPkceSession.value?.session_id !== sessionId) return
    if (status.status === 'pending') return

    clearPkcePollTimer()
    cloudPkceSession.value = null
    if (status.status === 'completed') {
      await refreshCloudStateAfterAuth()
      statusMessage.value = t('settings.cloudPkceSuccessMsg', {
        name:
          status.profile.display_name ||
          status.profile.username ||
          status.profile.name ||
          status.profile.server_url,
      })
    } else if (status.status === 'cancelled') {
      statusMessage.value = t('settings.cloudPkceCancelledMsg')
    } else if (status.status === 'timed_out') {
      errorMessage.value = t('settings.cloudPkceTimedOutErr')
    } else if (status.status === 'failed') {
      errorMessage.value = formatHostError(status.error, workbench.locale)
    }
  } catch (err: unknown) {
    clearPkcePollTimer()
    cloudPkceSession.value = null
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    pkcePollInFlight = false
  }
}

async function handleStartPkceLogin(): Promise<void> {
  const url = cloudServerUrl.value.trim()
  if (!url) {
    errorMessage.value = t('settings.cloudMissingServerUrlErr')
    return
  }
  if (cloudBusy.value) return
  clearPkcePollTimer()
  cloudBusy.value = true
  statusMessage.value = ''
  errorMessage.value = ''
  cloudPasswordChangeRequired.value = false
  try {
    const started = await hostClient.serverAuthStartPkce({
      server_url: url,
      profile_name: cloudProfileName.value.trim() || null,
      allow_insecure_http: cloudAllowInsecureHttp.value,
      locale: workbench.locale,
    })
    cloudPkceSession.value = started
    openAuthorizeUrl(started.authorize_url)
    pkcePollTimer = setInterval(() => {
      void pollPkceStatusOnce(started.session_id)
    }, 1500)
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    cloudBusy.value = false
  }
}

async function handleCancelPkceLogin(): Promise<void> {
  await cancelAndClearPkceSession(true)
}

async function handlePasswordLogin(): Promise<void> {
  const url = cloudServerUrl.value.trim()
  const username = cloudUsername.value.trim()
  const password = cloudPassword.value
  if (!url) {
    errorMessage.value = t('settings.cloudMissingServerUrlErr')
    wipeCloudSecrets()
    return
  }
  if (!username || !password) {
    errorMessage.value = t('settings.cloudMissingCredsErr')
    wipeCloudSecrets()
    return
  }
  if (cloudBusy.value) return

  cloudBusy.value = true
  statusMessage.value = ''
  errorMessage.value = ''
  cloudPasswordChangeRequired.value = false
  try {
    const profile = await hostClient.serverAuthLoginPassword({
      server_url: url,
      username,
      password,
      profile_name: cloudProfileName.value.trim() || null,
      allow_insecure_http: cloudAllowInsecureHttp.value,
    })
    await refreshCloudStateAfterAuth()
    statusMessage.value = t('settings.cloudLoginSuccessMsg', {
      name: profile.display_name || profile.username || profile.name || profile.server_url,
    })
  } catch (err: unknown) {
    const parsed = parseHostError(err)
    if (parsed.code === 'auth.password_change_required') {
      cloudPasswordChangeRequired.value = true
    }
    errorMessage.value = formatHostError(parsed, workbench.locale)
  } finally {
    // Strictly clear plaintext password immediately on submit settlement.
    wipeCloudSecrets()
    cloudBusy.value = false
  }
}

async function handleTokenLogin(): Promise<void> {
  const url = cloudServerUrl.value.trim()
  const token = cloudToken.value.trim()
  const projectCode = cloudProjectCode.value.trim()
  if (!url) {
    errorMessage.value = t('settings.cloudMissingServerUrlErr')
    wipeCloudSecrets()
    return
  }
  if (!token) {
    errorMessage.value = t('settings.cloudMissingTokenErr')
    wipeCloudSecrets()
    return
  }
  if (token.startsWith('smp_') && !projectCode) {
    errorMessage.value = t('settings.cloudMissingProjectCodeErr')
    wipeCloudSecrets()
    return
  }
  if (cloudBusy.value) return

  cloudBusy.value = true
  statusMessage.value = ''
  errorMessage.value = ''
  cloudPasswordChangeRequired.value = false
  try {
    const profile = await hostClient.serverAuthLoginToken({
      server_url: url,
      token,
      profile_name: cloudProfileName.value.trim() || null,
      project_code: projectCode || null,
      allow_insecure_http: cloudAllowInsecureHttp.value,
    })
    await refreshCloudStateAfterAuth()
    statusMessage.value = t('settings.cloudLoginSuccessMsg', {
      name: profile.display_name || profile.username || profile.name || profile.server_url,
    })
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    // Strictly clear plaintext token immediately on submit settlement.
    wipeCloudSecrets()
    cloudBusy.value = false
  }
}

function clampInt(val: unknown, min: number, max: number, fallback: number): number {
  const n = Math.round(Number(val))
  if (!Number.isFinite(n)) return fallback
  return Math.min(max, Math.max(min, n))
}

async function handleSaveCaptureSettings(): Promise<void> {
  statusMessage.value = ''
  errorMessage.value = ''
  const port = Number(captureDraft.value.port)
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    errorMessage.value = t('capture.toast.invalidPort')
    return
  }
  const sanitized: CaptureSettings = {
    ...captureDraft.value,
    port,
    breakpoint_timeout_secs: clampInt(captureDraft.value.breakpoint_timeout_secs, 15, 600, 120),
    breakpoint_max_body_bytes: clampInt(captureDraft.value.breakpoint_max_body_bytes, 64 * 1024, 16 * 1024 * 1024, 4 * 1024 * 1024),
    memory_window_limit: clampInt(captureDraft.value.memory_window_limit, 100, 20000, 2000),
    sqlite_max_entries: clampInt(captureDraft.value.sqlite_max_entries, 500, 200000, 10000),
    body_preview_max_bytes: clampInt(captureDraft.value.body_preview_max_bytes, 64 * 1024, 16 * 1024 * 1024, 2 * 1024 * 1024),
    throttle_latency_ms: clampInt(captureDraft.value.throttle_latency_ms, 0, 10000, 0),
    throttle_download_kbps: clampInt(captureDraft.value.throttle_download_kbps, 0, 100000, 0),
    throttle_upload_kbps: clampInt(captureDraft.value.throttle_upload_kbps, 0, 100000, 0),
    pac_whitelist_domains: [...(captureDraft.value.pac_whitelist_domains ?? [])]
      .map((d) => d.trim())
      .filter(Boolean),
    takeover_system_socks_proxy: Boolean(captureDraft.value.takeover_system_socks_proxy),
    upstream_routing_rules: (captureDraft.value.upstream_routing_rules ?? []).map((r) => ({
      ...r,
      name: r.name.trim(),
      domains: r.domains.map((d) => d.trim()).filter(Boolean),
      proxy_url: r.proxy_url?.trim() || null,
    })),
    reverse_proxy_rules: (captureDraft.value.reverse_proxy_rules ?? []).map((r) => ({
      ...r,
      name: r.name.trim(),
      listen_host: r.listen_host.trim() || '127.0.0.1',
      listen_port: Math.round(Number(r.listen_port)),
      target_base_url: r.target_base_url.trim(),
      listen_tls: Boolean(r.listen_tls),
      tls_host: r.tls_host?.trim() || null,
    })),
    mihomo_controller_enabled: Boolean(captureDraft.value.mihomo_controller_enabled),
    mihomo_controller_url: captureDraft.value.mihomo_controller_url?.trim() || null,
    mihomo_switch_group: captureDraft.value.mihomo_switch_group?.trim() || 'MengDeck-Switch',
    mihomo_capture_proxy_name:
      captureDraft.value.mihomo_capture_proxy_name?.trim() || 'MengDeck-Capture',
    mihomo_fallback_proxy_name:
      captureDraft.value.mihomo_fallback_proxy_name?.trim() || 'DIRECT',
  }
  const ok = await capture.updateSettings(sanitized)
  if (!ok && capture.lastError) {
    errorMessage.value = formatHostError(capture.lastError, workbench.locale)
    return
  }
  syncCaptureDraft()
  statusMessage.value = t('capture.toast.settingsSaved')
  if (sanitized.upstream_proxy_mode === 'manual' && sanitized.manual_upstream_proxy?.trim()) {
    const manualUrl = sanitized.manual_upstream_proxy.trim()
    try {
      const probe = await capture.probeUpstreamProxy(manualUrl)
      if (!probe.reachable) {
        upstreamProbeWarning.value = t('capture.settings.upstreamUnreachableWarn', {
          proxy: probe.proxy_url ?? manualUrl,
          error: probe.error ?? 'Connection refused',
        })
      }
    } catch {
      // Non-blocking warning probe after save.
    }
  }
}

async function handleTestUpstream(): Promise<void> {
  const target =
    captureDraft.value.upstream_proxy_mode === 'manual'
      ? (captureDraft.value.manual_upstream_proxy?.trim() ?? '')
      : (detectedUpstream.value?.trim() ?? '')
  if (!target || upstreamProbeBusy.value) return
  statusMessage.value = ''
  errorMessage.value = ''
  upstreamProbeWarning.value = ''
  upstreamProbeBusy.value = true
  try {
    const probe = await capture.probeUpstreamProxy(target)
    const label = probe.proxy_url ?? target
    if (probe.reachable) {
      statusMessage.value = t('capture.settings.upstreamReachableOk', { proxy: label })
    } else {
      upstreamProbeWarning.value = t('capture.settings.upstreamUnreachableWarn', {
        proxy: label,
        error: probe.error ?? 'Connection refused',
      })
    }
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    upstreamProbeBusy.value = false
  }
}

async function handleDetectUpstream(): Promise<void> {
  statusMessage.value = ''
  errorMessage.value = ''
  upstreamProbeWarning.value = ''
  capture.clearError()
  const found = await capture.detectUpstreamProxy()
  if (capture.lastError) {
    errorMessage.value = formatHostError(capture.lastError, workbench.locale)
    return
  }
  detectedUpstream.value = found
  if (!found) {
    statusMessage.value = t('capture.sysProxy.noUpstreamDetected')
    return
  }
  try {
    const probe = await capture.probeUpstreamProxy(found)
    if (probe.reachable) {
      statusMessage.value = t('capture.sysProxy.detectedUpstream', { proxy: found })
    } else {
      upstreamProbeWarning.value = t('capture.settings.upstreamUnreachableWarn', {
        proxy: found,
        error: probe.error ?? 'Connection refused',
      })
    }
  } catch {
    statusMessage.value = t('capture.sysProxy.detectedUpstream', { proxy: found })
  }
}

async function handleScanLocalProxies(): Promise<void> {
  if (localProxyScanBusy.value) return
  statusMessage.value = ''
  errorMessage.value = ''
  localProxyScanBusy.value = true
  try {
    const found = await capture.detectTunUpstreamProxies()
    if (found.length === 0) {
      statusMessage.value = t('capture.settings.tunCandidatesEmpty')
    }
  } finally {
    localProxyScanBusy.value = false
  }
}

async function handleApplyTunCandidate(proxyUrl: string): Promise<void> {
  captureDraft.value.upstream_proxy_mode = 'manual'
  captureDraft.value.manual_upstream_proxy = proxyUrl
  captureDraftDirty.value = true
  await handleSaveCaptureSettings()
}

const dynamicPacUrl = computed(() => {
  const port = capture.status.running ? capture.status.port : captureDraft.value.port
  return `http://127.0.0.1:${port}/proxy.pac`
})

async function handleCopyPacUrl(): Promise<void> {
  try {
    await navigator.clipboard.writeText(dynamicPacUrl.value)
    statusMessage.value = t('capture.settings.pacUrlCopied')
  } catch {
    errorMessage.value = t('capture.settings.pacUrlCopyFailed')
  }
}

function addReverseProxyRule(): void {
  const current = captureDraft.value.reverse_proxy_rules ?? []
  const usedPorts = new Set([captureDraft.value.port, ...current.map((r) => r.listen_port)])
  let candidatePort = 18080
  while (usedPorts.has(candidatePort) && candidatePort < 65535) {
    candidatePort += 1
  }
  const id = globalThis.crypto?.randomUUID?.() ?? `rp-${Date.now()}-${current.length}`
  const nextRule: ReverseProxyRule = {
    id,
    name: `Proxy ${current.length + 1}`,
    enabled: false,
    listen_host: '127.0.0.1',
    listen_port: candidatePort,
    target_base_url: 'http://127.0.0.1:8080',
    listen_tls: false,
    tls_host: null,
  }
  captureDraft.value.reverse_proxy_rules = [...current, nextRule]
}

function addUpstreamRouteRule(): void {
  const current = captureDraft.value.upstream_routing_rules ?? []
  const id = globalThis.crypto?.randomUUID?.() ?? `ur-${Date.now()}-${current.length}`
  const nextRule: UpstreamRouteRule = {
    id,
    name: `Route ${current.length + 1}`,
    enabled: true,
    domains: [],
    proxy_url: null,
  }
  captureDraft.value.upstream_routing_rules = [...current, nextRule]
}

function removeUpstreamRouteRule(id: string): void {
  captureDraft.value.upstream_routing_rules = (
    captureDraft.value.upstream_routing_rules ?? []
  ).filter((r) => r.id !== id)
}

function updateUpstreamRouteDomains(rule: UpstreamRouteRule, raw: string): void {
  rule.domains = splitCsvOrLines(raw)
}

async function handleExtractPacCandidates(overrideSource?: string): Promise<void> {
  if (pacExtractBusy.value) return
  const source = (overrideSource ?? pacExtractInput.value).trim()
  if (!source) return
  statusMessage.value = ''
  errorMessage.value = ''
  pacExtractBusy.value = true
  try {
    const found = await capture.extractPacCandidates(source)
    pacExtractedCandidates.value = found
    if (capture.lastError) {
      errorMessage.value = formatHostError(capture.lastError, workbench.locale)
    } else if (found.length === 0) {
      statusMessage.value = t('capture.settings.pacExtractEmpty')
    } else {
      statusMessage.value = t('capture.settings.pacExtractFound', { count: found.length })
    }
  } finally {
    pacExtractBusy.value = false
  }
}

function removeReverseProxyRule(id: string): void {
  captureDraft.value.reverse_proxy_rules = (captureDraft.value.reverse_proxy_rules ?? []).filter(
    (r) => r.id !== id,
  )
}

function isReverseProxyActive(port: number): boolean {
  return (capture.status.active_reverse_proxy_ports ?? []).includes(port)
}

function reverseProxyError(id: string): string | undefined {
  return capture.status.reverse_proxy_errors?.[id]
}

function splitCsvOrLines(raw: string): string[] {
  return raw
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

async function handleGenerateMihomoYaml(): Promise<void> {
  if (mihomoBusy.value) return
  statusMessage.value = ''
  errorMessage.value = ''
  const domains = splitCsvOrLines(mihomoDomainsInput.value)
  const processNames = splitCsvOrLines(mihomoProcessesInput.value)
  const ports = splitCsvOrLines(mihomoPortsInput.value)
    .map((s) => Math.round(Number(s)))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535)
  mihomoBusy.value = true
  try {
    const res = await capture.generateMihomoMergeYaml({
      domains,
      process_names: processNames,
      ports: ports.length > 0 ? ports : [443, 8443],
      return_listener_port: clampInt(mihomoReturnPort.value, 1024, 65535, 17891),
      fallback_proxy_name: captureDraft.value.mihomo_fallback_proxy_name?.trim() || 'DIRECT',
      switch_group_name: captureDraft.value.mihomo_switch_group?.trim() || 'MengDeck-Switch',
      block_quic_udp_443: mihomoBlockQuic.value,
    })
    if (!res) {
      if (capture.lastError) {
        errorMessage.value = formatHostError(capture.lastError, workbench.locale)
      }
      return
    }
    mihomoGeneratedYaml.value = res.yaml
    mihomoGeneratedReturnUrl.value = res.return_upstream_url
    statusMessage.value = t('capture.settings.mihomoGeneratedToast')
  } finally {
    mihomoBusy.value = false
  }
}

async function handleCopyMihomoYaml(): Promise<void> {
  if (!mihomoGeneratedYaml.value) return
  try {
    await navigator.clipboard.writeText(mihomoGeneratedYaml.value)
    statusMessage.value = t('capture.settings.mihomoYamlCopied')
  } catch {
    errorMessage.value = t('capture.settings.mihomoYamlCopyFailed')
  }
}

async function handleTestMihomoController(): Promise<void> {
  if (mihomoControllerBusy.value) return
  statusMessage.value = ''
  errorMessage.value = ''
  mihomoControllerHint.value = ''
  const url = captureDraft.value.mihomo_controller_url?.trim() ?? ''
  const group = captureDraft.value.mihomo_switch_group?.trim() || 'MengDeck-Switch'
  if (!url) {
    errorMessage.value = t('capture.settings.mihomoControllerUrlRequired')
    return
  }
  mihomoControllerBusy.value = true
  try {
    const res = await capture.testMihomoController(url, group)
    if (!res) {
      if (capture.lastError) {
        errorMessage.value = formatHostError(capture.lastError, workbench.locale)
      }
      return
    }
    if (res.error) {
      mihomoControllerHint.value = res.error
      errorMessage.value = res.error
      return
    }
    mihomoControllerHint.value = t('capture.settings.mihomoControllerOk', {
      group,
      current: res.current_proxy || '—',
    })
    statusMessage.value = mihomoControllerHint.value
  } finally {
    mihomoControllerBusy.value = false
  }
}

function addLocalDomain(
  kind: 'whitelist' | 'blacklist' | 'bypass' | 'upstreamBypass' | 'pacWhitelist',
): void {
  const inputRef =
    kind === 'whitelist'
      ? whitelistInput
      : kind === 'blacklist'
        ? blacklistInput
        : kind === 'upstreamBypass'
          ? upstreamBypassInput
          : kind === 'pacWhitelist'
            ? pacWhitelistInput
            : bypassInput
  const val = inputRef.value.trim()
  if (!val) return
  const key =
    kind === 'whitelist'
      ? 'decrypt_whitelist'
      : kind === 'blacklist'
        ? 'decrypt_blacklist'
        : kind === 'upstreamBypass'
          ? 'upstream_bypass_domains'
          : kind === 'pacWhitelist'
            ? 'pac_whitelist_domains'
            : 'bypass_domains'
  const list = captureDraft.value[key] ?? []
  if (!list.includes(val)) {
    captureDraft.value[key] = [...list, val]
  }
  inputRef.value = ''
}

function removeLocalDomain(
  kind: 'whitelist' | 'blacklist' | 'bypass' | 'upstreamBypass' | 'pacWhitelist',
  domain: string,
): void {
  const key =
    kind === 'whitelist'
      ? 'decrypt_whitelist'
      : kind === 'blacklist'
        ? 'decrypt_blacklist'
        : kind === 'upstreamBypass'
          ? 'upstream_bypass_domains'
          : kind === 'pacWhitelist'
            ? 'pac_whitelist_domains'
            : 'bypass_domains'
  captureDraft.value[key] = (captureDraft.value[key] ?? []).filter((d) => d !== domain)
}

function importPinningSuggestions(): void {
  const merged = new Set([...captureDraft.value.decrypt_blacklist, ...suggestedPinningDomains()])
  captureDraft.value.decrypt_blacklist = Array.from(merged)
}

async function handleSaveSecret(): Promise<void> {
  const scope = secretScope.value.trim()
  const key = newSecretKey.value.trim()
  const val = newSecretValue.value
  if (!scope || !key || !val || secretBusy.value) return

  statusMessage.value = ''
  errorMessage.value = ''
  secretBusy.value = true
  try {
    // `secretSet` returns true when stored in OS Keychain, false when written to fallback file.
    const storedInOs = await workspace.setSecretValue(scope, key, val)
    if (workspace.lastError) {
      errorMessage.value = formatHostError(workspace.lastError, workbench.locale)
      return
    }
    if (platformInfo.value) {
      platformInfo.value = { ...platformInfo.value, keyring_fallback_active: !storedInOs }
    }
    newSecretKey.value = ''
    statusMessage.value = storedInOs
      ? t('settings.secretSavedToast')
      : t('settings.keyringFallbackWriteWarn')
  } finally {
    newSecretValue.value = ''
    secretBusy.value = false
  }
}

async function handleDeleteSecret(key: string): Promise<void> {
  const scope = secretScope.value.trim()
  if (!scope || secretBusy.value) return
  statusMessage.value = ''
  errorMessage.value = ''
  secretBusy.value = true
  try {
    const ok = await workspace.deleteSecretValue(scope, key)
    if (!ok && workspace.lastError) {
      errorMessage.value = formatHostError(workspace.lastError, workbench.locale)
      return
    }
    statusMessage.value = t('settings.secretDeletedToast')
  } finally {
    secretBusy.value = false
  }
}

watch(
  () => captureDraft.value.upstream_proxy_mode,
  (mode) => {
    if (mode === 'direct') {
      upstreamProbeWarning.value = ''
    }
  },
)

watch(
  () => workbench.settingsModalOpen,
  (open) => {
    if (open) {
      void loadPlatformAndSecrets()
    } else {
      newSecretValue.value = ''
      wipeCloudSecrets()
      void cancelAndClearPkceSession(false)
      cloudPasswordChangeRequired.value = false
    }
  },
)

watch(
  () => workbench.settingsModalTab,
  (nextTab) => {
    if (nextTab !== 'cloud') {
      wipeCloudSecrets()
      void cancelAndClearPkceSession(false)
      cloudPasswordChangeRequired.value = false
    }
    if (settingsBodyRef.value) {
      settingsBodyRef.value.scrollTop = 0
    }
  },
)

watch(
  () => capture.settings,
  () => {
    if (workbench.settingsModalOpen && !captureDraftDirty.value) {
      syncCaptureDraft()
    }
  },
)

function handleKeyDown(event: KeyboardEvent): void {
  if (workbench.settingsModalOpen && !capture.hasOpenModal && event.key === 'Escape') {
    closeModal()
  }
}

onMounted(() => document.addEventListener('keydown', handleKeyDown))
onBeforeUnmount(() => {
  newSecretValue.value = ''
  wipeCloudSecrets()
  void cancelAndClearPkceSession(false)
  document.removeEventListener('keydown', handleKeyDown)
})
</script>

<template>
  <Teleport to="body">
    <Transition name="sm-modal">
      <div
        v-if="workbench.settingsModalOpen"
        class="sm-modal-backdrop"
        role="dialog"
        aria-modal="true"
        :aria-label="t('settings.title')"
        @mousedown.self="closeModal"
      >
        <div class="sm-modal-card settings-card">
          <div class="sm-modal-header">
            <h2 class="sm-modal-title">
              <Settings :size="16" class="title-icon" aria-hidden="true" />
              <span>{{ t('settings.title') }}</span>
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

          <div class="settings-shell">
            <nav class="settings-nav" role="tablist">
              <button
                v-for="tab in navTabs"
                :key="tab.id"
                type="button"
                role="tab"
                class="settings-nav-btn"
                :class="{ 'is-active': workbench.settingsModalTab === tab.id }"
                :aria-selected="workbench.settingsModalTab === tab.id"
                @click="workbench.setSettingsModalTab(tab.id)"
              >
                <Settings v-if="tab.id === 'general'" :size="14" aria-hidden="true" />
                <Cloud v-else-if="tab.id === 'cloud'" :size="14" aria-hidden="true" />
                <Radar v-else-if="tab.id === 'capture'" :size="14" aria-hidden="true" />
                <KeyRound v-else-if="tab.id === 'keychain'" :size="14" aria-hidden="true" />
                <Keyboard v-else :size="14" aria-hidden="true" />
                <span>{{ tab.label }}</span>
              </button>
            </nav>

            <div ref="settingsBodyRef" class="sm-modal-body settings-body sm-scroll">
              <!-- Tab 1: General -->
              <template v-if="workbench.settingsModalTab === 'general'">
                <section class="settings-section">
                  <div class="setting-row">
                    <div class="setting-label">{{ t('settings.theme') }}</div>
                    <div class="segmented">
                      <button
                        type="button"
                        class="seg-btn"
                        :class="{ 'is-active': workbench.theme === 'dark' }"
                        @click="handleSetTheme('dark')"
                      >
                        <Moon :size="13" aria-hidden="true" />
                        <span>{{ t('settings.themeDark') }}</span>
                      </button>
                      <button
                        type="button"
                        class="seg-btn"
                        :class="{ 'is-active': workbench.theme === 'light' }"
                        @click="handleSetTheme('light')"
                      >
                        <Sun :size="13" aria-hidden="true" />
                        <span>{{ t('settings.themeLight') }}</span>
                      </button>
                    </div>
                  </div>

                  <div class="setting-row">
                    <div class="setting-label">{{ t('settings.language') }}</div>
                    <div class="segmented">
                      <button
                        type="button"
                        class="seg-btn"
                        :class="{ 'is-active': workbench.locale === 'zh-CN' }"
                        @click="handleSetLocale('zh-CN')"
                      >
                        {{ t('settings.localeZh') }}
                      </button>
                      <button
                        type="button"
                        class="seg-btn"
                        :class="{ 'is-active': workbench.locale === 'en-US' }"
                        @click="handleSetLocale('en-US')"
                      >
                        {{ t('settings.localeEn') }}
                      </button>
                    </div>
                  </div>

                  <div class="setting-row">
                    <div class="setting-label">{{ t('settings.closeBehaviorTitle') }}</div>
                    <div class="segmented">
                      <button
                        type="button"
                        class="seg-btn"
                        :class="{ 'is-active': minimizeToTray }"
                        @click="handleCloseBehaviorChange(true)"
                      >
                        {{ t('settings.closeBehaviorMinimize') }}
                      </button>
                      <button
                        type="button"
                        class="seg-btn"
                        :class="{ 'is-active': !minimizeToTray }"
                        @click="handleCloseBehaviorChange(false)"
                      >
                        {{ t('settings.closeBehaviorQuit') }}
                      </button>
                    </div>
                  </div>
                </section>

                <section class="settings-section">
                  <div class="setting-row">
                    <div class="setting-label">{{ t('settings.platformOs') }}</div>
                    <div class="platform-right">
                      <span class="platform-pill sm-mono">
                        {{ platformInfo?.os ?? 'desktop' }}
                      </span>
                      <button type="button" class="sm-btn sm-btn--sm" @click="handleOpenLogsDir">
                        <FolderOpen :size="13" aria-hidden="true" />
                        <span>{{ t('settings.openLogsDir') }}</span>
                      </button>
                    </div>
                  </div>

                  <div
                    v-if="platformInfo"
                    class="sm-alert"
                    :class="platformInfo.keyring_fallback_active ? 'sm-alert--warning' : 'sm-alert--success'"
                  >
                    <ShieldAlert v-if="platformInfo.keyring_fallback_active" :size="15" class="alert-icon" aria-hidden="true" />
                    <ShieldCheck v-else :size="15" class="alert-icon" aria-hidden="true" />
                    <span>
                      {{
                        platformInfo.keyring_fallback_active
                          ? t('settings.keyringFallback')
                          : t('settings.keyringNative')
                      }}
                    </span>
                  </div>
                </section>

                <!-- Version & Auto-Update Section -->
                <section class="settings-section" data-testid="settings-updater-section">
                  <div class="section-header">
                    <h3 class="section-title">
                      <RefreshCw :size="14" class="title-icon" aria-hidden="true" />
                      <span>{{ t('about.updateSectionSettingsTitle') }}</span>
                    </h3>
                    <span class="platform-pill sm-mono">v{{ updater.currentVersion }}</span>
                  </div>

                  <div class="setting-row">
                    <div>
                      <div class="setting-label">{{ t('about.updateAutoCheckTitle') }}</div>
                      <p class="field-hint">{{ t('about.updateAutoCheckDesc') }}</p>
                    </div>
                    <input
                      type="checkbox"
                      class="sm-checkbox"
                      :checked="updater.autoCheckOnStartup"
                      data-testid="settings-updater-autocheck"
                      @change="updater.setAutoCheckOnStartup(($event.target as HTMLInputElement).checked)"
                    />
                  </div>

                  <div class="setting-row">
                    <span class="setting-label">
                      {{ t('about.lastCheckedLabel') }}:
                      <span class="sm-mono-num">
                        {{
                          updater.lastCheckedAt
                            ? new Date(updater.lastCheckedAt).toLocaleString(workbench.locale)
                            : t('about.neverChecked')
                        }}
                      </span>
                    </span>
                    <div class="platform-right">
                      <button
                        type="button"
                        class="sm-btn sm-btn--sm"
                        :disabled="updater.isBusy"
                        data-testid="settings-updater-check-btn"
                        @click="
                          async () => {
                            await updater.checkForUpdates({ silent: false, forceIgnoreSkipped: true })
                            if (updater.hasAvailableUpdate) {
                              workbench.setSettingsModalOpen(false)
                              workbench.setAboutModalOpen(true)
                            }
                          }
                        "
                      >
                        <RefreshCw :size="12" aria-hidden="true" />
                        <span>{{ t('about.updateCheckBtn') }}</span>
                      </button>
                      <button
                        type="button"
                        class="sm-btn sm-btn--ghost sm-btn--sm"
                        data-testid="settings-updater-releases-btn"
                        @click="updater.openReleasesPage()"
                      >
                        <ExternalLink :size="12" aria-hidden="true" />
                        <span>{{ t('about.updateOpenReleasesBtn') }}</span>
                      </button>
                    </div>
                  </div>
                </section>

                <!-- Storage Location Section -->
                <section class="settings-section" data-testid="settings-storage-section">
                  <div class="section-header">
                    <h3 class="section-title">
                      <HardDrive :size="14" class="title-icon" aria-hidden="true" />
                      <span>{{ t('settings.storageSectionTitle') }}</span>
                    </h3>
                    <span
                      v-if="storage.status?.used_fallback"
                      class="sm-pill-badge sm-pill-badge--warning"
                      data-testid="storage-fallback-badge"
                    >
                      {{ t('settings.storageFallbackBadge') }}
                    </span>
                  </div>

                  <div class="form-field">
                    <span class="field-label">{{ t('settings.storageCurrentPath') }}</span>
                    <code class="storage-current-path sm-mono" data-testid="storage-root-path">
                      {{ storage.root || '—' }}
                    </code>
                  </div>

                  <div
                    v-if="storage.status?.notice"
                    class="sm-alert sm-alert--warning"
                    role="alert"
                    data-testid="storage-fallback-notice"
                  >
                    <ShieldAlert :size="15" class="alert-icon" aria-hidden="true" />
                    <span>{{ formatHostError(storage.status.notice, workbench.locale) }}</span>
                  </div>

                  <div class="form-field">
                    <label class="field-label" for="sm-storage-target">
                      {{ t('settings.storageTargetLabel') }}
                    </label>
                    <div class="scope-input-row">
                      <input
                        id="sm-storage-target"
                        v-model="storageTargetPath"
                        type="text"
                        class="sm-input sm-mono scope-input"
                        :placeholder="t('settings.storageTargetPlaceholder')"
                        :disabled="storage.changing"
                        data-testid="storage-target-input"
                      />
                      <button
                        type="button"
                        class="sm-btn sm-btn--sm"
                        :disabled="storage.changing"
                        data-testid="storage-browse-btn"
                        @click="handleBrowseStoragePath"
                      >
                        <FolderOpen :size="13" aria-hidden="true" />
                        <span>{{ t('settings.storageBrowseBtn') }}</span>
                      </button>
                    </div>
                  </div>

                  <div class="setting-row">
                    <label class="sm-checkbox-label">
                      <input
                        v-model="storageMigrate"
                        type="checkbox"
                        class="sm-checkbox"
                        :disabled="storage.changing"
                        data-testid="storage-migrate-checkbox"
                      />
                      <span>{{ t('settings.storageMigrateCheckbox') }}</span>
                    </label>
                    <button
                      type="button"
                      class="sm-btn sm-btn--primary sm-btn--sm"
                      :disabled="storage.changing || !storageTargetPath.trim()"
                      data-testid="storage-apply-btn"
                      @click="handleApplyStorageChange"
                    >
                      <RefreshCw :size="12" aria-hidden="true" />
                      <span>
                        {{
                          storage.changing
                            ? t('settings.storageApplyingBtn')
                            : t('settings.storageApplyBtn')
                        }}
                      </span>
                    </button>
                  </div>
                </section>
              </template>

              <!-- Tab: Cloud Accounts -->
              <template v-else-if="workbench.settingsModalTab === 'cloud'">
                <section class="settings-section" data-testid="cloud-profiles-section">
                  <div class="section-header">
                    <h3 class="section-title">
                      <Cloud :size="14" class="title-icon" aria-hidden="true" />
                      <span>{{ t('settings.cloudProfilesTitle') }}</span>
                    </h3>
                    <button
                      type="button"
                      class="sm-btn sm-btn--ghost sm-btn--sm"
                      :disabled="storage.profilesLoading"
                      @click="storage.refreshServerProfiles()"
                    >
                      <RefreshCw :size="12" aria-hidden="true" />
                      <span>{{ t('workbench.refreshList') }}</span>
                    </button>
                  </div>

                  <div v-if="storage.serverProfiles.length === 0" class="secret-empty">
                    {{ t('settings.cloudProfilesEmpty') }}
                  </div>
                  <div v-else class="cloud-profile-list">
                    <div
                      v-for="profile in storage.serverProfiles"
                      :key="profile.id"
                      class="cloud-profile-row"
                      :class="{ 'is-active': profile.is_active }"
                      :data-testid="`cloud-profile-${profile.id}`"
                    >
                      <div class="cloud-profile-meta">
                        <div class="cloud-profile-name-row">
                          <strong>{{ profile.display_name || profile.username || profile.name }}</strong>
                          <span v-if="profile.is_active" class="sm-pill-badge sm-pill-badge--success">
                            {{ t('settings.cloudActiveBadge') }}
                          </span>
                          <span class="sm-pill-badge sm-mono">{{ profile.auth_kind }}</span>
                        </div>
                        <span class="cloud-profile-url sm-mono">{{ profile.server_url }}</span>
                      </div>
                      <div class="cloud-profile-actions">
                        <button
                          v-if="!profile.is_active"
                          type="button"
                          class="sm-btn sm-btn--sm"
                          :disabled="cloudBusy"
                          :data-testid="`cloud-switch-${profile.id}`"
                          @click="handleSwitchServerProfile(profile)"
                        >
                          {{ t('settings.cloudSwitchBtn') }}
                        </button>
                        <button
                          type="button"
                          class="sm-btn sm-btn--sm danger-hover"
                          :disabled="cloudBusy"
                          :data-testid="`cloud-logout-${profile.id}`"
                          @click="handleLogoutServerProfile(profile)"
                        >
                          <LogOut :size="12" aria-hidden="true" />
                          <span>{{ t('settings.cloudLogoutBtn') }}</span>
                        </button>
                      </div>
                    </div>
                  </div>
                </section>

                <section class="settings-section" data-testid="cloud-login-section">
                  <h3 class="section-title">{{ t('settings.cloudLoginTitle') }}</h3>

                  <div class="cloud-field-grid">
                    <div class="form-field">
                      <label class="field-label" for="sm-cloud-server-url">
                        {{ t('settings.cloudServerUrlLabel') }}
                      </label>
                      <input
                        id="sm-cloud-server-url"
                        v-model="cloudServerUrl"
                        type="url"
                        class="sm-input sm-mono"
                        :placeholder="t('settings.cloudServerUrlPlaceholder')"
                        :disabled="cloudBusy"
                        data-testid="cloud-server-url-input"
                      />
                    </div>
                    <div class="form-field">
                      <label class="field-label" for="sm-cloud-profile-name">
                        {{ t('settings.cloudProfileNameLabel') }}
                      </label>
                      <input
                        id="sm-cloud-profile-name"
                        v-model="cloudProfileName"
                        type="text"
                        class="sm-input"
                        :placeholder="t('settings.cloudProfileNamePlaceholder')"
                        :disabled="cloudBusy"
                      />
                    </div>
                  </div>

                  <label class="sm-checkbox-label">
                    <input
                      v-model="cloudAllowInsecureHttp"
                      type="checkbox"
                      class="sm-checkbox"
                      :disabled="cloudBusy"
                      data-testid="cloud-allow-insecure-http"
                    />
                    <span>{{ t('settings.cloudAllowInsecureHttp') }}</span>
                  </label>

                  <div class="segmented" role="tablist">
                    <button
                      type="button"
                      role="tab"
                      class="seg-btn"
                      :class="{ 'is-active': cloudAuthMethod === 'pkce' }"
                      :aria-selected="cloudAuthMethod === 'pkce'"
                      data-testid="cloud-method-pkce"
                      @click="cloudAuthMethod = 'pkce'; wipeCloudSecrets(); cloudPasswordChangeRequired = false"
                    >
                      {{ t('settings.cloudAuthMethodPkce') }}
                    </button>
                    <button
                      type="button"
                      role="tab"
                      class="seg-btn"
                      :class="{ 'is-active': cloudAuthMethod === 'password' }"
                      :aria-selected="cloudAuthMethod === 'password'"
                      data-testid="cloud-method-password"
                      @click="cloudAuthMethod = 'password'; void cancelAndClearPkceSession(false)"
                    >
                      {{ t('settings.cloudAuthMethodPassword') }}
                    </button>
                    <button
                      type="button"
                      role="tab"
                      class="seg-btn"
                      :class="{ 'is-active': cloudAuthMethod === 'token' }"
                      :aria-selected="cloudAuthMethod === 'token'"
                      data-testid="cloud-method-token"
                      @click="cloudAuthMethod = 'token'; void cancelAndClearPkceSession(false); cloudPasswordChangeRequired = false"
                    >
                      {{ t('settings.cloudAuthMethodToken') }}
                    </button>
                  </div>

                  <!-- PKCE Browser Login -->
                  <div v-if="cloudAuthMethod === 'pkce'" class="cloud-method-panel">
                    <div v-if="!cloudPkceSession" class="inline-row">
                      <button
                        type="button"
                        class="sm-btn sm-btn--primary sm-btn--sm"
                        :disabled="cloudBusy || !cloudServerUrl.trim()"
                        data-testid="cloud-start-pkce-btn"
                        @click="handleStartPkceLogin"
                      >
                        <ExternalLink :size="13" aria-hidden="true" />
                        <span>{{ t('settings.cloudStartPkceBtn') }}</span>
                      </button>
                    </div>
                    <div v-else class="pkce-pending-box" data-testid="cloud-pkce-pending-box">
                      <div class="pkce-pending-header">
                        <strong>{{ t('settings.cloudPkcePendingTitle') }}</strong>
                        <button
                          type="button"
                          class="sm-btn sm-btn--sm danger-hover"
                          data-testid="cloud-pkce-cancel-btn"
                          @click="handleCancelPkceLogin"
                        >
                          {{ t('settings.cloudPkceCancelBtn') }}
                        </button>
                      </div>
                      <code class="pkce-url sm-mono" data-testid="cloud-pkce-authorize-url">
                        {{ cloudPkceSession.authorize_url }}
                      </code>
                      <div class="inline-row">
                        <button
                          type="button"
                          class="sm-btn sm-btn--primary sm-btn--sm"
                          data-testid="cloud-pkce-open-btn"
                          @click="openAuthorizeUrl(cloudPkceSession.authorize_url)"
                        >
                          <ExternalLink :size="12" aria-hidden="true" />
                          <span>{{ t('settings.cloudPkceOpenBrowserBtn') }}</span>
                        </button>
                        <button
                          type="button"
                          class="sm-btn sm-btn--sm"
                          data-testid="cloud-pkce-copy-btn"
                          @click="handleCopyAuthorizeUrl(cloudPkceSession.authorize_url)"
                        >
                          <Copy :size="12" aria-hidden="true" />
                          <span>{{ t('settings.cloudPkceCopyUrlBtn') }}</span>
                        </button>
                      </div>
                    </div>
                  </div>

                  <!-- Password Login -->
                  <form
                    v-else-if="cloudAuthMethod === 'password'"
                    class="cloud-method-panel"
                    @submit.prevent="handlePasswordLogin"
                  >
                    <div
                      v-if="cloudPasswordChangeRequired"
                      class="sm-alert sm-alert--warning"
                      role="alert"
                      data-testid="cloud-password-change-required"
                    >
                      <ShieldAlert :size="15" class="alert-icon" aria-hidden="true" />
                      <div class="cloud-warn-copy">
                        <strong>{{ t('settings.cloudPasswordChangeRequiredTitle') }}</strong>
                        <span>{{ t('settings.cloudPasswordChangeRequiredDesc') }}</span>
                      </div>
                    </div>
                    <div class="cloud-field-grid">
                      <div class="form-field">
                        <label class="field-label" for="sm-cloud-username">
                          {{ t('settings.cloudUsernameLabel') }}
                        </label>
                        <input
                          id="sm-cloud-username"
                          v-model="cloudUsername"
                          type="text"
                          class="sm-input"
                          :placeholder="t('settings.cloudUsernamePlaceholder')"
                          :disabled="cloudBusy"
                          autocomplete="username"
                          data-testid="cloud-username-input"
                        />
                      </div>
                      <div class="form-field">
                        <label class="field-label" for="sm-cloud-password">
                          {{ t('settings.cloudPasswordLabel') }}
                        </label>
                        <input
                          id="sm-cloud-password"
                          v-model="cloudPassword"
                          type="password"
                          class="sm-input sm-mono"
                          :placeholder="t('settings.cloudPasswordPlaceholder')"
                          :disabled="cloudBusy"
                          autocomplete="new-password"
                          data-testid="cloud-password-input"
                        />
                      </div>
                    </div>
                    <div>
                      <button
                        type="submit"
                        class="sm-btn sm-btn--primary sm-btn--sm"
                        :disabled="cloudBusy || !cloudServerUrl.trim() || !cloudUsername.trim() || !cloudPassword"
                        data-testid="cloud-password-login-btn"
                      >
                        <span>
                          {{
                            cloudBusy
                              ? t('settings.cloudLoggingInBtn')
                              : t('settings.cloudLoginBtn')
                          }}
                        </span>
                      </button>
                    </div>
                  </form>

                  <!-- Manual Token Login -->
                  <form
                    v-else
                    class="cloud-method-panel"
                    @submit.prevent="handleTokenLogin"
                  >
                    <div class="form-field">
                      <label class="field-label" for="sm-cloud-token">
                        {{ t('settings.cloudTokenLabel') }}
                      </label>
                      <input
                        id="sm-cloud-token"
                        v-model="cloudToken"
                        type="password"
                        class="sm-input sm-mono"
                        :placeholder="t('settings.cloudTokenPlaceholder')"
                        :disabled="cloudBusy"
                        autocomplete="new-password"
                        data-testid="cloud-token-input"
                      />
                    </div>
                    <div v-if="isSmpTokenInput || cloudProjectCode" class="form-field">
                      <label class="field-label" for="sm-cloud-project-code">
                        {{ t('settings.cloudProjectCodeLabel') }}
                      </label>
                      <input
                        id="sm-cloud-project-code"
                        v-model="cloudProjectCode"
                        type="text"
                        class="sm-input sm-mono"
                        :placeholder="t('settings.cloudProjectCodePlaceholder')"
                        :disabled="cloudBusy"
                        data-testid="cloud-project-code-input"
                      />
                    </div>
                    <div>
                      <button
                        type="submit"
                        class="sm-btn sm-btn--primary sm-btn--sm"
                        :disabled="cloudBusy || !cloudServerUrl.trim() || !cloudToken.trim() || (isSmpTokenInput && !cloudProjectCode.trim())"
                        data-testid="cloud-token-login-btn"
                      >
                        <KeyRound :size="12" aria-hidden="true" />
                        <span>{{ t('settings.cloudTokenLoginBtn') }}</span>
                      </button>
                    </div>
                  </form>
                </section>
              </template>

              <!-- Tab 2: Traffic Capture Proxy -->
              <template v-else-if="workbench.settingsModalTab === 'capture'">
                <section class="settings-section">
                  <h3 class="section-title">{{ t('capture.settings.sectionProxy') }}</h3>
                  <div class="setting-row">
                    <label class="setting-label">{{ t('capture.settings.portLabel') }}</label>
                    <div class="inline-row">
                      <input v-model.number="captureDraft.port" type="number" min="1024" max="65535" class="sm-input sm-mono port-box" />
                      <button type="button" class="sm-btn sm-btn--sm" :disabled="capture.busy" @click="handleSaveCaptureSettings">
                        {{ t('capture.settings.portSaveBtn') }}
                      </button>
                    </div>
                  </div>

                  <label class="check-row">
                    <input v-model="captureDraft.auto_system_proxy" type="checkbox" />
                    <span>{{ t('capture.settings.autoSystemProxyLabel') }}</span>
                  </label>
                  <label class="check-row">
                    <input v-model="captureDraft.takeover_system_socks_proxy" type="checkbox" />
                    <span>{{ t('capture.settings.takeoverSocksLabel') }}</span>
                  </label>
                  <label class="check-row">
                    <input v-model="captureDraft.capture_loopback" type="checkbox" />
                    <span>{{ t('capture.settings.captureLoopbackLabel') }}</span>
                  </label>
                  <label class="check-row">
                    <input
                      type="checkbox"
                      :checked="captureDraft.bind_host === '0.0.0.0'"
                      @change="captureDraft.bind_host = ($event.target as HTMLInputElement).checked ? '0.0.0.0' : '127.0.0.1'"
                    />
                    <span>{{ t('capture.settings.lanBindLabel') }}</span>
                  </label>

                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.upstreamModeLabel') }}</span>
                    <SmSelect
                      class="wide-select"
                      :model-value="captureDraft.upstream_proxy_mode"
                      :options="upstreamOptions"
                      :menu-min-width="200"
                      @change="captureDraft.upstream_proxy_mode = $event as UpstreamProxyMode"
                    />
                  </div>
                  <div v-if="captureDraft.upstream_proxy_mode === 'manual'" class="form-field">
                    <input
                      v-model="captureDraft.manual_upstream_proxy"
                      type="text"
                      class="sm-input sm-mono"
                      :placeholder="t('capture.settings.upstreamManualPlaceholder')"
                    />
                    <span class="section-hint">{{ t('capture.settings.upstreamSecretHint') }}</span>
                  </div>
                  <div class="inline-row">
                    <button type="button" class="sm-btn sm-btn--sm" @click="handleDetectUpstream">
                      {{ t('capture.settings.detectUpstreamBtn') }}
                    </button>
                    <button
                      type="button"
                      class="sm-btn sm-btn--sm"
                      :disabled="localProxyScanBusy"
                      @click="handleScanLocalProxies"
                    >
                      {{
                        localProxyScanBusy
                          ? t('capture.settings.scanningLocalProxies')
                          : t('capture.settings.scanLocalProxiesBtn')
                      }}
                    </button>
                    <button
                      v-if="(captureDraft.upstream_proxy_mode === 'manual' && captureDraft.manual_upstream_proxy?.trim()) || detectedUpstream"
                      type="button"
                      class="sm-btn sm-btn--sm"
                      :disabled="upstreamProbeBusy"
                      @click="handleTestUpstream"
                    >
                      {{ t('capture.settings.testUpstreamBtn') }}
                    </button>
                    <span v-if="detectedUpstream" class="section-hint sm-mono">
                      {{ t('capture.sysProxy.detectedUpstream', { proxy: detectedUpstream }) }}
                    </span>
                  </div>
                  <div
                    v-if="(capture.status.tun_detected_upstream_candidates ?? []).length > 0"
                    class="domain-block"
                  >
                    <span class="field-label">{{ t('capture.settings.tunCandidatesTitle') }}</span>
                    <div class="chip-wrap">
                      <button
                        v-for="cand in capture.status.tun_detected_upstream_candidates"
                        :key="cand.url"
                        type="button"
                        class="sm-btn sm-btn--sm"
                        :disabled="capture.busy"
                        @click="handleApplyTunCandidate(cand.url)"
                      >
                        <span class="sm-mono">{{ cand.url }}</span>
                        <span>· {{ cand.label }} · {{ t('capture.settings.applyCandidateBtn') }}</span>
                      </button>
                    </div>
                  </div>
                  <label class="check-row">
                    <input v-model="captureDraft.always_bypass_upstream_for_local" type="checkbox" />
                    <span>{{ t('capture.settings.alwaysBypassLocalLabel') }}</span>
                  </label>
                  <div class="domain-block">
                    <span class="field-label">{{ t('capture.settings.upstreamBypassTitle') }}</span>
                    <div class="inline-row">
                      <input
                        v-model="upstreamBypassInput"
                        type="text"
                        class="sm-input sm-mono grow-input"
                        :placeholder="t('capture.settings.domainPlaceholder')"
                        @keydown.enter.prevent="addLocalDomain('upstreamBypass')"
                      />
                      <button type="button" class="sm-btn sm-btn--sm" @click="addLocalDomain('upstreamBypass')">
                        <Plus :size="12" aria-hidden="true" />
                        <span>{{ t('capture.settings.addDomainBtn') }}</span>
                      </button>
                    </div>
                    <div class="chip-wrap">
                      <button
                        v-for="d in captureDraft.upstream_bypass_domains ?? []"
                        :key="d"
                        type="button"
                        class="scope-chip sm-mono"
                        @click="removeLocalDomain('upstreamBypass', d)"
                      >
                        <span>{{ d }}</span>
                        <span>×</span>
                      </button>
                    </div>
                  </div>
                  <p
                    v-if="capture.status.detected_os_pac_url && !capture.status.active_upstream_proxy"
                    class="section-hint sm-mono"
                  >
                    {{ t('capture.settings.detectedOsPacHint', { url: capture.status.detected_os_pac_url }) }}
                  </p>
                  <div class="domain-block">
                    <div class="domain-head">
                      <span class="setting-label">{{ t('capture.settings.upstreamRoutesTitle') }}</span>
                      <button type="button" class="sm-btn sm-btn--sm" @click="addUpstreamRouteRule">
                        <Plus :size="12" aria-hidden="true" />
                        <span>{{ t('capture.settings.upstreamRouteAddBtn') }}</span>
                      </button>
                    </div>
                    <span class="section-hint">{{ t('capture.settings.upstreamRoutesHint') }}</span>
                    <div
                      v-for="rule in captureDraft.upstream_routing_rules ?? []"
                      :key="rule.id"
                      class="domain-block"
                    >
                      <div class="inline-row">
                        <label class="check-row">
                          <input v-model="rule.enabled" type="checkbox" />
                          <span>{{ t('capture.settings.reverseProxyEnabledLabel') }}</span>
                        </label>
                        <input
                          v-model="rule.name"
                          type="text"
                          class="sm-input grow-input"
                          :placeholder="t('capture.settings.upstreamRouteNamePlaceholder')"
                        />
                        <button
                          type="button"
                          class="sm-btn sm-btn--sm"
                          :aria-label="t('capture.settings.upstreamRouteRemoveBtn')"
                          @click="removeUpstreamRouteRule(rule.id)"
                        >
                          <Trash2 :size="12" aria-hidden="true" />
                        </button>
                      </div>
                      <div class="inline-row">
                        <input
                          type="text"
                          class="sm-input sm-mono grow-input"
                          :value="rule.domains.join(', ')"
                          :placeholder="t('capture.settings.upstreamRouteDomainsPlaceholder')"
                          @change="updateUpstreamRouteDomains(rule, ($event.target as HTMLInputElement).value)"
                        />
                        <input
                          v-model="rule.proxy_url"
                          type="text"
                          class="sm-input sm-mono grow-input"
                          :placeholder="t('capture.settings.upstreamRouteProxyPlaceholder')"
                        />
                      </div>
                    </div>
                  </div>
                  <div class="domain-block">
                    <span class="setting-label">{{ t('capture.settings.pacExtractTitle') }}</span>
                    <span class="section-hint">{{ t('capture.settings.pacExtractHint') }}</span>
                    <div class="inline-row">
                      <input
                        v-model="pacExtractInput"
                        type="text"
                        class="sm-input sm-mono grow-input"
                        :placeholder="t('capture.settings.pacExtractPlaceholder')"
                        @keydown.enter.prevent="handleExtractPacCandidates()"
                      />
                      <button
                        type="button"
                        class="sm-btn sm-btn--sm"
                        :disabled="pacExtractBusy"
                        @click="handleExtractPacCandidates()"
                      >
                        {{ t('capture.settings.pacExtractBtn') }}
                      </button>
                      <button
                        v-if="capture.status.detected_os_pac_url"
                        type="button"
                        class="sm-btn sm-btn--sm"
                        :disabled="pacExtractBusy"
                        @click="handleExtractPacCandidates(capture.status.detected_os_pac_url)"
                      >
                        {{ t('capture.settings.pacExtractOsBtn') }}
                      </button>
                    </div>
                    <div v-if="pacExtractedCandidates.length > 0" class="chip-wrap">
                      <button
                        v-for="cand in pacExtractedCandidates"
                        :key="cand.url"
                        type="button"
                        class="sm-btn sm-btn--sm"
                        @click="handleApplyTunCandidate(cand.url)"
                      >
                        <span class="sm-mono">{{ cand.url }}</span>
                        <span>· {{ t('capture.settings.applyCandidateBtn') }}</span>
                      </button>
                    </div>
                  </div>
                  <p v-if="upstreamProbeWarning" class="upstream-probe-warn" role="alert">
                    {{ upstreamProbeWarning }}
                  </p>

                  <div class="domain-block">
                    <div class="domain-head">
                      <span class="setting-label">{{ t('capture.settings.pacSectionTitle') }}</span>
                      <button type="button" class="sm-btn sm-btn--sm" @click="handleCopyPacUrl">
                        <Copy :size="12" aria-hidden="true" />
                        <span>{{ t('capture.settings.copyPacUrlBtn') }}</span>
                      </button>
                    </div>
                    <code class="sm-mono section-hint break-all">{{ dynamicPacUrl }}</code>
                    <span class="section-hint">{{ t('capture.settings.pacWhitelistHint') }}</span>
                    <div class="inline-row">
                      <input
                        v-model="pacWhitelistInput"
                        type="text"
                        class="sm-input sm-mono grow-input"
                        :placeholder="t('capture.settings.domainPlaceholder')"
                        @keydown.enter.prevent="addLocalDomain('pacWhitelist')"
                      />
                      <button type="button" class="sm-btn sm-btn--sm" @click="addLocalDomain('pacWhitelist')">
                        <Plus :size="12" aria-hidden="true" />
                        <span>{{ t('capture.settings.addDomainBtn') }}</span>
                      </button>
                    </div>
                    <div class="chip-wrap">
                      <button
                        v-for="d in captureDraft.pac_whitelist_domains ?? []"
                        :key="d"
                        type="button"
                        class="scope-chip sm-mono"
                        @click="removeLocalDomain('pacWhitelist', d)"
                      >
                        <span>{{ d }}</span>
                        <span>×</span>
                      </button>
                    </div>
                  </div>
                </section>

                <section class="settings-section">
                  <div class="section-header">
                    <h3 class="section-title">{{ t('capture.settings.sectionHttps') }}</h3>
                    <button type="button" class="sm-btn sm-btn--sm" @click="capture.certGuideOpen = true">
                      {{ t('capture.cert.exportBtn') }}
                    </button>
                  </div>

                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.decryptModeLabel') }}</span>
                    <SmSelect
                      class="wide-select"
                      :model-value="captureDraft.https_decrypt_mode"
                      :options="decryptModeOptions"
                      :menu-min-width="200"
                      @change="captureDraft.https_decrypt_mode = $event as HttpsDecryptMode"
                    />
                  </div>

                  <div class="domain-block">
                    <div class="domain-head">
                      <span class="field-label">{{ t('capture.settings.blacklistTitle') }}</span>
                      <button type="button" class="sm-btn sm-btn--ghost sm-btn--sm" @click="importPinningSuggestions">
                        {{ t('capture.settings.importPinningBtn') }}
                      </button>
                    </div>
                    <div class="inline-row">
                      <input v-model="blacklistInput" type="text" class="sm-input sm-mono grow-input" :placeholder="t('capture.settings.decryptPatternPlaceholder')" @keydown.enter.prevent="addLocalDomain('blacklist')" />
                      <button type="button" class="sm-btn sm-btn--sm" @click="addLocalDomain('blacklist')">
                        <Plus :size="12" aria-hidden="true" />
                        <span>{{ t('capture.settings.addDomainBtn') }}</span>
                      </button>
                    </div>
                    <div class="chip-wrap">
                      <button v-for="d in captureDraft.decrypt_blacklist" :key="d" type="button" class="scope-chip sm-mono" @click="removeLocalDomain('blacklist', d)">
                        <span>{{ d }}</span>
                        <span>×</span>
                      </button>
                    </div>
                  </div>

                  <div class="domain-block">
                    <span class="field-label">{{ t('capture.settings.whitelistTitle') }}</span>
                    <div class="inline-row">
                      <input v-model="whitelistInput" type="text" class="sm-input sm-mono grow-input" :placeholder="t('capture.settings.decryptPatternPlaceholder')" @keydown.enter.prevent="addLocalDomain('whitelist')" />
                      <button type="button" class="sm-btn sm-btn--sm" @click="addLocalDomain('whitelist')">
                        <Plus :size="12" aria-hidden="true" />
                        <span>{{ t('capture.settings.addDomainBtn') }}</span>
                      </button>
                    </div>
                    <div class="chip-wrap">
                      <button v-for="d in captureDraft.decrypt_whitelist" :key="d" type="button" class="scope-chip sm-mono" @click="removeLocalDomain('whitelist', d)">
                        <span>{{ d }}</span>
                        <span>×</span>
                      </button>
                    </div>
                  </div>

                  <div class="domain-block">
                    <span class="field-label">{{ t('capture.settings.bypassTitle') }}</span>
                    <div class="inline-row">
                      <input v-model="bypassInput" type="text" class="sm-input sm-mono grow-input" :placeholder="t('capture.settings.domainPlaceholder')" @keydown.enter.prevent="addLocalDomain('bypass')" />
                      <button type="button" class="sm-btn sm-btn--sm" @click="addLocalDomain('bypass')">
                        <Plus :size="12" aria-hidden="true" />
                        <span>{{ t('capture.settings.addDomainBtn') }}</span>
                      </button>
                    </div>
                    <div class="chip-wrap">
                      <button v-for="d in captureDraft.bypass_domains" :key="d" type="button" class="scope-chip sm-mono" @click="removeLocalDomain('bypass', d)">
                        <span>{{ d }}</span>
                        <span>×</span>
                      </button>
                    </div>
                  </div>

                  <label class="check-row">
                    <input v-model="captureDraft.auto_bypass_https_when_ca_untrusted" type="checkbox" />
                    <span>{{ t('capture.settings.autoBypassUntrustedLabel') }}</span>
                  </label>

                  <label class="check-row">
                    <input v-model="captureDraft.strip_alt_svc_header" type="checkbox" />
                    <span>{{ t('capture.settings.stripAltSvcLabel') }}</span>
                  </label>

                  <label class="check-row">
                    <input v-model="captureDraft.capture_raw_tcp_preview" type="checkbox" />
                    <span>{{ t('capture.settings.captureRawTcpPreviewLabel') }}</span>
                  </label>

                  <label class="check-row">
                    <input v-model="captureDraft.allow_insecure_upstream" type="checkbox" />
                    <span>{{ t('capture.settings.allowInsecureLabel') }}</span>
                  </label>

                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.spkiFingerprintLabel') }}</span>
                    <code class="sm-mono section-hint break-all">{{ capture.caInfo?.spki_sha256_base64 || '—' }}</code>
                  </div>
                </section>

                <section class="settings-section">
                  <div class="section-header">
                    <h3 class="section-title">{{ t('capture.settings.sectionReverseProxy') }}</h3>
                    <button type="button" class="sm-btn sm-btn--sm" @click="addReverseProxyRule">
                      <Plus :size="12" aria-hidden="true" />
                      <span>{{ t('capture.settings.reverseProxyAddBtn') }}</span>
                    </button>
                  </div>
                  <p class="section-hint">{{ t('capture.settings.reverseProxyHint') }}</p>
                  <p
                    v-if="!(captureDraft.reverse_proxy_rules ?? []).length"
                    class="section-hint"
                  >
                    {{ t('capture.settings.reverseProxyEmpty') }}
                  </p>
                  <div
                    v-for="rule in captureDraft.reverse_proxy_rules ?? []"
                    :key="rule.id"
                    class="domain-block"
                  >
                    <div class="inline-row">
                      <label class="check-row">
                        <input v-model="rule.enabled" type="checkbox" />
                        <span>{{ t('capture.settings.reverseProxyEnabledLabel') }}</span>
                      </label>
                      <input
                        v-model="rule.name"
                        type="text"
                        class="sm-input grow-input"
                        :placeholder="t('capture.settings.reverseProxyNamePlaceholder')"
                      />
                      <span
                        v-if="rule.enabled && capture.status.running && isReverseProxyActive(rule.listen_port)"
                        class="scope-chip sm-mono is-active"
                      >
                        {{ t('capture.settings.reverseProxyActiveBadge', { port: rule.listen_port }) }}
                      </span>
                      <button
                        type="button"
                        class="sm-btn sm-btn--sm"
                        :aria-label="t('capture.settings.reverseProxyRemoveBtn')"
                        @click="removeReverseProxyRule(rule.id)"
                      >
                        <Trash2 :size="12" aria-hidden="true" />
                      </button>
                    </div>
                    <div class="inline-row">
                      <input
                        v-model.number="rule.listen_port"
                        type="number"
                        min="1024"
                        max="65535"
                        class="sm-input sm-mono port-box"
                        :aria-label="t('capture.settings.reverseProxyPortLabel')"
                      />
                      <input
                        v-model="rule.target_base_url"
                        type="text"
                        class="sm-input sm-mono grow-input"
                        :placeholder="t('capture.settings.reverseProxyTargetPlaceholder')"
                      />
                    </div>
                    <div class="inline-row">
                      <label class="check-row">
                        <input v-model="rule.listen_tls" type="checkbox" />
                        <span>{{ t('capture.settings.reverseProxyTlsLabel') }}</span>
                      </label>
                      <input
                        v-if="rule.listen_tls"
                        v-model="rule.tls_host"
                        type="text"
                        class="sm-input sm-mono grow-input"
                        :placeholder="t('capture.settings.reverseProxyTlsHostPlaceholder')"
                      />
                    </div>
                    <p
                      v-if="reverseProxyError(rule.id)"
                      class="upstream-probe-warn"
                      role="alert"
                    >
                      {{ reverseProxyError(rule.id) }}
                    </p>
                  </div>
                </section>

                <section class="settings-section">
                  <div class="section-header">
                    <h3 class="section-title">{{ t('capture.settings.sectionMihomo') }}</h3>
                    <span
                      v-if="capture.status.mihomo_controller_active"
                      class="scope-chip sm-mono is-active"
                    >
                      {{ t('capture.settings.mihomoActiveBadge') }}
                    </span>
                  </div>
                  <p class="section-hint">{{ t('capture.settings.mihomoHint') }}</p>
                  <p class="section-hint sm-mono">{{ t('capture.settings.mihomoExcludeFilterHint') }}</p>

                  <div class="form-field">
                    <span class="setting-label">{{ t('capture.settings.mihomoDomainsLabel') }}</span>
                    <input
                      v-model="mihomoDomainsInput"
                      type="text"
                      class="sm-input sm-mono"
                      :placeholder="t('capture.settings.mihomoDomainsPlaceholder')"
                    />
                  </div>
                  <div class="form-field">
                    <span class="setting-label">{{ t('capture.settings.mihomoProcessesLabel') }}</span>
                    <input
                      v-model="mihomoProcessesInput"
                      type="text"
                      class="sm-input sm-mono"
                      :placeholder="t('capture.settings.mihomoProcessesPlaceholder')"
                    />
                  </div>
                  <div class="inline-row">
                    <span class="setting-label">{{ t('capture.settings.mihomoPortsLabel') }}</span>
                    <input
                      v-model="mihomoPortsInput"
                      type="text"
                      class="sm-input sm-mono grow-input"
                      placeholder="443, 8443"
                    />
                    <span class="setting-label">{{ t('capture.settings.mihomoReturnPortLabel') }}</span>
                    <input
                      v-model.number="mihomoReturnPort"
                      type="number"
                      min="1024"
                      max="65535"
                      class="sm-input sm-mono port-box"
                    />
                  </div>
                  <label class="check-row">
                    <input v-model="mihomoBlockQuic" type="checkbox" />
                    <span>{{ t('capture.settings.mihomoBlockQuicLabel') }}</span>
                  </label>
                  <div class="inline-row">
                    <button
                      type="button"
                      class="sm-btn sm-btn--sm"
                      :disabled="mihomoBusy"
                      @click="handleGenerateMihomoYaml"
                    >
                      {{ t('capture.settings.mihomoGenerateBtn') }}
                    </button>
                    <button
                      v-if="mihomoGeneratedYaml"
                      type="button"
                      class="sm-btn sm-btn--sm"
                      @click="handleCopyMihomoYaml"
                    >
                      <Copy :size="12" aria-hidden="true" />
                      <span>{{ t('capture.settings.mihomoCopyBtn') }}</span>
                    </button>
                    <button
                      v-if="mihomoGeneratedReturnUrl"
                      type="button"
                      class="sm-btn sm-btn--sm"
                      @click="handleApplyTunCandidate(mihomoGeneratedReturnUrl)"
                    >
                      {{ t('capture.settings.mihomoApplyReturnBtn', { url: mihomoGeneratedReturnUrl }) }}
                    </button>
                  </div>
                  <pre v-if="mihomoGeneratedYaml" class="mihomo-yaml-preview sm-mono">{{ mihomoGeneratedYaml }}</pre>

                  <div class="domain-block">
                    <label class="check-row">
                      <input v-model="captureDraft.mihomo_controller_enabled" type="checkbox" />
                      <span>{{ t('capture.settings.mihomoControllerEnableLabel') }}</span>
                    </label>
                    <p class="section-hint sm-mono">{{ t('capture.settings.mihomoSecretHint') }}</p>
                    <div class="inline-row">
                      <input
                        v-model="captureDraft.mihomo_controller_url"
                        type="text"
                        class="sm-input sm-mono grow-input"
                        placeholder="http://127.0.0.1:9097"
                      />
                      <button
                        type="button"
                        class="sm-btn sm-btn--sm"
                        :disabled="mihomoControllerBusy"
                        @click="handleTestMihomoController"
                      >
                        {{ t('capture.settings.mihomoTestControllerBtn') }}
                      </button>
                    </div>
                    <div class="inline-row">
                      <input
                        v-model="captureDraft.mihomo_switch_group"
                        type="text"
                        class="sm-input sm-mono grow-input"
                        :placeholder="t('capture.settings.mihomoGroupPlaceholder')"
                      />
                      <input
                        v-model="captureDraft.mihomo_fallback_proxy_name"
                        type="text"
                        class="sm-input sm-mono grow-input"
                        :placeholder="t('capture.settings.mihomoFallbackPlaceholder')"
                      />
                      <input
                        v-model="captureDraft.mihomo_capture_proxy_name"
                        type="text"
                        class="sm-input sm-mono grow-input"
                        :placeholder="t('capture.settings.mihomoCaptureProxyPlaceholder')"
                      />
                    </div>
                    <p v-if="mihomoControllerHint" class="section-hint sm-mono">
                      {{ mihomoControllerHint }}
                    </p>
                    <p
                      v-if="capture.status.mihomo_controller_error"
                      class="upstream-probe-warn"
                      role="alert"
                    >
                      {{ capture.status.mihomo_controller_error }}
                    </p>
                  </div>
                </section>

                <section class="settings-section">
                  <h3 class="section-title">{{ t('capture.settings.sectionThrottle') }}</h3>
                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.throttleProfileLabel') }}</span>
                    <SmSelect
                      class="wide-select"
                      :model-value="captureDraft.throttle_profile"
                      :options="throttleProfileOptions"
                      :menu-min-width="180"
                      @change="captureDraft.throttle_profile = $event as typeof captureDraft.throttle_profile"
                    />
                  </div>
                  <p class="section-hint">{{ t('capture.settings.throttleCustomOnlyHint') }}</p>
                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.throttleLatencyLabel') }}</span>
                    <input v-model.number="captureDraft.throttle_latency_ms" type="number" min="0" max="10000" class="sm-input sm-mono port-box" />
                  </div>
                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.throttleDownLabel') }}</span>
                    <input v-model.number="captureDraft.throttle_download_kbps" type="number" min="0" max="100000" class="sm-input sm-mono port-box" />
                  </div>
                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.throttleUpLabel') }}</span>
                    <input v-model.number="captureDraft.throttle_upload_kbps" type="number" min="0" max="100000" class="sm-input sm-mono port-box" />
                  </div>
                  <label class="check-row">
                    <input v-model="captureDraft.identify_client_app" type="checkbox" />
                    <span>{{ t('capture.settings.identifyClientAppLabel') }}</span>
                  </label>
                  <div class="domain-block">
                    <div class="domain-head">
                      <span class="field-label">{{ t('capture.settings.hiddenHostsTitle') }}</span>
                      <button
                        v-if="(captureDraft.hidden_hosts ?? []).length > 0"
                        type="button"
                        class="sm-btn sm-btn--ghost sm-btn--sm"
                        @click="captureDraft.hidden_hosts = []"
                      >
                        {{ t('capture.settings.clearHiddenHostsBtn') }}
                      </button>
                    </div>
                    <p v-if="(captureDraft.hidden_hosts ?? []).length === 0" class="section-hint">
                      {{ t('capture.settings.hiddenHostsEmpty') }}
                    </p>
                    <div v-else class="chip-wrap">
                      <button
                        v-for="h in captureDraft.hidden_hosts"
                        :key="h"
                        type="button"
                        class="scope-chip sm-mono"
                        @click="captureDraft.hidden_hosts = captureDraft.hidden_hosts.filter((x) => x !== h)"
                      >
                        <span>{{ h }}</span>
                        <span>×</span>
                      </button>
                    </div>
                  </div>
                  <div class="domain-block">
                    <div class="domain-head">
                      <span class="field-label">{{ t('capture.settings.hiddenAppsTitle') }}</span>
                      <button
                        v-if="(captureDraft.hidden_apps ?? []).length > 0"
                        type="button"
                        class="sm-btn sm-btn--ghost sm-btn--sm"
                        @click="captureDraft.hidden_apps = []"
                      >
                        {{ t('capture.settings.clearHiddenAppsBtn') }}
                      </button>
                    </div>
                    <p v-if="(captureDraft.hidden_apps ?? []).length === 0" class="section-hint">
                      {{ t('capture.settings.hiddenAppsEmpty') }}
                    </p>
                    <div v-else class="chip-wrap">
                      <button
                        v-for="a in captureDraft.hidden_apps"
                        :key="a"
                        type="button"
                        class="scope-chip sm-mono"
                        @click="captureDraft.hidden_apps = (captureDraft.hidden_apps ?? []).filter((x) => x !== a)"
                      >
                        <span>{{ a === '__unknown__' ? t('capture.app.unknown') : a }}</span>
                        <span>×</span>
                      </button>
                    </div>
                  </div>
                </section>

                <section class="settings-section">
                  <h3 class="section-title">{{ t('capture.settings.sectionBreakpoint') }}</h3>
                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.bpScopeLabel') }}</span>
                    <SmSelect
                      class="small-select"
                      :model-value="captureDraft.breakpoint_scope"
                      :options="bpScopeOptions"
                      :menu-min-width="220"
                      @change="captureDraft.breakpoint_scope = $event as BreakpointScope"
                    />
                  </div>
                  <label class="check-row">
                    <input v-model="captureDraft.breakpoint_skip_static_assets" type="checkbox" />
                    <span>{{ t('capture.settings.bpSkipStaticLabel') }}</span>
                  </label>
                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.bpTimeoutLabel') }}</span>
                    <input v-model.number="captureDraft.breakpoint_timeout_secs" type="number" min="15" max="600" class="sm-input sm-mono port-box" />
                  </div>
                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.bpMaxBodyLabel') }}</span>
                    <SmSelect
                      class="small-select"
                      :model-value="String(captureDraft.breakpoint_max_body_bytes)"
                      :options="bpBodyOptions"
                      :menu-min-width="110"
                      @change="captureDraft.breakpoint_max_body_bytes = Number($event)"
                    />
                  </div>
                  <label class="check-row">
                    <input v-model="captureDraft.replay_skip_breakpoints" type="checkbox" />
                    <span>{{ t('capture.settings.replaySkipBpLabel') }}</span>
                  </label>
                </section>

                <section class="settings-section">
                  <h3 class="section-title">{{ t('capture.settings.sectionStorage') }}</h3>
                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.memoryWindowLabel') }}</span>
                    <SmSelect
                      class="small-select"
                      :model-value="String(captureDraft.memory_window_limit)"
                      :options="memoryWindowOptions"
                      :menu-min-width="110"
                      @change="captureDraft.memory_window_limit = Number($event)"
                    />
                  </div>
                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.sqliteMaxLabel') }}</span>
                    <SmSelect
                      class="small-select"
                      :model-value="String(captureDraft.sqlite_max_entries)"
                      :options="sqliteMaxOptions"
                      :menu-min-width="110"
                      @change="captureDraft.sqlite_max_entries = Number($event)"
                    />
                  </div>
                  <div class="setting-row">
                    <span class="setting-label">{{ t('capture.settings.previewMaxLabel') }}</span>
                    <SmSelect
                      class="small-select"
                      :model-value="String(captureDraft.body_preview_max_bytes)"
                      :options="previewLimitOptions"
                      :menu-min-width="110"
                      @change="captureDraft.body_preview_max_bytes = Number($event)"
                    />
                  </div>
                  <label class="check-row">
                    <input v-model="captureDraft.clear_on_exit" type="checkbox" />
                    <span>{{ t('capture.settings.clearOnExitLabel') }}</span>
                  </label>
                  <label class="check-row">
                    <input v-model="captureDraft.redact_sensitive_on_export" type="checkbox" />
                    <span>{{ t('capture.settings.redactOnExportLabel') }}</span>
                  </label>

                  <div class="save-bar">
                    <button type="button" class="sm-btn sm-btn--primary sm-btn--sm" :disabled="capture.busy" @click="handleSaveCaptureSettings">
                      <Save :size="12" aria-hidden="true" />
                      <span>{{ t('capture.settings.saveSettingsBtn') }}</span>
                    </button>
                  </div>
                </section>
              </template>

              <!-- Tab 3: Keychain Secrets -->
              <template v-else-if="workbench.settingsModalTab === 'keychain'">
                <section class="settings-section">
                  <div class="section-header">
                    <h3 class="section-title">
                      <KeyRound :size="14" class="title-icon" aria-hidden="true" />
                      <span>{{ t('settings.keyringTitle') }}</span>
                    </h3>
                    <button
                      type="button"
                      class="sm-btn sm-btn--ghost sm-btn--sm"
                      :disabled="secretBusy"
                      @click="refreshCurrentScope()"
                    >
                      <RefreshCw :size="12" aria-hidden="true" />
                      <span>{{ t('workbench.refreshList') }}</span>
                    </button>
                  </div>
                  <p class="section-hint">{{ t('settings.secretZeroEchoHint') }}</p>

                  <div
                    v-if="keyringStatus?.keychain_locked"
                    class="sm-alert sm-alert--danger"
                    role="alert"
                    data-testid="settings-keyring-locked-warn"
                  >
                    <ShieldAlert :size="15" class="alert-icon" aria-hidden="true" />
                    <span>{{ t('settings.keyringLockedWarning') }}</span>
                  </div>

                  <div
                    v-else-if="keyringStatus?.fallback_active"
                    class="sm-alert sm-alert--warning"
                    role="alert"
                    data-testid="settings-keyring-fallback-banner"
                  >
                    <ShieldAlert :size="15" class="alert-icon" aria-hidden="true" />
                    <div style="display: flex; align-items: center; justify-content: space-between; gap: 10px; width: 100%; flex-wrap: wrap;">
                      <span>
                        {{ t('settings.keyringFallbackBanner', { n: keyringStatus.fallback_secret_count }) }}
                      </span>
                      <button
                        type="button"
                        class="sm-btn sm-btn--sm"
                        :disabled="keyringMigrating"
                        data-testid="settings-keyring-migrate-btn"
                        @click="handleMigrateKeyringToOs"
                      >
                        <RefreshCw :size="12" aria-hidden="true" />
                        <span>{{ t('settings.keyringMigrateBtn') }}</span>
                      </button>
                    </div>
                  </div>

                  <div v-if="keyringNotice" class="sm-alert sm-alert--info" data-testid="settings-keyring-migrate-notice">
                    <span>{{ keyringNotice }}</span>
                  </div>

                  <div class="form-field">
                    <label class="field-label" for="sm-secret-scope">
                      {{ t('settings.secretScopeLabel') }}
                    </label>
                    <div class="scope-input-row">
                      <input
                        id="sm-secret-scope"
                        v-model="secretScope"
                        type="text"
                        class="sm-input sm-mono scope-input"
                        :placeholder="t('settings.secretScopePlaceholder')"
                        @keydown.enter.prevent="refreshCurrentScope()"
                      />
                      <button
                        type="button"
                        class="sm-btn sm-btn--sm"
                        :disabled="secretBusy || !secretScope.trim()"
                        @click="refreshCurrentScope()"
                      >
                        {{ t('logs.refresh') }}
                      </button>
                    </div>
                  </div>

                  <div v-if="quickScopes.length > 0" class="quick-scopes">
                    <span class="quick-scopes-label">{{ t('settings.secretScopeQuickPick') }}:</span>
                    <button
                      v-for="chip in quickScopes"
                      :key="chip.scope"
                      type="button"
                      class="scope-chip sm-mono"
                      :class="{ 'is-active': secretScope === chip.scope }"
                      @click="selectQuickScope(chip.scope)"
                    >
                      <span>{{ chip.label }}</span>
                      <span
                        v-if="chip.tag"
                        class="chip-tag"
                        :class="chip.tag === 'server' ? 'chip-tag--server' : 'chip-tag--local'"
                      >
                        {{ chip.tag.toUpperCase() }}
                      </span>
                    </button>
                  </div>

                  <div class="secret-keys-box">
                    <div v-if="currentScopeKeys.length === 0" class="secret-empty">
                      {{ t('settings.secretEmptyScope') }}
                    </div>
                    <div v-else class="secret-key-list">
                      <div v-for="keyName in currentScopeKeys" :key="keyName" class="secret-key-row">
                        <span class="secret-key-name sm-mono">{{ keyName }}</span>
                        <span class="secret-hidden-badge">{{ t('settings.secretStoredBadge') }}</span>
                        <button
                          type="button"
                          class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm danger-hover"
                          :disabled="secretBusy"
                          :title="t('env.delete')"
                          :aria-label="t('env.delete')"
                          @click="handleDeleteSecret(keyName)"
                        >
                          <Trash2 :size="13" />
                        </button>
                      </div>
                    </div>
                  </div>

                  <form class="secret-form" @submit.prevent="handleSaveSecret">
                    <div class="secret-form-grid">
                      <input
                        v-model="newSecretKey"
                        type="text"
                        class="sm-input sm-mono"
                        :placeholder="t('settings.secretKeyPlaceholder')"
                        :disabled="secretBusy"
                        autocomplete="off"
                      />
                      <input
                        v-model="newSecretValue"
                        type="password"
                        class="sm-input sm-mono"
                        :placeholder="t('settings.secretValuePlaceholder')"
                        :disabled="secretBusy"
                        autocomplete="new-password"
                      />
                    </div>
                    <div class="secret-form-footer">
                      <span class="secret-note">{{ t('settings.secretValueLabel') }}</span>
                      <button
                        type="submit"
                        class="sm-btn sm-btn--primary sm-btn--sm"
                        :disabled="secretBusy || !secretScope.trim() || !newSecretKey.trim() || !newSecretValue"
                      >
                        <KeyRound :size="12" aria-hidden="true" />
                        <span>{{ t('settings.secretSaveAction') }}</span>
                      </button>
                    </div>
                  </form>
                </section>
              </template>

              <!-- Tab 4: Shortcuts -->
              <template v-else>
                <section class="settings-section">
                  <h3 class="section-title">{{ t('settings.shortcutsTitle') }}</h3>
                  <div class="shortcut-grid">
                    <div v-for="item in shortcuts" :key="item.label" class="shortcut-row">
                      <span>{{ item.label }}</span>
                      <kbd class="sm-kbd">{{ item.keys }}</kbd>
                    </div>
                  </div>
                </section>
              </template>
            </div>
          </div>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.settings-card {
  width: min(820px, calc(100vw - 48px));
  max-width: 820px;
  height: min(640px, calc(100vh - 48px));
  max-height: calc(100vh - 48px);
  display: flex;
  flex-direction: column;
}

.settings-card > .sm-modal-header {
  flex-shrink: 0;
}

.settings-shell {
  display: grid;
  grid-template-columns: 168px minmax(0, 1fr);
  flex: 1 1 auto;
  min-height: 0;
  overflow: hidden;
}

.settings-nav {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 10px 8px;
  min-height: 0;
  overflow-y: auto;
  border-right: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.settings-nav-btn {
  display: flex;
  align-items: center;
  gap: 7px;
  width: 100%;
  padding: 7px 10px;
  border: 0;
  border-radius: var(--sm-wb-radius-sm);
  background: transparent;
  color: var(--sm-wb-text-secondary);
  font-size: 12.5px;
  font-weight: 500;
  text-align: left;
  white-space: nowrap;
}

.settings-nav-btn:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.settings-nav-btn.is-active {
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-accent);
  font-weight: 600;
}

.settings-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-height: 0;
  overflow-y: auto;
  scrollbar-gutter: stable;
}

.title-icon {
  color: var(--sm-wb-accent);
}

.alert-icon {
  flex-shrink: 0;
  margin-top: 2px;
}

.settings-section {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-bg);
}

.section-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.section-title {
  margin: 0;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  font-weight: 600;
  color: var(--sm-wb-text);
}

.section-hint {
  margin: 0;
  font-size: 11.5px;
  color: var(--sm-wb-text-secondary);
}

.mihomo-yaml-preview {
  margin: 0;
  padding: 10px 12px;
  max-height: 220px;
  overflow: auto;
  background: var(--sm-wb-bg);
  border: 1px solid var(--sm-wb-border-subtle);
  border-radius: 6px;
  font-size: 11.5px;
  line-height: 1.5;
  white-space: pre;
}

.upstream-probe-warn {
  margin: 0;
  padding: 6px 8px;
  border-radius: var(--sm-wb-radius-xs);
  border: 1px solid var(--sm-warning-border);
  background: var(--sm-warning-soft);
  color: var(--sm-warning);
  font-size: 11.5px;
  line-height: 1.45;
}

.setting-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.setting-label {
  font-size: 12.5px;
  font-weight: 500;
  color: var(--sm-wb-text-regular);
}

.inline-row {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.check-row {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  color: var(--sm-wb-text-regular);
  cursor: pointer;
}

.port-box {
  width: 96px;
  height: 28px;
}

.wide-select {
  min-width: 196px;
  height: 28px;
}

.small-select {
  min-width: 104px;
  height: 28px;
}

.grow-input {
  flex: 1 1 180px;
  min-width: 140px;
  height: 28px;
}

.domain-block {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding-top: 6px;
  border-top: 1px solid var(--sm-wb-border-subtle);
}

.domain-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.chip-wrap {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}

.save-bar {
  display: flex;
  justify-content: flex-end;
  padding-top: 6px;
  border-top: 1px solid var(--sm-wb-border-subtle);
}

.segmented {
  display: inline-flex;
  padding: 2px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  gap: 2px;
}

.seg-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 24px;
  padding: 0 10px;
  border: none;
  border-radius: var(--sm-wb-radius-xs);
  background: transparent;
  color: var(--sm-wb-text-secondary);
  font-size: 12px;
  font-weight: 500;
}

.seg-btn:hover {
  color: var(--sm-wb-text);
}

.seg-btn.is-active {
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-accent);
  font-weight: 600;
}

.platform-right {
  display: flex;
  align-items: center;
  gap: 8px;
}

.platform-pill {
  padding: 2px 8px;
  border-radius: var(--sm-wb-radius-xs);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel);
  color: var(--sm-wb-text);
  font-size: 11.5px;
  text-transform: uppercase;
}

.form-field {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.field-label {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--sm-wb-text-secondary);
}

.scope-input-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.scope-input {
  flex: 1 1 auto;
  height: 28px;
}

.quick-scopes {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 5px;
}

.quick-scopes-label {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
}

.scope-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 22px;
  padding: 0 7px;
  border-radius: var(--sm-wb-radius-pill);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel);
  color: var(--sm-wb-text-secondary);
  font-size: 11px;
}

.scope-chip:hover {
  border-color: var(--sm-wb-border-strong);
  color: var(--sm-wb-text);
}

.scope-chip.is-active {
  border-color: var(--sm-wb-accent-border);
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-accent);
}

.chip-tag {
  font-size: 9px;
  font-weight: 700;
}

.chip-tag--local {
  color: var(--sm-env-local-fg);
}

.chip-tag--server {
  color: var(--sm-env-server-fg);
}

.secret-keys-box {
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel);
  padding: 8px;
}

.secret-empty {
  font-size: 12px;
  color: var(--sm-wb-text-muted);
  text-align: center;
  padding: 6px 0;
}

.secret-key-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.secret-key-row {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 5px 8px;
  border-radius: var(--sm-wb-radius-xs);
  background: var(--sm-wb-bg);
}

.secret-key-name {
  font-size: 12px;
  font-weight: 600;
  color: var(--sm-wb-text);
}

.secret-hidden-badge {
  margin-left: auto;
  font-size: 11px;
  color: var(--sm-wb-success);
}

.danger-hover:hover:not(:disabled) {
  background: var(--sm-wb-danger-soft);
  color: var(--sm-wb-danger);
}

.secret-form {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.secret-form-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}

.secret-form-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.secret-note {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
}

.shortcut-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 8px;
}

.shortcut-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 8px;
  border-radius: var(--sm-wb-radius-xs);
  background: var(--sm-wb-panel);
  font-size: 12px;
  color: var(--sm-wb-text-regular);
}

@media (max-width: 680px) {
  .settings-shell {
    grid-template-columns: 1fr;
    grid-template-rows: auto minmax(0, 1fr);
  }
  .settings-nav {
    flex-direction: row;
    overflow-x: auto;
    overflow-y: hidden;
    border-right: 0;
    border-bottom: 1px solid var(--sm-wb-border);
  }
  .settings-nav-btn {
    width: auto;
  }
  .secret-form-grid,
  .cloud-field-grid {
    grid-template-columns: 1fr;
  }
}

.storage-current-path {
  display: block;
  padding: 6px 8px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  color: var(--sm-wb-text-secondary);
  font-size: 11.5px;
  word-break: break-all;
}

.cloud-profile-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.cloud-profile-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 10px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.cloud-profile-row.is-active {
  border-color: var(--sm-wb-success-border);
}

.cloud-profile-meta {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.cloud-profile-name-row {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
  font-size: 12.5px;
}

.cloud-profile-url {
  font-size: 11.5px;
  color: var(--sm-wb-text-muted);
  word-break: break-all;
}

.cloud-profile-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}

.cloud-field-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

.cloud-method-panel {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding-top: 4px;
}

.pkce-pending-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.pkce-pending-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12.5px;
}

.pkce-url {
  display: block;
  padding: 6px 8px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-bg);
  font-size: 11.5px;
  word-break: break-all;
  user-select: all;
}

.cloud-warn-copy {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
</style>
