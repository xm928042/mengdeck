import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import { hostClient, type HostClient } from '../services/hostClient.ts'
import type {
  DesktopHostError,
  EnvironmentSpec,
  ServerProfileSummary,
  StorageStatus,
  UnifiedGatewayStatus,
  WorkspaceParseError,
} from '../types/host.ts'
import { parseHostError } from '../utils/hostError.ts'

export const useStorageStore = defineStore('storage', () => {
  let client: HostClient = hostClient

  const status = ref<StorageStatus | null>(null)
  const loading = ref(false)
  const changing = ref(false)
  const lastError = ref<DesktopHostError | null>(null)

  const gatewayStatus = ref<UnifiedGatewayStatus | null>(null)
  const gatewayBusy = ref(false)
  const gatewayError = ref<DesktopHostError | null>(null)

  const serverProfiles = ref<ServerProfileSummary[]>([])
  const profilesLoading = ref(false)

  const personalEnvs = ref<EnvironmentSpec[]>([])
  const personalEnvParseErrors = ref<WorkspaceParseError[]>([])
  const activePersonalEnvSlug = ref<string | null>(null)
  const rootInvalidNotice = ref<DesktopHostError | null>(null)

  const root = computed(() => status.value?.root ?? '')
  const initialized = computed(() => Boolean(status.value?.initialized))
  const isGatewayRunning = computed(() => Boolean(gatewayStatus.value?.running))
  const gatewayPort = computed(() => gatewayStatus.value?.bound_port ?? gatewayStatus.value?.port ?? 9000)
  const mountedProjectCodes = computed(() => gatewayStatus.value?.mounted_projects ?? [])

  const activeServerProfile = computed<ServerProfileSummary | null>(() => {
    return serverProfiles.value.find((profile) => profile.is_active) ?? null
  })

  const isServerSignedIn = computed(() => Boolean(activeServerProfile.value?.has_token))

  function setClient(customClient: HostClient): void {
    client = customClient
  }

  function clearErrors(): void {
    lastError.value = null
    gatewayError.value = null
  }

  function applyStorageStatus(next: StorageStatus): void {
    status.value = next
    rootInvalidNotice.value = next.used_fallback && next.notice ? next.notice : null
  }

  async function refreshStorageStatus(): Promise<StorageStatus | null> {
    loading.value = true
    try {
      const next = await client.storageGetStatus()
      applyStorageStatus(next)
      return next
    } catch (err: unknown) {
      const parsed = parseHostError(err)
      lastError.value = parsed
      rootInvalidNotice.value = parsed
      return status.value
    } finally {
      loading.value = false
    }
  }

  async function changeRoot(targetPath: string, migrate: boolean): Promise<StorageStatus | null> {
    changing.value = true
    lastError.value = null
    try {
      const next = await client.storageChangeRoot(targetPath, migrate)
      applyStorageStatus(next)
      activePersonalEnvSlug.value = null
      return next
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return null
    } finally {
      changing.value = false
    }
  }

  async function resetToDefault(): Promise<StorageStatus | null> {
    changing.value = true
    lastError.value = null
    try {
      const next = await client.storageResetToDefault()
      applyStorageStatus(next)
      activePersonalEnvSlug.value = null
      rootInvalidNotice.value = null
      return next
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return null
    } finally {
      changing.value = false
    }
  }

  function dismissRootInvalidNotice(): void {
    rootInvalidNotice.value = null
  }

  async function refreshGatewayStatus(): Promise<UnifiedGatewayStatus | null> {
    try {
      const next = await client.gatewayStatus()
      gatewayStatus.value = next
      return next
    } catch (err: unknown) {
      gatewayError.value = parseHostError(err)
      return gatewayStatus.value
    }
  }

  async function startGateway(portOverride?: number | null): Promise<UnifiedGatewayStatus | null> {
    gatewayBusy.value = true
    gatewayError.value = null
    try {
      const next = await client.gatewayStart(portOverride ?? null)
      gatewayStatus.value = next
      return next
    } catch (err: unknown) {
      gatewayError.value = parseHostError(err)
      return null
    } finally {
      gatewayBusy.value = false
    }
  }

  async function stopGateway(): Promise<UnifiedGatewayStatus | null> {
    gatewayBusy.value = true
    gatewayError.value = null
    try {
      const next = await client.gatewayStop()
      gatewayStatus.value = next
      return next
    } catch (err: unknown) {
      gatewayError.value = parseHostError(err)
      return null
    } finally {
      gatewayBusy.value = false
    }
  }

  async function setGatewayPort(port: number): Promise<UnifiedGatewayStatus | null> {
    gatewayBusy.value = true
    gatewayError.value = null
    try {
      const next = await client.gatewaySetPort(port)
      gatewayStatus.value = next
      return next
    } catch (err: unknown) {
      gatewayError.value = parseHostError(err)
      return null
    } finally {
      gatewayBusy.value = false
    }
  }

  async function refreshServerProfiles(): Promise<ServerProfileSummary[]> {
    profilesLoading.value = true
    try {
      const list = await client.serverProfileList()
      serverProfiles.value = list
      return list
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return serverProfiles.value
    } finally {
      profilesLoading.value = false
    }
  }

  async function refreshPersonalEnvs(): Promise<EnvironmentSpec[]> {
    try {
      const snap = await client.personalEnvList()
      const list = snap.environments ?? []
      personalEnvs.value = list
      personalEnvParseErrors.value = snap.parse_errors ?? []
      if (
        activePersonalEnvSlug.value &&
        !list.some((env) => env.slug === activePersonalEnvSlug.value)
      ) {
        activePersonalEnvSlug.value = null
      }
      return list
    } catch {
      return personalEnvs.value
    }
  }

  function setActivePersonalEnvSlug(slug: string | null): void {
    activePersonalEnvSlug.value = slug
  }

  async function savePersonalEnv(
    env: EnvironmentSpec,
    previousSlug?: string | null,
    renamedKeys?: Record<string, string> | null,
  ): Promise<EnvironmentSpec | null> {
    lastError.value = null
    try {
      const saved = await client.personalEnvSave(env, previousSlug ?? null, renamedKeys ?? null)
      await refreshPersonalEnvs()
      if (previousSlug && activePersonalEnvSlug.value === previousSlug) {
        activePersonalEnvSlug.value = saved.slug
      }
      return saved
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return null
    }
  }

  async function deletePersonalEnv(slug: string): Promise<boolean> {
    lastError.value = null
    try {
      const ok = await client.personalEnvDelete(slug)
      if (ok) {
        if (activePersonalEnvSlug.value === slug) {
          activePersonalEnvSlug.value = null
        }
        await refreshPersonalEnvs()
      }
      return ok
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return false
    }
  }

  async function initialize(): Promise<void> {
    await Promise.all([
      refreshStorageStatus(),
      refreshGatewayStatus(),
      refreshServerProfiles(),
      refreshPersonalEnvs(),
    ])
  }

  return {
    status,
    loading,
    changing,
    lastError,
    gatewayStatus,
    gatewayBusy,
    gatewayError,
    serverProfiles,
    profilesLoading,
    personalEnvs,
    personalEnvParseErrors,
    activePersonalEnvSlug,
    rootInvalidNotice,
    root,
    initialized,
    isGatewayRunning,
    gatewayPort,
    mountedProjectCodes,
    activeServerProfile,
    isServerSignedIn,
    setClient,
    clearErrors,
    applyStorageStatus,
    refreshStorageStatus,
    changeRoot,
    resetToDefault,
    dismissRootInvalidNotice,
    refreshGatewayStatus,
    startGateway,
    stopGateway,
    setGatewayPort,
    refreshServerProfiles,
    refreshPersonalEnvs,
    setActivePersonalEnvSlug,
    savePersonalEnv,
    deletePersonalEnv,
    initialize,
  }
})
