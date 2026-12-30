import { computed, ref } from 'vue'
import { defineStore } from 'pinia'

import { hostClient, isTauriRuntime, openExternalUrl } from '../services/hostClient.ts'
import type {
  AppVersionInfo,
  UnlistenFn,
  UpdateCheckResult,
  UpdateProgressEvent,
} from '../types/host.ts'
import { formatHostError } from '../utils/hostError.ts'
import { APP_VERSION } from '../utils/version.ts'
import { useNotificationsStore } from './notifications.ts'
import { useWorkbenchStore } from './workbench.ts'

export type UpdaterUiStatus =
  | 'idle'
  | 'checking'
  | 'up_to_date'
  | 'available'
  | 'downloading'
  | 'installing'
  | 'restarting'
  | 'error'

export const DEFAULT_RELEASES_URL = 'https://github.com/xm928042/mengdeck/releases'

export function isOfflineLikeUpdaterError(err: unknown): boolean {
  const raw =
    err && typeof err === 'object' && 'code' in err
      ? String((err as { code?: unknown }).code ?? '')
      : ''
  if (raw === 'updater.network_error' || raw === 'updater.manifest_unavailable') {
    return true
  }
  const msg = err instanceof Error ? err.message : String(err ?? '')
  return /404|not found|network|timeout|timed out|dns|offline|econnrefused/i.test(msg)
}

export const useUpdaterStore = defineStore('updater', () => {
  const versionInfo = ref<AppVersionInfo | null>(null)
  const status = ref<UpdaterUiStatus>('idle')
  const latestVersion = ref<string | null>(null)
  const releaseNotes = ref<string | null>(null)
  const pubDate = ref<string | null>(null)
  const releaseUrl = ref<string | null>(null)
  const progress = ref<UpdateProgressEvent | null>(null)
  const errorMessage = ref<string>('')
  const autoCheckOnStartup = ref<boolean>(true)
  const skippedVersion = ref<string | null>(null)
  const lastCheckedAt = ref<string | null>(null)
  const infoLoaded = ref<boolean>(false)

  let unlistenProgress: UnlistenFn | null = null
  let autoCheckScheduled = false

  const currentVersion = computed<string>(() => versionInfo.value?.version || APP_VERSION)
  const releasesUrl = computed<string>(() => versionInfo.value?.releases_url || DEFAULT_RELEASES_URL)
  const hasAvailableUpdate = computed<boolean>(
    () => status.value === 'available' && Boolean(latestVersion.value),
  )
  const isBusy = computed<boolean>(
    () =>
      status.value === 'checking' ||
      status.value === 'downloading' ||
      status.value === 'installing' ||
      status.value === 'restarting',
  )
  const targetPlatformLabel = computed<string>(() => {
    const info = versionInfo.value
    if (!info) return ''
    const osLabel =
      info.target_os === 'macos'
        ? 'macOS'
        : info.target_os === 'windows'
          ? 'Windows'
          : info.target_os === 'linux'
            ? 'Linux'
            : info.target_os
    return info.target_arch ? `${osLabel} (${info.target_arch})` : osLabel
  })

  function applyVersionInfo(info: AppVersionInfo): void {
    versionInfo.value = info
    autoCheckOnStartup.value = info.auto_check_on_startup
    skippedVersion.value = info.skipped_version ?? null
    lastCheckedAt.value = info.last_checked_at ?? null
    infoLoaded.value = true
  }

  function applyProgressEvent(evt: UpdateProgressEvent): void {
    progress.value = evt
    if (evt.phase === 'downloading') {
      status.value = 'downloading'
    } else if (evt.phase === 'installing') {
      status.value = 'installing'
    } else if (evt.phase === 'restarting') {
      status.value = 'restarting'
    }
  }

  async function bindProgressListener(): Promise<void> {
    if (unlistenProgress) return
    try {
      unlistenProgress = await hostClient.onAppUpdateProgress((evt) => {
        applyProgressEvent(evt)
      })
    } catch {
      // Non-fatal in browser preview environments.
    }
  }

  function disposeProgressListener(): void {
    if (unlistenProgress) {
      try {
        unlistenProgress()
      } catch {
        // Ignore cleanup errors.
      }
      unlistenProgress = null
    }
  }

  async function loadVersionInfo(): Promise<AppVersionInfo | null> {
    try {
      const info = await hostClient.appGetVersionInfo()
      applyVersionInfo(info)
      return info
    } catch {
      infoLoaded.value = true
      return null
    }
  }

  async function setAutoCheckOnStartup(enabled: boolean): Promise<boolean> {
    try {
      const saved = await hostClient.appUpdateSettings({ auto_check_on_startup: enabled })
      autoCheckOnStartup.value = saved.auto_check_on_startup
      skippedVersion.value = saved.skipped_version ?? null
      lastCheckedAt.value = saved.last_checked_at ?? null
      if (versionInfo.value) {
        versionInfo.value = {
          ...versionInfo.value,
          auto_check_on_startup: saved.auto_check_on_startup,
          skipped_version: saved.skipped_version ?? null,
          last_checked_at: saved.last_checked_at ?? null,
        }
      }
      return true
    } catch (err: unknown) {
      const workbench = useWorkbenchStore()
      errorMessage.value = formatHostError(err, workbench.locale)
      return false
    }
  }

  async function checkForUpdates(
    options: { silent?: boolean; forceIgnoreSkipped?: boolean } = {},
  ): Promise<UpdateCheckResult | null> {
    const silent = Boolean(options.silent)
    const forceIgnoreSkipped = options.forceIgnoreSkipped ?? !silent
    if (isBusy.value) return null

    const workbench = useWorkbenchStore()
    const notifications = useNotificationsStore()
    errorMessage.value = ''
    progress.value = null
    if (!silent) {
      status.value = 'checking'
    }

    try {
      const result = await hostClient.appCheckForUpdates(forceIgnoreSkipped)
      lastCheckedAt.value = result.checked_at
      if (versionInfo.value) {
        versionInfo.value = {
          ...versionInfo.value,
          last_checked_at: result.checked_at,
        }
      }

      if (result.status === 'available' && result.latest_version) {
        latestVersion.value = result.latest_version
        pubDate.value = result.pub_date ?? null
        releaseNotes.value = result.release_notes ?? null
        releaseUrl.value = result.release_url ?? releasesUrl.value
        status.value = 'available'

        if (silent) {
          notifications.notify({
            level: 'info',
            source: 'system',
            dedupeKey: `updater-available-${result.latest_version}`,
            title:
              workbench.locale === 'en-US'
                ? `Update available: v${result.latest_version}`
                : `发现新版本：v${result.latest_version}`,
            detail:
              workbench.locale === 'en-US'
                ? 'Open About MengDeck to view release notes and install.'
                : '可在「关于 MengDeck」中查看更新说明并一键安装。',
            durationMs: 7000,
            actions: [
              {
                id: 'open-update-modal',
                label: workbench.locale === 'en-US' ? 'View Update' : '查看更新',
                variant: 'primary',
                closeToast: true,
                onClick: () => {
                  workbench.setAboutModalOpen(true)
                },
              },
            ],
          })
        }
      } else if (result.status === 'available_skipped') {
        latestVersion.value = result.latest_version ?? null
        pubDate.value = result.pub_date ?? null
        releaseNotes.value = result.release_notes ?? null
        releaseUrl.value = result.release_url ?? releasesUrl.value
        if (!silent) {
          status.value = 'available'
        } else {
          status.value = 'idle'
        }
      } else {
        latestVersion.value = null
        pubDate.value = null
        releaseNotes.value = null
        releaseUrl.value = null
        status.value = silent ? 'idle' : 'up_to_date'
      }

      return result
    } catch (err: unknown) {
      if (silent && isOfflineLikeUpdaterError(err)) {
        status.value = 'idle'
        return null
      }
      const formatted = formatHostError(err, workbench.locale)
      errorMessage.value = formatted
      status.value = 'error'
      return null
    }
  }

  async function installUpdate(): Promise<boolean> {
    if (!hasAvailableUpdate.value || status.value === 'downloading' || status.value === 'installing') {
      return false
    }
    const workbench = useWorkbenchStore()
    errorMessage.value = ''
    progress.value = {
      phase: 'downloading',
      downloaded_bytes: 0,
      total_bytes: null,
      percent: 0,
    }
    status.value = 'downloading'
    try {
      await hostClient.appInstallUpdate()
      return true
    } catch (err: unknown) {
      errorMessage.value = formatHostError(err, workbench.locale)
      status.value = 'error'
      return false
    }
  }

  async function skipCurrentUpdate(): Promise<boolean> {
    const version = latestVersion.value
    if (!version) return false
    try {
      const saved = await hostClient.appUpdateSettings({ skipped_version: version })
      skippedVersion.value = saved.skipped_version ?? version
      if (versionInfo.value) {
        versionInfo.value = {
          ...versionInfo.value,
          skipped_version: saved.skipped_version ?? version,
        }
      }
      status.value = 'idle'
      latestVersion.value = null
      pubDate.value = null
      releaseNotes.value = null
      releaseUrl.value = null
      errorMessage.value = ''
      return true
    } catch (err: unknown) {
      const workbench = useWorkbenchStore()
      errorMessage.value = formatHostError(err, workbench.locale)
      return false
    }
  }

  async function openReleasesPage(): Promise<void> {
    const target = releaseUrl.value || releasesUrl.value
    try {
      await openExternalUrl(target)
    } catch {
      // Ignore external open errors in headless preview contexts.
    }
  }

  async function maybeAutoCheckOnStartup(): Promise<void> {
    if (autoCheckScheduled || !isTauriRuntime()) return
    autoCheckScheduled = true
    const info = await loadVersionInfo()
    if (!info || !info.auto_check_on_startup) return
    await checkForUpdates({ silent: true, forceIgnoreSkipped: false })
  }

  function resetStateForTests(): void {
    versionInfo.value = null
    status.value = 'idle'
    latestVersion.value = null
    releaseNotes.value = null
    pubDate.value = null
    releaseUrl.value = null
    progress.value = null
    errorMessage.value = ''
    autoCheckOnStartup.value = true
    skippedVersion.value = null
    lastCheckedAt.value = null
    infoLoaded.value = false
    autoCheckScheduled = false
  }

  return {
    versionInfo,
    status,
    latestVersion,
    releaseNotes,
    pubDate,
    releaseUrl,
    progress,
    errorMessage,
    autoCheckOnStartup,
    skippedVersion,
    lastCheckedAt,
    infoLoaded,
    currentVersion,
    releasesUrl,
    hasAvailableUpdate,
    isBusy,
    targetPlatformLabel,
    applyProgressEvent,
    bindProgressListener,
    disposeProgressListener,
    loadVersionInfo,
    setAutoCheckOnStartup,
    checkForUpdates,
    installUpdate,
    skipCurrentUpdate,
    openReleasesPage,
    maybeAutoCheckOnStartup,
    resetStateForTests,
  }
})
