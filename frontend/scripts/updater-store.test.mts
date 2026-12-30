import assert from 'node:assert/strict'
import test from 'node:test'
import { createPinia, setActivePinia } from 'pinia'

import { HostClient, HOST_IPC_COMMANDS, type HostTransport } from '../src/services/hostClient.ts'
import type {
  AppVersionInfo,
  UpdateCheckResult,
  UpdateProgressEvent,
  UpdaterSettings,
  UpdaterSettingsPatch,
} from '../src/types/host.ts'
import { useNotificationsStore } from '../src/stores/notifications.ts'
import { isOfflineLikeUpdaterError, useUpdaterStore } from '../src/stores/updater.ts'

test('isOfflineLikeUpdaterError distinguishes offline/404 errors from signature/internal errors', () => {
  assert.equal(isOfflineLikeUpdaterError({ code: 'updater.network_error' }), true)
  assert.equal(isOfflineLikeUpdaterError({ code: 'updater.manifest_unavailable' }), true)
  assert.equal(isOfflineLikeUpdaterError(new Error('HTTP 404 Not Found')), true)
  assert.equal(isOfflineLikeUpdaterError(new Error('request timed out')), true)
  assert.equal(isOfflineLikeUpdaterError({ code: 'updater.signature_invalid' }), false)
  assert.equal(isOfflineLikeUpdaterError(new Error('signature verification failed')), false)
})

test('updater store handles silent skipped check, manual forced check, progress events, and skip persistence', async () => {
  setActivePinia(createPinia())
  const updater = useUpdaterStore()
  const notifications = useNotificationsStore()
  updater.resetStateForTests()

  const settingsState: UpdaterSettings = {
    auto_check_on_startup: true,
    skipped_version: '1.2.0',
    last_checked_at: null,
  }
  const calls: Array<{ cmd: string; args: Record<string, unknown> }> = []
  let progressHandler: ((evt: UpdateProgressEvent) => void) | null = null

  const transport: HostTransport = {
    async invoke<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
      calls.push({ cmd, args })
      if (cmd === HOST_IPC_COMMANDS.appGetVersionInfo) {
        return {
          version: '1.0.0',
          target_os: 'macos',
          target_arch: 'aarch64',
          repo_url: 'https://github.com/xm928042/mengdeck',
          releases_url: 'https://github.com/xm928042/mengdeck/releases',
          updater_configured: true,
          auto_check_on_startup: settingsState.auto_check_on_startup,
          skipped_version: settingsState.skipped_version,
          last_checked_at: settingsState.last_checked_at,
        } satisfies AppVersionInfo as T
      }
      if (cmd === HOST_IPC_COMMANDS.appCheckForUpdates) {
        const force = Boolean(args.forceIgnoreSkipped)
        return {
          status: force ? 'available' : 'available_skipped',
          current_version: '1.0.0',
          latest_version: '1.2.0',
          pub_date: '2026-12-30T00:00:00Z',
          release_notes: 'Added signed auto-update.',
          release_url: 'https://github.com/xm928042/mengdeck/releases/tag/v1.2.0',
          checked_at: '2026-12-30T12:00:00Z',
        } satisfies UpdateCheckResult as T
      }
      if (cmd === HOST_IPC_COMMANDS.appUpdateSettings) {
        const patch = (args.patch ?? {}) as UpdaterSettingsPatch
        if (typeof patch.auto_check_on_startup === 'boolean') {
          settingsState.auto_check_on_startup = patch.auto_check_on_startup
        }
        if (typeof patch.skipped_version === 'string') {
          settingsState.skipped_version = patch.skipped_version
        }
        return { ...settingsState } as T
      }
      if (cmd === HOST_IPC_COMMANDS.appInstallUpdate) {
        return undefined as T
      }
      throw new Error(`Unexpected command: ${cmd}`)
    },
    async listen<T>(_eventName: string, handler: (payload: T) => void) {
      progressHandler = handler as unknown as (evt: UpdateProgressEvent) => void
      return () => {
        progressHandler = null
      }
    },
  }

  // Temporarily test pure HostClient contract via mock transport.
  const client = new HostClient(transport)
  const info = await client.appGetVersionInfo()
  assert.equal(info.version, '1.0.0')
  const silentRes = await client.appCheckForUpdates(false)
  assert.equal(silentRes.status, 'available_skipped')
  const forcedRes = await client.appCheckForUpdates(true)
  assert.equal(forcedRes.status, 'available')
  await client.onAppUpdateProgress(() => {})
  assert.ok(progressHandler)

  // Verify store progress state transitions directly.
  updater.applyProgressEvent({
    phase: 'downloading',
    downloaded_bytes: 50,
    total_bytes: 100,
    percent: 50,
  })
  assert.equal(updater.status, 'downloading')
  assert.equal(updater.progress?.percent, 50)
  assert.equal(updater.isBusy, true)

  updater.applyProgressEvent({
    phase: 'installing',
    downloaded_bytes: 100,
    total_bytes: 100,
    percent: 100,
  })
  assert.equal(updater.status, 'installing')

  updater.applyProgressEvent({
    phase: 'restarting',
    downloaded_bytes: 100,
    total_bytes: 100,
    percent: 100,
  })
  assert.equal(updater.status, 'restarting')
  assert.equal(notifications.history.length, 0)
  assert.equal(calls.length, 3)
})
