import { useCaptureStore } from '../stores/capture.ts'
import { useNotificationsStore } from '../stores/notifications.ts'
import { useWorkbenchStore } from '../stores/workbench.ts'
import { formatHostError } from './hostError.ts'

export type CaptureTranslateFn = (key: string, params?: Record<string, string | number>) => string

export interface CaptureActionDeps {
  capture?: ReturnType<typeof useCaptureStore>
  workbench?: ReturnType<typeof useWorkbenchStore>
  notifications?: ReturnType<typeof useNotificationsStore>
  writeClipboard?: (text: string) => Promise<void>
}

function resolveDeps(deps?: CaptureActionDeps) {
  return {
    capture: deps?.capture ?? useCaptureStore(),
    workbench: deps?.workbench ?? useWorkbenchStore(),
    notifications: deps?.notifications ?? useNotificationsStore(),
  }
}

export async function executeStartAndEnableSystemProxy(
  t: CaptureTranslateFn,
  deps?: CaptureActionDeps,
): Promise<boolean> {
  const { capture, workbench, notifications } = resolveDeps(deps)
  const ok = await capture.setSystemProxy(true)
  if (!ok && capture.lastError) {
    notifications.notify({
      level: 'error',
      source: 'capture',
      title: formatHostError(capture.lastError, workbench.locale),
    })
    return false
  }
  notifications.notify({
    level: 'success',
    source: 'capture',
    title: t('capture.toast.sysProxyEnabled'),
  })
  return true
}

export async function executeSwitchUpstreamToDirect(
  t: CaptureTranslateFn,
  deps?: CaptureActionDeps,
): Promise<boolean> {
  const { capture, workbench, notifications } = resolveDeps(deps)
  const ok = await capture.switchUpstreamToDirect()
  if (!ok && capture.lastError) {
    notifications.notify({
      level: 'error',
      source: 'capture',
      title: formatHostError(capture.lastError, workbench.locale),
    })
    return false
  }
  notifications.notify({
    level: 'success',
    source: 'capture',
    title: t('capture.toast.switchedToDirect'),
  })
  return true
}

export async function executeRedetectUpstream(
  t: CaptureTranslateFn,
  deps?: CaptureActionDeps,
): Promise<void> {
  const { capture, workbench, notifications } = resolveDeps(deps)
  const found = await capture.detectUpstreamProxy()
  if (capture.lastError) {
    notifications.notify({
      level: 'error',
      source: 'capture',
      title: formatHostError(capture.lastError, workbench.locale),
    })
    return
  }
  if (!found) {
    notifications.notify({
      level: 'success',
      source: 'capture',
      title: t('capture.toast.upstreamClearedDirect'),
    })
    return
  }
  try {
    const probe = await capture.probeUpstreamProxy(null)
    if (probe.reachable) {
      notifications.notify({
        level: 'success',
        source: 'capture',
        title: t('capture.sysProxy.detectedUpstream', { proxy: found }),
      })
    } else {
      notifications.notify({
        level: 'warning',
        source: 'capture',
        title: t('capture.toast.upstreamStillUnreachable', { proxy: found }),
      })
    }
  } catch (err: unknown) {
    notifications.notify({
      level: 'warning',
      source: 'capture',
      title: formatHostError(err, workbench.locale),
    })
  }
}

export async function executeLaunchCaptureBrowser(
  t: CaptureTranslateFn,
  deps?: CaptureActionDeps,
): Promise<string | null> {
  const { capture, workbench, notifications } = resolveDeps(deps)
  const name = await capture.launchCaptureBrowser()
  if (!name && capture.lastError) {
    notifications.notify({
      level: 'error',
      source: 'capture',
      title: formatHostError(capture.lastError, workbench.locale),
    })
    return null
  }
  notifications.notify({
    level: 'success',
    source: 'capture',
    title: t('capture.toast.browserLaunched', { name: name ?? 'Browser' }),
  })
  return name
}

export async function executeLaunchCaptureTerminal(
  t: CaptureTranslateFn,
  deps?: CaptureActionDeps,
): Promise<string | null> {
  const { capture, workbench, notifications } = resolveDeps(deps)
  const name = await capture.launchCaptureTerminal()
  if (!name && capture.lastError) {
    notifications.notify({
      level: 'error',
      source: 'capture',
      title: formatHostError(capture.lastError, workbench.locale),
    })
    return null
  }
  notifications.notify({
    level: 'success',
    source: 'capture',
    title: t('capture.toast.terminalLaunched', { name: name ?? 'Terminal' }),
  })
  return name
}

export function buildTerminalProxyCommand(bindHost: string, port: number): string {
  const proxyUrl = `http://${bindHost}:${port}`
  return `export HTTP_PROXY=${proxyUrl} HTTPS_PROXY=${proxyUrl} http_proxy=${proxyUrl} https_proxy=${proxyUrl}`
}

async function copyTextFallback(text: string): Promise<void> {
  if (typeof document === 'undefined') {
    throw new Error('Clipboard API unavailable')
  }
  const textarea = document.createElement('textarea')
  textarea.value = text
  textarea.setAttribute('readonly', 'true')
  textarea.style.position = 'fixed'
  textarea.style.opacity = '0'
  document.body.appendChild(textarea)
  textarea.select()
  try {
    const ok = document.execCommand('copy')
    if (!ok) throw new Error('execCommand copy failed')
  } finally {
    document.body.removeChild(textarea)
  }
}

export async function executeApplyTunUpstream(
  proxyUrl: string,
  t: CaptureTranslateFn,
  deps?: CaptureActionDeps,
): Promise<boolean> {
  const { capture, workbench, notifications } = resolveDeps(deps)
  const ok = await capture.applyDetectedTunUpstream(proxyUrl)
  if (!ok && capture.lastError) {
    notifications.notify({
      level: 'error',
      source: 'capture',
      title: formatHostError(capture.lastError, workbench.locale),
    })
    return false
  }
  notifications.notify({
    level: 'success',
    source: 'capture',
    title: t('capture.toast.tunUpstreamApplied', { proxy: proxyUrl }),
  })
  return true
}

export async function executeCopyTerminalProxyCmd(
  t: CaptureTranslateFn,
  deps?: CaptureActionDeps,
): Promise<boolean> {
  const { capture, workbench, notifications } = resolveDeps(deps)
  const cmd =
    (await capture.getTerminalEnvCommand()) ??
    buildTerminalProxyCommand(capture.status.bind_host, capture.status.port)
  try {
    if (deps?.writeClipboard) {
      await deps.writeClipboard(cmd)
    } else if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(cmd)
    } else {
      await copyTextFallback(cmd)
    }
    notifications.notify({
      level: 'success',
      source: 'capture',
      title: t('capture.toast.envCmdCopied'),
    })
    return true
  } catch (err: unknown) {
    notifications.notify({
      level: 'error',
      source: 'capture',
      title: formatHostError(err, workbench.locale),
    })
    return false
  }
}

export async function executeRecheckCaTrust(
  t: CaptureTranslateFn,
  deps?: CaptureActionDeps,
): Promise<void> {
  const { capture, workbench, notifications } = resolveDeps(deps)
  await capture.checkCaTrust()
  if (capture.lastError) {
    notifications.notify({
      level: 'error',
      source: 'capture',
      title: formatHostError(capture.lastError, workbench.locale),
    })
    return
  }
  if (capture.status.https_mitm_active) {
    notifications.notify({
      level: 'success',
      source: 'capture',
      title: t('notifications.caTrustActiveToast'),
    })
  } else {
    notifications.notify({
      level: 'warning',
      source: 'capture',
      title: t('notifications.caTrustStillInactiveToast'),
    })
  }
}

export async function executeRestoreStaleProxy(
  t: CaptureTranslateFn,
  deps?: CaptureActionDeps,
): Promise<boolean> {
  const { capture, workbench, notifications } = resolveDeps(deps)
  const ok = await capture.restoreStaleProxy()
  if (!ok && capture.lastError) {
    notifications.notify({
      level: 'error',
      source: 'capture',
      title: formatHostError(capture.lastError, workbench.locale),
    })
    return false
  }
  notifications.notify({
    level: 'success',
    source: 'capture',
    title: t('notifications.staleProxyRestoredToast'),
  })
  return true
}

export async function executeDismissStaleProxy(
  t: CaptureTranslateFn,
  deps?: CaptureActionDeps,
): Promise<void> {
  const { capture, workbench, notifications } = resolveDeps(deps)
  await capture.dismissStaleProxy()
  if (capture.lastError) {
    notifications.notify({
      level: 'error',
      source: 'capture',
      title: formatHostError(capture.lastError, workbench.locale),
    })
    return
  }
  notifications.notify({
    level: 'info',
    source: 'capture',
    title: t('notifications.staleProxyDismissedToast'),
  })
}

export function openCaptureSettings(deps?: CaptureActionDeps): void {
  const { workbench } = resolveDeps(deps)
  workbench.openSettingsModal('capture')
}

export function openCaptureCertGuide(deps?: CaptureActionDeps): void {
  const { capture } = resolveDeps(deps)
  capture.certGuideOpen = true
}

export function navigateToCapture(deps?: CaptureActionDeps): void {
  const { workbench } = resolveDeps(deps)
  workbench.setActiveModule('traffic_capture')
}
