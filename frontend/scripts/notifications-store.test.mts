import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { createPinia, setActivePinia } from 'pinia'

import {
  HostClient,
  createBrowserDemoTransport,
} from '../src/services/hostClient.ts'
import { useCaptureStore } from '../src/stores/capture.ts'
import {
  MAX_NOTIFICATION_HISTORY,
  MAX_OCCURRENCE_TIMESTAMPS,
  MAX_VISIBLE_TOASTS,
  useNotificationsStore,
} from '../src/stores/notifications.ts'
import { useDebugStore } from '../src/stores/debug.ts'
import { PERSONAL_REQUEST_SCOPE, useRequestsStore } from '../src/stores/requests.ts'
import { useTabsStore } from '../src/stores/tabs.ts'
import { useUndoHistoryStore } from '../src/stores/undoHistory.ts'
import { useWorkbenchStore } from '../src/stores/workbench.ts'
import {
  buildTerminalProxyCommand,
  executeCopyTerminalProxyCmd,
  executeSwitchUpstreamToDirect,
} from '../src/utils/captureActions.ts'
import {
  notifyUndoableCaptureAction,
  notifyUndoableDebugHistoryAction,
  notifyUndoableTabAction,
  notifyUndoableTreeAction,
} from '../src/utils/undoNotifications.ts'

function setup() {
  setActivePinia(createPinia())
  const client = new HostClient(createBrowserDemoTransport())
  const notifications = useNotificationsStore()
  const workbench = useWorkbenchStore()
  const undoHistory = useUndoHistoryStore()
  const capture = useCaptureStore()
  const requests = useRequestsStore()
  const tabs = useTabsStore()
  const debug = useDebugStore()
  workbench.setClient(client)
  undoHistory.setClient(client)
  capture.setClient(client)
  requests.setClient(client)
  return { notifications, workbench, undoHistory, capture, requests, tabs, debug }
}

const dummyT = (key: string, params?: Record<string, string | number>) =>
  params ? `${key}:${JSON.stringify(params)}` : key

test('routes info/success to infoHistory and warning/error to issueHistory', () => {
  const { notifications } = setup()
  try {
    notifications.notify({ level: 'info', source: 'system', title: 'Info msg', durationMs: 0 })
    notifications.notify({ level: 'success', source: 'api', title: 'Saved ok', durationMs: 0 })
    notifications.notify({ level: 'warning', source: 'capture', title: 'HTTP only', durationMs: 0 })
    notifications.notify({ level: 'error', source: 'mock', title: 'Port failed', durationMs: 0 })

    assert.equal(notifications.infoHistory.length, 2)
    assert.equal(notifications.issueHistory.length, 2)
    assert.equal(notifications.infoHistory[0].title, 'Saved ok')
    assert.equal(notifications.issueHistory[0].title, 'Port failed')
    assert.equal(notifications.unreadInfoCount, 2)
    assert.equal(notifications.unreadIssueCount, 2)
  } finally {
    notifications.clearAllTimers()
  }
})

test('enforces MAX_VISIBLE_TOASTS=3 and MAX_NOTIFICATION_HISTORY=200 LRU bounds', () => {
  const { notifications } = setup()
  try {
    for (let i = 1; i <= MAX_NOTIFICATION_HISTORY + 15; i += 1) {
      notifications.notify({
        level: 'info',
        source: 'system',
        title: `msg-${i}`,
        durationMs: 0,
      })
    }
    assert.equal(notifications.history.length, MAX_NOTIFICATION_HISTORY)
    assert.equal(notifications.history[0].title, `msg-${MAX_NOTIFICATION_HISTORY + 15}`)
    assert.equal(notifications.toasts.length, MAX_VISIBLE_TOASTS)
    assert.equal(notifications.toasts[0].title, `msg-${MAX_NOTIFICATION_HISTORY + 13}`)
  } finally {
    notifications.clearAllTimers()
  }
})

test('supports pauseToast, resumeToast, and manual dismissToast', async () => {
  const { notifications } = setup()
  try {
    notifications.notify({
      level: 'info',
      source: 'api',
      title: 'Auto dismiss test',
      durationMs: 120,
    })
    assert.equal(notifications.toasts.length, 1)
    const id = notifications.toasts[0].id

    notifications.pauseToast(id)
    assert.equal(notifications.toasts[0].paused, true)
    await new Promise((resolve) => setTimeout(resolve, 180))
    assert.equal(notifications.toasts.length, 1, 'Paused toast must stay visible')

    notifications.resumeToast(id)
    assert.equal(notifications.toasts[0].paused, false)
    await new Promise((resolve) => setTimeout(resolve, 320))
    assert.equal(notifications.toasts.length, 0, 'Resumed toast should auto-dismiss')

    notifications.notify({ level: 'success', source: 'mock', title: 'Manual close', durationMs: 0 })
    notifications.dismissToast(notifications.toasts[0].id)
    assert.equal(notifications.toasts.length, 0)
  } finally {
    notifications.clearAllTimers()
  }
})

test('3A pulse state machine: pulses on unseen issues, stops when opening issues tab, re-pulses on new issue', () => {
  const { notifications, workbench } = setup()
  try {
    notifications.notify({ level: 'info', source: 'api', title: 'Normal info', durationMs: 0 })
    assert.equal(notifications.pulsing, false, 'Info notifications must not trigger issue pulse')

    notifications.notify({ level: 'error', source: 'mock', title: 'First error', durationMs: 0 })
    assert.equal(notifications.pulsing, true)
    assert.equal(notifications.totalIssueBadgeCount, 1)

    // Opening info tab alone should NOT silence issue pulse or auto-clear unread counts.
    notifications.openDrawer('info')
    assert.equal(notifications.pulsing, true)
    assert.equal(notifications.unreadInfoCount, 1)

    // Switching to issues tab silences pulse while keeping unread counts explicit.
    notifications.setActiveTab('issues')
    assert.equal(notifications.pulsing, false)
    assert.equal(notifications.unreadIssueCount, 1)
    assert.equal(workbench.parseErrorDrawerOpen, true)

    // Explicit markTabRead clears unread for issues tab only.
    notifications.markTabRead('issues')
    assert.equal(notifications.unreadIssueCount, 0)
    assert.equal(notifications.unreadInfoCount, 1)

    // Explicit markItemRead clears a single info entry.
    notifications.markItemRead(notifications.infoHistory[0].id)
    assert.equal(notifications.unreadInfoCount, 0)

    notifications.closeDrawer()
    assert.equal(workbench.parseErrorDrawerOpen, false)

    // A new warning re-triggers pulse and increments unread.
    notifications.notify({ level: 'warning', source: 'capture', title: 'New warning', durationMs: 0 })
    assert.equal(notifications.pulsing, true)
    assert.equal(notifications.unreadIssueCount, 1)
  } finally {
    notifications.clearAllTimers()
  }
})

test('2A live issues dedupe by signature, clear when resolved, and re-toast on recurrence', () => {
  const { notifications } = setup()
  try {
    const issue = {
      key: 'capture_sysproxy_off',
      signature: '127.0.0.1:8888',
      level: 'info' as const,
      source: 'capture' as const,
      title: 'System proxy off',
      shouldToast: true,
      durationMs: 0,
    }

    notifications.syncLiveIssues([issue])
    assert.equal(notifications.activeLiveIssueCount, 1)
    assert.equal(notifications.toasts.length, 1)
    assert.equal(notifications.pulsing, true)

    // Acknowledge in drawer.
    notifications.openDrawer('issues')
    assert.equal(notifications.pulsing, false)
    notifications.closeDrawer()
    notifications.dismissToast(notifications.toasts[0].id)

    // Re-syncing identical signature must NOT re-toast or re-pulse.
    notifications.syncLiveIssues([issue])
    assert.equal(notifications.toasts.length, 0)
    assert.equal(notifications.pulsing, false)

    // Issue resolves -> pruned.
    notifications.syncLiveIssues([])
    assert.equal(notifications.activeLiveIssueCount, 0)
    assert.deepEqual(notifications.emittedLiveKeys, {})

    // Issue recurs -> toasts and pulses again.
    notifications.syncLiveIssues([issue])
    assert.equal(notifications.activeLiveIssueCount, 1)
    assert.equal(notifications.toasts.length, 1)
    assert.equal(notifications.pulsing, true)
  } finally {
    notifications.clearAllTimers()
  }
})

test('preserves undoHistory.toast and capture.notice compatibility while forwarding to notifications', () => {
  const { notifications, undoHistory, capture } = setup()
  try {
    undoHistory.showUndoToast('danger', 'Undo failed', 0)
    assert.equal(undoHistory.toast?.tone, 'danger')
    assert.equal(undoHistory.toast?.text, 'Undo failed')
    assert.equal(notifications.issueHistory.length, 1)
    assert.equal(notifications.issueHistory[0].title, 'Undo failed')
    undoHistory.dismissToast()

    capture.setNotice('success', 'Proxy started')
    assert.equal(capture.notice?.tone, 'success')
    assert.equal(capture.notice?.text, 'Proxy started')
    assert.equal(notifications.infoHistory.length, 1)
    assert.equal(notifications.infoHistory[0].source, 'capture')
    assert.equal(notifications.infoHistory[0].title, 'Proxy started')
  } finally {
    notifications.clearAllTimers()
  }
})

test('captureActions execute without mounted capture component and emit notifications', async () => {
  const { notifications, capture, workbench } = setup()
  try {
    const cmd = buildTerminalProxyCommand('127.0.0.1', 8888)
    assert.equal(
      cmd,
      'export HTTP_PROXY=http://127.0.0.1:8888 HTTPS_PROXY=http://127.0.0.1:8888 http_proxy=http://127.0.0.1:8888 https_proxy=http://127.0.0.1:8888',
    )

    let copied = ''
    const copiedOk = await executeCopyTerminalProxyCmd(dummyT, {
      capture,
      workbench,
      notifications,
      writeClipboard: async (text) => {
        copied = text
      },
    })
    assert.equal(copiedOk, true)
    assert.ok(copied.includes("export HTTP_PROXY='http://127.0.0.1:8888'"))
    assert.ok(copied.includes("export HTTPS_PROXY='http://127.0.0.1:8888'"))
    assert.ok(copied.includes("export NO_PROXY='localhost,127.0.0.1,::1'"))
    assert.ok(copied.includes('export SSL_CERT_FILE='))
    assert.ok(copied.includes('export REQUESTS_CA_BUNDLE='))
    assert.ok(copied.includes('export NODE_EXTRA_CA_CERTS='))
    assert.ok(copied.includes('export CURL_CA_BUNDLE='))
    assert.ok(copied.includes('export DENO_CERT='))
    assert.equal(notifications.infoHistory[0].title, 'capture.toast.envCmdCopied')

    const switched = await executeSwitchUpstreamToDirect(dummyT, {
      capture,
      workbench,
      notifications,
    })
    assert.equal(typeof switched, 'boolean')
    assert.ok(notifications.history.length >= 2)
  } finally {
    notifications.clearAllTimers()
  }
})

test('undoable notifications execute exact-entry undo, consume action button, and block stale undo', async () => {
  const { notifications, undoHistory, requests, tabs, debug, capture } = setup()
  try {
    // 1. Tree undo + stale guard
    const req1 = requests.createDefaultSavedRequest('http', 'orders')
    req1.id = 'req-u-1'
    req1.name = 'Order One'
    const req2 = requests.createDefaultSavedRequest('http', 'orders')
    req2.id = 'req-u-2'
    req2.name = 'Order Two'
    requests.upsertRequest(req1)
    requests.upsertRequest(req2)

    const before1 = requests.captureTreeSnapshot()
    requests.deleteRequest('req-u-1')
    const entry1 = undoHistory.recordTreeMutation(
      PERSONAL_REQUEST_SCOPE,
      before1,
      requests.captureTreeSnapshot(),
      'undo.deleteRequest',
    )
    const notif1 = notifyUndoableTreeAction(
      dummyT,
      { title: 'Deleted req1', entryId: entry1 },
      { notifications, undoHistory, capture },
    )
    assert.equal(notif1.actions?.[0]?.id, 'undo')

    const before2 = requests.captureTreeSnapshot()
    requests.deleteRequest('req-u-2')
    const entry2 = undoHistory.recordTreeMutation(
      PERSONAL_REQUEST_SCOPE,
      before2,
      requests.captureTreeSnapshot(),
      'undo.deleteRequest',
    )
    const notif2 = notifyUndoableTreeAction(
      dummyT,
      { title: 'Deleted req2', entryId: entry2 },
      { notifications, undoHistory, capture },
    )

    // Clicking stale notif1 undo must NOT undo req2 and must consume button + warn unavailable.
    await notif1.actions![0].onClick()
    assert.equal(requests.activeRequests.length, 0)
    assert.equal(notif1.actions, undefined)
    assert.equal(notifications.history[0].title, 'notifications.undoUnavailable')

    // Clicking latest notif2 undo restores req2 and consumes button.
    await notif2.actions![0].onClick()
    assert.equal(requests.activeRequests.length, 1)
    assert.equal(requests.activeRequests[0].id, 'req-u-2')
    assert.equal(notif2.actions, undefined)

    // 2. Debug history undo
    const histRec = {
      id: 'hist-1',
      workspace_id: null,
      protocol: 'http' as const,
      method: 'GET',
      url: 'https://example.com/a',
      status: 200,
      duration_ms: 12,
      request_json: '{}',
      response_json: '{}',
      created_at: Date.now(),
    }
    const hEntryId = undoHistory.recordDebugHistoryDeletion(null, [histRec], 'undo.deleteHistory')
    const hNotif = notifyUndoableDebugHistoryAction(
      dummyT,
      { title: 'Deleted history', entryId: hEntryId },
      { notifications, undoHistory, capture },
    )
    await hNotif.actions![0].onClick()
    assert.equal(hNotif.actions, undefined)

    // 3. Tab undo
    const tab = tabs.openQuickRequestTab('http')
    const st = debug.ensureTabState(tab.id)
    st.url = 'https://example.com/before'
    undoHistory.initTabBaseline(tab.id, {
      fields: {
        protocol: 'http',
        method: 'GET',
        url: 'https://example.com/before',
        pathParams: [],
        params: [],
        headers: [],
        disabledAutoHeaders: [],
        auth: { kind: 'none' },
        bodyMode: 'none',
        bodyText: '',
        urlencodedRows: [],
        multipartRows: [],
        graphqlQuery: '',
        graphqlVariablesJson: '{}',
        grpcService: '',
        grpcMethod: '',
        grpcCallType: 'unary',
        grpcMessageJson: '{}',
        extractRules: [],
        settings: {
          follow_redirects: true,
          max_redirects: 5,
          timeout_ms: 15000,
          insecure_tls: false,
          preserve_header_case: false,
        },
      },
      assertions: [],
      tabTitle: tab.title,
      tabProtocol: 'http',
      tabMethod: 'GET',
    })
    st.url = ''
    const tEntryId = undoHistory.recordTabEdit(
      tab.id,
      {
        fields: {
          protocol: 'http',
          method: 'GET',
          url: '',
          pathParams: [],
          params: [],
          headers: [],
          disabledAutoHeaders: [],
          auth: { kind: 'none' },
          bodyMode: 'none',
          bodyText: '',
          urlencodedRows: [],
          multipartRows: [],
          graphqlQuery: '',
          graphqlVariablesJson: '{}',
          grpcService: '',
          grpcMethod: '',
          grpcCallType: 'unary',
          grpcMessageJson: '{}',
          extractRules: [],
          settings: {
            follow_redirects: true,
            max_redirects: 5,
            timeout_ms: 15000,
            insecure_tls: false,
            preserve_header_case: false,
          },
        },
        assertions: [],
        tabTitle: tab.title,
        tabProtocol: 'http',
        tabMethod: 'GET',
      },
      { labelKey: 'undo.clearParams', discrete: true },
    )
    assert.ok(tEntryId !== null)
    const tNotif = notifyUndoableTabAction(
      dummyT,
      { title: 'Cleared params', tabId: tab.id, entryId: tEntryId },
      { notifications, undoHistory, capture },
    )
    await tNotif.actions![0].onClick()
    assert.equal(debug.getTabState(tab.id)?.url, 'https://example.com/before')
    assert.equal(tNotif.actions, undefined)

    // 4. Capture undo revision guard (color mark step)
    const revBefore = capture.undoRevision
    capture.setHostColor('api.example.com', 'red')
    assert.ok(capture.undoRevision > revBefore)
    const cRev1 = capture.undoRevision
    const cNotif1 = notifyUndoableCaptureAction(
      dummyT,
      { title: 'Marked host red', expectedRevision: cRev1 },
      { notifications, undoHistory, capture },
    )
    // Supersede with another mark
    capture.setHostColor('api.example.com', 'blue')
    const cRev2 = capture.undoRevision
    assert.ok(cRev2 > cRev1)
    const cNotif2 = notifyUndoableCaptureAction(
      dummyT,
      { title: 'Marked host blue', expectedRevision: cRev2 },
      { notifications, undoHistory, capture },
    )

    // Clicking stale capture undo must leave blue color intact
    await cNotif1.actions![0].onClick()
    assert.equal(capture.getHostColor('api.example.com'), 'blue')
    assert.equal(cNotif1.actions, undefined)

    // Clicking current capture undo reverts back to red
    await cNotif2.actions![0].onClick()
    assert.equal(capture.getHostColor('api.example.com'), 'red')
    assert.equal(cNotif2.actions, undefined)
  } finally {
    notifications.clearAllTimers()
  }
})

test('supports bank and scenarios sources and verifies full-app notification migration', () => {
  const { notifications } = setup()
  try {
    notifications.notify({ level: 'success', source: 'bank', title: 'Bank saved', durationMs: 0 })
    notifications.notify({ level: 'error', source: 'scenarios', title: 'Scenario failed', durationMs: 0 })
    assert.equal(notifications.infoHistory[0].source, 'bank')
    assert.equal(notifications.issueHistory[0].source, 'scenarios')

    const migratedFiles = [
      '../src/components/api/ResponseInspectorPane.vue',
      '../src/components/workbench/RequestCollectionSidebar.vue',
      '../src/components/api/AuthEditor.vue',
      '../src/components/api/ProtocolBodyEditor.vue',
      '../src/components/api/RequestSettingsEditor.vue',
      '../src/components/api/MockRulesEditor.vue',
      '../src/components/bank/DataBankWorkbenchPane.vue',
      '../src/components/scenarios/ScenarioWorkbenchPane.vue',
      '../src/components/load/LoadRunnerWorkbenchPane.vue',
      '../src/components/sync/SyncWorkbenchPane.vue',
      '../src/components/traffic/LiveTrafficDrawer.vue',
      '../src/components/mock/MockProjectListView.vue',
      '../src/components/modals/SettingsModal.vue',
      '../src/components/modals/EnvironmentManagerModal.vue',
      '../src/components/modals/ImportExportModal.vue',
      '../src/components/modals/AboutModal.vue',
    ]
    for (const rel of migratedFiles) {
      const src = readFileSync(new URL(rel, import.meta.url), 'utf8')
      assert.ok(src.includes('useNotificationsStore'), `Expected useNotificationsStore in ${rel}`)
    }
    const respSrc = readFileSync(
      new URL('../src/components/api/ResponseInspectorPane.vue', import.meta.url),
      'utf8',
    )
    assert.equal(respSrc.includes('class="response-banner"'), false)
    assert.equal(respSrc.includes('class="saved-file-notice"'), false)
  } finally {
    notifications.clearAllTimers()
  }
})

test('aggregates duplicate history entries with count and reuses matching active toast', () => {
  const { notifications } = setup()
  try {
    for (let i = 0; i < 5; i += 1) {
      notifications.notify({
        level: 'error',
        source: 'api',
        title: 'Invalid URL',
        detail: 'GET bad-url',
        durationMs: 0,
      })
    }
    assert.equal(notifications.issueHistory.length, 1)
    assert.equal(notifications.issueHistory[0].count, 5)
    assert.equal(notifications.issueHistory[0].occurrences.length, 5)
    assert.ok(notifications.issueHistory[0].occurrences[0] >= notifications.issueHistory[0].occurrences[4])
    assert.equal(notifications.toasts.length, 1)
    assert.equal(notifications.unreadIssueCount, 1)

    for (let i = 0; i < MAX_OCCURRENCE_TIMESTAMPS + 10; i += 1) {
      notifications.notify({
        level: 'error',
        source: 'api',
        title: 'Invalid URL',
        detail: 'GET bad-url',
        durationMs: 0,
      })
    }
    assert.equal(notifications.issueHistory[0].count, MAX_OCCURRENCE_TIMESTAMPS + 15)
    assert.equal(notifications.issueHistory[0].occurrences.length, MAX_OCCURRENCE_TIMESTAMPS)

    // Mark read then trigger duplicate again -> becomes unread again
    notifications.markItemRead(notifications.issueHistory[0].id)
    assert.equal(notifications.unreadIssueCount, 0)
    notifications.notify({
      level: 'error',
      source: 'api',
      title: 'Invalid URL',
      detail: 'GET bad-url',
      durationMs: 0,
    })
    assert.equal(notifications.unreadIssueCount, 1)
  } finally {
    notifications.clearAllTimers()
  }
})

test('openDrawer prioritizes issues tab even after issues are marked read', () => {
  const { notifications } = setup()
  try {
    // Empty -> defaults to primary tab ('issues')
    notifications.openDrawer()
    assert.equal(notifications.activeTab, 'issues')
    notifications.closeDrawer()

    // Info only -> opens 'info'
    notifications.notify({ level: 'success', source: 'api', title: 'Saved', durationMs: 0 })
    notifications.openDrawer()
    assert.equal(notifications.activeTab, 'info')
    notifications.closeDrawer()

    // Issue exists -> opens 'issues', keeps unread until explicitly marked read, and STILL opens 'issues' after being read
    notifications.notify({ level: 'warning', source: 'mock', title: 'Cloud load warn', durationMs: 0 })
    notifications.openDrawer()
    assert.equal(notifications.activeTab, 'issues')
    assert.equal(notifications.unreadIssueCount, 1)
    notifications.markTabRead('issues')
    assert.equal(notifications.unreadIssueCount, 0)
    notifications.closeDrawer()

    notifications.openDrawer()
    assert.equal(notifications.activeTab, 'issues')
  } finally {
    notifications.clearAllTimers()
  }
})

test('all Vue <script setup> watch()/watchEffect() sources avoid TDZ references to later const/let declarations', () => {
  const srcRoot = fileURLToPath(new URL('../src', import.meta.url))
  const vueFiles: string[] = []
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isDirectory()) walk(full)
      else if (entry.name.endsWith('.vue')) vueFiles.push(full)
    }
  }
  walk(srcRoot)
  assert.ok(vueFiles.length > 0, 'Expected Vue files under src/')

  const violations: string[] = []
  for (const file of vueFiles) {
    const src = readFileSync(file, 'utf8')
    const m = src.match(/<script\s+setup[^>]*>([\s\S]*?)<\/script>/)
    if (!m) continue
    const lines = m[1].split('\n')
    const declLine = new Map<string, number>()
    lines.forEach((line, idx) => {
      const dm = line.match(/^(?:const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::|=)/)
      if (dm && !declLine.has(dm[1])) declLine.set(dm[1], idx + 1)
    })

    for (let i = 0; i < lines.length; i += 1) {
      if (!/^\s*watch(?:Effect)?\s*\(/.test(lines[i])) continue
      let chunk = ''
      let depth = 0
      let started = false
      let endLine = i
      for (let j = i; j < Math.min(i + 40, lines.length); j += 1) {
        for (const ch of lines[j]) {
          if (ch === '(') {
            depth += 1
            started = true
          } else if (ch === ')') {
            depth -= 1
          }
          chunk += ch
          if (started && depth === 0) break
        }
        chunk += '\n'
        endLine = j
        if (started && depth === 0) break
      }

      const isWatchEffect = /^\s*watchEffect\s*\(/.test(lines[i])
      const isImmediate = isWatchEffect || /immediate\s*:\s*true/.test(chunk)
      let sourceSlice = chunk
      if (!isWatchEffect) {
        let d = 0
        sourceSlice = ''
        for (const ch of chunk) {
          if (ch === '(' || ch === '[' || ch === '{') d += 1
          else if (ch === ')' || ch === ']' || ch === '}') d -= 1
          else if (ch === ',' && d === 1) break
          if (d >= 1) sourceSlice += ch
        }
      }

      const checkText = isImmediate ? chunk : sourceSlice
      const checkEndLine = isImmediate ? endLine + 1 : i + 1
      const idents = checkText.match(/(?<![.$\w])[A-Za-z_$][A-Za-z0-9_$]*/g) ?? []
      for (const id of new Set(idents)) {
        const dl = declLine.get(id)
        if (dl && dl > checkEndLine) {
          violations.push(`${relative(srcRoot, file)}:${i + 1} references "${id}" declared at line ${dl}`)
        }
      }
    }
  }

  assert.deepEqual(violations, [], `Found Vue setup TDZ watch references:\n${violations.join('\n')}`)
})

test('App.vue loads TrafficCaptureWorkbenchPane statically and wraps main/sidebar in ModuleErrorBoundary', () => {
  const appSrc = readFileSync(new URL('../src/App.vue', import.meta.url), 'utf8')
  assert.equal(appSrc.includes('defineAsyncComponent'), false)
  assert.ok(appSrc.includes("import TrafficCaptureWorkbenchPane from './components/capture/TrafficCaptureWorkbenchPane.vue'"))
  assert.ok(appSrc.includes('<ModuleErrorBoundary'))
})
