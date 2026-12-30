import assert from 'node:assert/strict'
import test from 'node:test'
import { createPinia, setActivePinia } from 'pinia'

import {
  HostClient,
  createBrowserDemoTransport,
  HOST_IPC_COMMANDS,
  type HostTransport,
} from '../src/services/hostClient.ts'
import { useDebugStore } from '../src/stores/debug.ts'
import { PERSONAL_REQUEST_SCOPE, useRequestsStore } from '../src/stores/requests.ts'
import { useStorageStore } from '../src/stores/storage.ts'
import { useSyncStore } from '../src/stores/sync.ts'
import { useTabsStore } from '../src/stores/tabs.ts'
import { useUndoHistoryStore } from '../src/stores/undoHistory.ts'
import { useWorkspaceStore } from '../src/stores/workspace.ts'
import type {
  EnvironmentSpec,
  PersonalRequestsSnapshot,
  SavedRequestSpec,
  WorkspaceParseError,
} from '../src/types/host.ts'
import { resolveActiveParseErrors } from '../src/utils/parseErrorScope.ts'

function setup() {
  setActivePinia(createPinia())
  const demo = createBrowserDemoTransport()
  let remoteCollection: PersonalRequestsSnapshot = {
    requests: [],
    directories: [],
    parse_errors: [],
  }
  let remotePersonalEnvs: EnvironmentSpec[] = []
  const calls: string[] = []

  const transport: HostTransport = {
    async invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
      calls.push(cmd)
      if (cmd === HOST_IPC_COMMANDS.personalRequestList) {
        return structuredClone(remoteCollection) as T
      }
      if (cmd === HOST_IPC_COMMANDS.personalEnvList) {
        return { environments: structuredClone(remotePersonalEnvs), parse_errors: [] } as T
      }
      if (cmd === HOST_IPC_COMMANDS.personalRequestSaveAll) {
        const res = await demo.invoke<PersonalRequestsSnapshot>(cmd, args)
        remoteCollection = structuredClone(res)
        return res as T
      }
      if (cmd === HOST_IPC_COMMANDS.personalSyncCommitPush) {
        return {
          synced: true,
          conflict: false,
          revision: 'rev-2',
          base_hashes: {},
          space: {
            requests: remoteCollection.requests,
            environments: [],
            bank: { datasources: [], sets: [] },
            updated_at: '2026-12-29T00:00:00Z',
          },
          plan: null,
          error: null,
        } as T
      }
      return demo.invoke<T>(cmd, args)
    },
    createChannel: demo.createChannel,
    listen: demo.listen,
  }

  const client = new HostClient(transport)
  const workspace = useWorkspaceStore()
  const requests = useRequestsStore()
  const tabs = useTabsStore()
  const debug = useDebugStore()
  const sync = useSyncStore()
  const storage = useStorageStore()
  const undoHistory = useUndoHistoryStore()
  workspace.setClient(client)
  requests.setClient(client)
  sync.setClient(client)
  storage.setClient(client)
  undoHistory.setClient(client)

  return {
    workspace,
    requests,
    tabs,
    debug,
    sync,
    storage,
    undoHistory,
    calls,
    setRemoteCollection(next: PersonalRequestsSnapshot) {
      remoteCollection = structuredClone(next)
    },
    setRemotePersonalEnvs(next: EnvironmentSpec[]) {
      remotePersonalEnvs = structuredClone(next)
    },
  }
}

test('cold start without Mock project loads and persists local personal request tree', async () => {
  const { workspace, requests, tabs, setRemoteCollection, calls } = setup()
  assert.equal(workspace.activeWorkspaceId, null)

  const seeded: SavedRequestSpec = {
    ...requests.createDefaultSavedRequest('http', 'orders'),
    id: 'req-seed-1',
    name: 'Seeded Order List',
    url: 'https://api.example.com/orders',
  }
  setRemoteCollection({
    requests: [seeded],
    directories: ['orders', 'empty-dir'],
    parse_errors: [],
  })

  const loaded = await requests.loadPersonalCollection(true)
  assert.equal(loaded.length, 1)
  assert.equal(requests.loaded, true)
  assert.deepEqual(requests.activeDirectories, ['orders', 'empty-dir'])

  const tab = tabs.openRequestTab(PERSONAL_REQUEST_SCOPE, loaded[0])
  assert.equal(tab.workspaceId, PERSONAL_REQUEST_SCOPE)

  assert.equal(requests.addDirectory('billing'), true)
  const saved = await requests.saveRequests()
  assert.ok(saved)
  assert.ok(calls.includes(HOST_IPC_COMMANDS.personalRequestSaveAll))
  assert.deepEqual(saved.directories, ['orders', 'empty-dir', 'billing'])
  assert.equal(requests.isDirty, false)
})

test('opening, switching, and closing Mock projects never overwrite personal tree or close personal tabs', async () => {
  const { workspace, requests, tabs } = setup()

  const req = requests.createDefaultSavedRequest('http', 'personal')
  req.id = 'req-personal-1'
  req.name = 'My Personal API'
  requests.upsertRequest(req)
  assert.ok(await requests.saveRequests())
  const personalTab = tabs.openRequestTab(PERSONAL_REQUEST_SCOPE, req)

  const list = await workspace.refreshWorkspaces()
  assert.ok(list.length >= 1)
  const wsId = list[0].record.id
  await workspace.selectWorkspace(wsId)
  assert.equal(workspace.activeWorkspaceId, wsId)

  // Personal collection and tab stay untouched across Mock project open & close.
  assert.equal(requests.activeRequests.length, 1)
  assert.equal(requests.activeRequests[0].id, 'req-personal-1')
  assert.ok(tabs.tabs.some((t) => t.id === personalTab.id))

  tabs.closeWorkspaceTabs(wsId)
  assert.ok(tabs.tabs.some((t) => t.id === personalTab.id))

  await workspace.closeWorkspace(wsId)
  assert.equal(workspace.activeWorkspaceId, null)
  assert.equal(requests.activeRequests.length, 1)
  assert.equal(requests.activeRequests[0].id, 'req-personal-1')
})

test('personal sync commit reloads local collection and reconciles open personal tabs', async () => {
  const { requests, storage, tabs, debug, sync, setRemoteCollection, setRemotePersonalEnvs } = setup()

  const r1: SavedRequestSpec = {
    ...requests.createDefaultSavedRequest('http', 'core'),
    id: 'req-sync-1',
    name: 'Before Sync',
    url: 'https://api.example.com/v1',
  }
  const r2: SavedRequestSpec = {
    ...requests.createDefaultSavedRequest('http', 'core'),
    id: 'req-sync-2',
    name: 'Deleted Remotely',
    url: 'https://api.example.com/v2',
  }
  setRemoteCollection({ requests: [r1, r2], directories: ['core'], parse_errors: [] })
  await requests.loadPersonalCollection(true)
  const t1 = tabs.openRequestTab(PERSONAL_REQUEST_SCOPE, r1)
  const t2 = tabs.openRequestTab(PERSONAL_REQUEST_SCOPE, r2)
  debug.hydrateFromSavedRequest(t1.id, r1)

  // Simulate cloud pull updating r1, deleting r2, and pulling a server personal env.
  setRemoteCollection({
    requests: [{ ...r1, name: 'After Cloud Sync', url: 'https://api.example.com/v1-updated' }],
    directories: ['core'],
    parse_errors: [],
  })
  setRemotePersonalEnvs([
    {
      slug: 'server-prod',
      name: 'Server Prod',
      scope: 'server',
      is_default: false,
      variables: [],
    },
  ])
  const outcome = await sync.commitPersonalSyncPush()
  assert.equal(outcome?.synced, true)

  assert.equal(requests.activeRequests.length, 1)
  assert.equal(requests.activeRequests[0].name, 'After Cloud Sync')
  assert.equal(tabs.tabs.some((t) => t.id === t2.id), false)
  const refreshedTab = tabs.tabs.find((t) => t.id === t1.id)
  assert.equal(refreshedTab?.title, 'After Cloud Sync')
  assert.equal(debug.getTabState(t1.id)?.url, 'https://api.example.com/v1-updated')
  assert.deepEqual(
    storage.personalEnvs.map((e) => ({ slug: e.slug, scope: e.scope })),
    [{ slug: 'server-prod', scope: 'server' }],
  )
})

test('storage.changeRoot clears personal tabs, resets tree undo stack, and reloads collection', async () => {
  const { requests, tabs, storage, undoHistory, setRemoteCollection, setRemotePersonalEnvs } = setup()

  const before = requests.captureTreeSnapshot()
  const req = requests.createDefaultSavedRequest('http', 'old')
  req.id = 'req-old-root'
  requests.upsertRequest(req)
  undoHistory.recordTreeMutation(
    PERSONAL_REQUEST_SCOPE,
    before,
    requests.captureTreeSnapshot(),
    'undo.createRequest',
  )
  tabs.openRequestTab(PERSONAL_REQUEST_SCOPE, req)
  assert.equal(tabs.tabs.length, 1)
  assert.ok(undoHistory.getNextAction('undo', { activeTabId: null, focusInSidebar: true }))

  setRemoteCollection({
    requests: [
      {
        ...requests.createDefaultSavedRequest('http', 'new'),
        id: 'req-new-root',
        name: 'New Root Req',
        url: 'https://api.example.com/new',
      },
    ],
    directories: ['new'],
    parse_errors: [],
  })
  setRemotePersonalEnvs([
    {
      slug: 'local-default',
      name: 'Local Default',
      scope: 'local',
      is_default: true,
      variables: [],
    },
  ])

  const nextStatus = await storage.changeRoot('/new/MengDeck', false)
  assert.ok(nextStatus)
  assert.equal(tabs.tabs.length, 0)
  assert.equal(undoHistory.getNextAction('undo', { activeTabId: null, focusInSidebar: true }), null)
  assert.equal(requests.activeRequests.length, 1)
  assert.equal(requests.activeRequests[0].id, 'req-new-root')
  assert.deepEqual(
    storage.personalEnvs.map((e) => e.slug),
    ['local-default'],
  )
})

test('tree undo/redo works cleanly without any Mock project open', async () => {
  const { workspace, requests, tabs, undoHistory } = setup()
  assert.equal(workspace.activeWorkspaceId, null)

  const before = requests.captureTreeSnapshot()
  const req = requests.createDefaultSavedRequest('http', 'local')
  req.id = 'req-undo-local'
  req.name = 'Local Undo Test'
  const inserted = requests.upsertRequest(req, { markContentDirty: false })!
  tabs.openRequestTab(PERSONAL_REQUEST_SCOPE, inserted)
  undoHistory.recordTreeMutation(
    PERSONAL_REQUEST_SCOPE,
    before,
    requests.captureTreeSnapshot(),
    'undo.createRequest',
  )
  assert.equal(await requests.persistTreeStructure(), true)

  const undone = await undoHistory.executeUndo({
    activeTabId: tabs.activeTabId,
    focusInSidebar: true,
    translate: (k) => k,
  })
  assert.equal(undone, true)
  assert.equal(requests.activeRequests.length, 0)
  assert.equal(tabs.tabs.length, 0)

  const redone = await undoHistory.executeRedo({
    activeTabId: null,
    focusInSidebar: true,
    translate: (k) => k,
  })
  assert.equal(redone, true)
  assert.equal(requests.activeRequests.length, 1)
  assert.equal(requests.activeRequests[0].name, 'Local Undo Test')
})

test('resolveActiveParseErrors isolates Mock project errors from API Caller, Home, Hub, Capture, Bank, and Sync', () => {
  const reqErr: WorkspaceParseError[] = [
    {
      relative_path: 'requests/broken.req.json',
      error: { code: 'desktop.invalid_json', message_zh: '请求损坏', message_en: 'broken req' },
    },
  ]
  const mockErr: WorkspaceParseError[] = [
    {
      relative_path: 'apis/broken.api.json',
      error: { code: 'desktop.invalid_json', message_zh: '路由损坏', message_en: 'broken api' },
    },
  ]
  const base = {
    editingProjectId: 'proj-1',
    activeWorkspaceId: 'ws-1',
    requestParseErrors: reqErr,
    workspaceParseErrors: mockErr,
  }

  assert.deepEqual(resolveActiveParseErrors({ ...base, homePageOpen: true, activeModule: 'api_caller' }), {
    domain: 'none',
    errors: [],
  })
  assert.deepEqual(resolveActiveParseErrors({ ...base, homePageOpen: false, activeModule: 'api_caller' }), {
    domain: 'personal_requests',
    errors: reqErr,
  })
  assert.deepEqual(
    resolveActiveParseErrors({ ...base, homePageOpen: false, activeModule: 'mock_service', editingProjectId: null }),
    { domain: 'none', errors: [] },
  )
  assert.deepEqual(
    resolveActiveParseErrors({ ...base, homePageOpen: false, activeModule: 'mock_service' }),
    { domain: 'mock_project', errors: mockErr },
  )
  assert.deepEqual(resolveActiveParseErrors({ ...base, homePageOpen: false, activeModule: 'scenarios' }), {
    domain: 'mock_project',
    errors: mockErr,
  })
  assert.deepEqual(resolveActiveParseErrors({ ...base, homePageOpen: false, activeModule: 'load' }), {
    domain: 'mock_project',
    errors: mockErr,
  })
  for (const mod of ['traffic_capture', 'sync', 'bank'] as const) {
    assert.deepEqual(resolveActiveParseErrors({ ...base, homePageOpen: false, activeModule: mod }), {
      domain: 'none',
      errors: [],
    })
  }
  assert.deepEqual(
    resolveActiveParseErrors({ ...base, homePageOpen: false, activeModule: 'scenarios', activeWorkspaceId: null }),
    { domain: 'none', errors: [] },
  )
})
