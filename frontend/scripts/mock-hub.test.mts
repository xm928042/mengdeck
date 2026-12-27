import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createPinia, setActivePinia } from 'pinia'

import enUS from '../src/i18n/en-US.ts'
import zhCN from '../src/i18n/zh-CN.ts'
import { HostClient, createBrowserDemoTransport } from '../src/services/hostClient.ts'
import { useMockProjectsStore } from '../src/stores/mockProjects.ts'
import { useStorageStore } from '../src/stores/storage.ts'
import { useWorkspaceStore } from '../src/stores/workspace.ts'
import type { CloudProjectItem, MockProjectSummary } from '../src/types/host.ts'
import {
  buildMockHubEntries,
  classifyLocalProjectSyncStatus,
  joinStoragePath,
  resolveEditingProjectIdForWorkspace,
  resolveGatewayProjectErrors,
  standalonePrefixMode,
  validateMockProjectCode,
  validateOptionalStandalonePort,
} from '../src/utils/mockHub.ts'

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url))
const FRONTEND_ROOT = path.resolve(THIS_DIR, '..')

function makeLocal(overrides: Partial<MockProjectSummary['record']> = {}): MockProjectSummary {
  return {
    record: {
      id: 'local-1',
      project_code: 'orders',
      name: 'Orders Service',
      relative_path: 'projects/orders',
      enabled: true,
      standalone_port: null,
      standalone_keep_prefix: true,
      remote_server_url: null,
      remote_project_id: null,
      last_sync_hashes_json: '{}',
      updated_at: '2026-12-27T00:00:00Z',
      ...overrides,
    },
    mounted_on_gateway: false,
    gateway_port: null,
    standalone_bound_port: null,
    last_error: null,
  }
}

function makeCloud(overrides: Partial<CloudProjectItem> = {}): CloudProjectItem {
  return {
    id: 'cloud-1',
    code: 'orders',
    name: 'Orders Service',
    description: 'Team orders API',
    base_path: '/api/orders',
    default_port: 9000,
    is_public: false,
    my_role: 'maintainer',
    updated_at: '2026-12-27T00:00:00Z',
    ...overrides,
  }
}

test('mockHub helpers validate codes, optional standalone ports, paths, and prefix mode', () => {
  assert.equal(validateMockProjectCode('orders-api_1'), true)
  assert.equal(validateMockProjectCode(''), false)
  assert.equal(validateMockProjectCode('-bad'), false)
  assert.equal(validateMockProjectCode('has space'), false)

  assert.deepEqual(validateOptionalStandalonePort(''), { valid: true, port: null })
  assert.deepEqual(validateOptionalStandalonePort(null), { valid: true, port: null })
  assert.deepEqual(validateOptionalStandalonePort(9001), { valid: true, port: 9001 })
  assert.deepEqual(validateOptionalStandalonePort('9001'), { valid: true, port: 9001 })
  assert.deepEqual(validateOptionalStandalonePort('0'), { valid: false, port: null })
  assert.deepEqual(validateOptionalStandalonePort('65536'), { valid: false, port: null })
  assert.deepEqual(validateOptionalStandalonePort('9000.5'), { valid: false, port: null })
  assert.deepEqual(validateOptionalStandalonePort('abc'), { valid: false, port: null })

  assert.equal(joinStoragePath('/Users/dev/MengDeck/', '/projects/orders'), '/Users/dev/MengDeck/projects/orders')
  assert.equal(joinStoragePath('C:\\Users\\dev\\MengDeck\\', 'projects/orders'), 'C:\\Users\\dev\\MengDeck\\projects\\orders')

  assert.equal(standalonePrefixMode(true), 'prefix_only')
  assert.equal(standalonePrefixMode(false), 'dual_match')
})

test('buildMockHubEntries classifies local_only, synced, and cloud_only with cross-server isolation and search', () => {
  const localOnly = makeLocal({ id: 'l-local', project_code: 'local-demo', name: 'Local Demo' })
  const synced = makeLocal({
    id: 'l-synced',
    project_code: 'orders',
    name: 'Orders API',
    standalone_port: 9501,
    standalone_keep_prefix: false,
    remote_server_url: 'https://team-a.example.com/',
    remote_project_id: 'cloud-1',
  })
  const otherServer = makeLocal({
    id: 'l-other',
    project_code: 'billing',
    name: 'Billing Other',
    remote_server_url: 'https://team-b.example.com',
    remote_project_id: 'cloud-b-1',
  })
  const cloudMatched = makeCloud({ id: 'cloud-1', code: 'orders', name: 'Orders API' })
  const cloudOnlySameCodeOtherOrigin = makeCloud({
    id: 'cloud-a-billing',
    code: 'billing',
    name: 'Billing Team A',
  })
  const cloudOnly = makeCloud({
    id: 'cloud-2',
    code: 'payments',
    name: 'Payments Cloud',
  })

  assert.equal(classifyLocalProjectSyncStatus(localOnly), 'local_only')
  assert.equal(classifyLocalProjectSyncStatus(synced), 'synced')

  const entries = buildMockHubEntries(
    [localOnly, synced, otherServer],
    [cloudMatched, cloudOnlySameCodeOtherOrigin, cloudOnly],
    'https://team-a.example.com',
  )

  const byKey = (code: string, status: string) =>
    entries.find((item) => item.code === code && item.syncStatus === status)

  assert.ok(byKey('orders', 'synced'))
  assert.ok(byKey('local-demo', 'local_only'))
  assert.ok(byKey('billing', 'synced'))
  // Cross-server isolation: billing from team-b does NOT swallow billing on team-a
  assert.ok(byKey('billing', 'cloud_only'))
  assert.ok(byKey('payments', 'cloud_only'))

  assert.deepEqual(
    buildMockHubEntries(
      [localOnly, synced],
      [cloudMatched, cloudOnly],
      'https://team-a.example.com',
      '9501',
    ).map((e) => e.code),
    ['orders'],
  )
})

test('storage and mockProjects stores orchestrate gateway, standalone ports, import, auth, and publish', async () => {
  setActivePinia(createPinia())
  const client = new HostClient(createBrowserDemoTransport())
  const storage = useStorageStore()
  const mockProjects = useMockProjectsStore()
  storage.setClient(client)
  mockProjects.setClient(client)

  await storage.initialize()
  assert.equal(storage.initialized, true)
  assert.equal(storage.isGatewayRunning, false)
  assert.equal(storage.gatewayPort, 9000)

  const started = await storage.startGateway()
  assert.equal(started?.running, true)
  const rebind = await storage.setGatewayPort(9123)
  assert.equal(rebind?.bound_port, 9123)

  const created = await mockProjects.createProject({
    code: 'orders',
    name: 'Orders',
    basePath: '/api',
    standalonePort: 9500,
    standaloneKeepPrefix: false,
  })
  assert.ok(created)
  assert.equal(created.mounted_on_gateway, true)
  assert.equal(created.gateway_port, 9123)
  assert.equal(created.record.standalone_port, 9500)
  assert.equal(created.record.standalone_keep_prefix, false)

  const toggled = await mockProjects.toggleGateway(created.record.id, false)
  assert.equal(toggled?.record.enabled, false)
  assert.equal(toggled?.mounted_on_gateway, false)

  const updatedStandalone = await mockProjects.setStandalone(created.record.id, 9555, true)
  assert.equal(updatedStandalone?.record.standalone_port, 9555)
  assert.equal(updatedStandalone?.record.standalone_keep_prefix, true)

  const imported = await mockProjects.importLegacyProject('/tmp/legacy-crm')
  assert.ok(imported)
  assert.equal(imported.record.project_code, 'legacy-crm')

  await client.serverAuthLoginPassword({
    server_url: 'https://team.example.com',
    username: 'qa-user',
    password: 'pw',
  })
  await storage.refreshServerProfiles()
  assert.equal(storage.isServerSignedIn, true)

  const published = await mockProjects.publishLocalProject(created.record.id)
  assert.equal(published?.record.remote_server_url, 'https://team.example.com')

  mockProjects.enterProjectEditor(created.record.id)
  assert.equal(mockProjects.editingProjectId, created.record.id)
  mockProjects.backToHub()
  assert.equal(mockProjects.editingProjectId, null)

  const stopped = await storage.stopGateway()
  assert.equal(stopped?.running, false)
})

test('Mock Hub UI wiring and bilingual dual-match standalone hints stay accurate', () => {
  const appSource = fs.readFileSync(path.join(FRONTEND_ROOT, 'src/App.vue'), 'utf8')
  const paneSource = fs.readFileSync(
    path.join(FRONTEND_ROOT, 'src/components/mock/MockServiceWorkbenchPane.vue'),
    'utf8',
  )
  assert.equal(appSource.includes('CreateWorkspaceModal'), false)
  assert.ok(appSource.includes('<CreateMockProjectModal />'))
  assert.ok(appSource.includes('await storage.initialize()'))
  assert.ok(paneSource.includes('<MockProjectListView'))
  assert.ok(paneSource.includes('data-testid="mock-back-to-hub-btn"'))

  assert.match(zhCN.mockHub.standaloneDualMatchHint, /\/api\/ping/)
  assert.match(zhCN.mockHub.standaloneDualMatchHint, /\/mock\/\{code\}\/api\/ping/)
  assert.match(enUS.mockHub.standaloneDualMatchHint, /unprefixed/i)
  assert.match(enUS.mockHub.standaloneDualMatchHint, /\/mock\/\{code\}\/api\/ping/)
  assert.equal(zhCN.mockHub.statusLocalOnly, '仅本地')
  assert.equal(zhCN.mockHub.statusSynced, '已同步')
  assert.equal(zhCN.mockHub.statusCloudOnly, '仅云端')
})

test('openMockProjectFolder rejects empty storageRoot without invoking workspace_open', async () => {
  setActivePinia(createPinia())
  let invokedOpen = false
  const client = new HostClient({
    async invoke<T>(cmd: string): Promise<T> {
      if (cmd === 'workspace_open') invokedOpen = true
      throw new Error(`unexpected command: ${cmd}`)
    },
  })
  const workspace = useWorkspaceStore()
  workspace.setClient(client)

  const emptyRootResult = await workspace.openMockProjectFolder('   ', 'projects/orders')
  assert.equal(emptyRootResult, null)
  assert.equal(invokedOpen, false)
  assert.equal(workspace.lastError?.code, 'desktop.invalid_input')

  const emptyRelResult = await workspace.openMockProjectFolder('/Users/dev/MengDeck', '  ')
  assert.equal(emptyRelResult, null)
  assert.equal(invokedOpen, false)
  assert.equal(workspace.lastError?.code, 'desktop.invalid_input')
})

test('resolveGatewayProjectErrors maps opaque project IDs to project_code with fallback', () => {
  const projects = [
    makeLocal({ id: 'uuid-1', project_code: 'orders' }),
    makeLocal({ id: 'uuid-2', project_code: 'alpha' }),
  ]
  const resolved = resolveGatewayProjectErrors(
    {
      'uuid-1': { code: 'desktop.port_in_use', message_zh: '端口冲突', message_en: 'Port in use' },
      'unknown-id': { code: 'desktop.internal', message_zh: '失败', message_en: 'Failed' },
      'uuid-2': { code: 'desktop.invalid_input', message_zh: '无效', message_en: 'Invalid' },
    },
    projects,
  )
  assert.deepEqual(
    resolved.map((item) => ({ id: item.id, code: item.code })),
    [
      { id: 'uuid-2', code: 'alpha' },
      { id: 'uuid-1', code: 'orders' },
      { id: 'unknown-id', code: 'unknown-id' },
    ],
  )
  assert.deepEqual(resolveGatewayProjectErrors(null, projects), [])
})

test('syncEditingProjectWithWorkspace clears stale editingProjectId on external switch and retains matching Hub project', async () => {
  setActivePinia(createPinia())
  const client = new HostClient(createBrowserDemoTransport())
  const storage = useStorageStore()
  const mockProjects = useMockProjectsStore()
  storage.setClient(client)
  mockProjects.setClient(client)

  await storage.initialize()
  const created = await mockProjects.createProject({
    code: 'orders',
    name: 'Orders',
  })
  assert.ok(created)
  mockProjects.enterProjectEditor(created.record.id)

  const matchingPath = joinStoragePath(storage.root, created.record.relative_path)
  assert.equal(
    resolveEditingProjectIdForWorkspace(
      created.record.id,
      mockProjects.projects,
      storage.root,
      matchingPath,
    ),
    created.record.id,
  )
  mockProjects.syncEditingProjectWithWorkspace(matchingPath)
  assert.equal(mockProjects.editingProjectId, created.record.id)

  mockProjects.syncEditingProjectWithWorkspace('/other/workspace/demo')
  assert.equal(mockProjects.editingProjectId, null)

  mockProjects.enterProjectEditor(created.record.id)
  mockProjects.syncEditingProjectWithWorkspace(null)
  assert.equal(mockProjects.editingProjectId, null)

  const appSource = fs.readFileSync(path.join(FRONTEND_ROOT, 'src/App.vue'), 'utf8')
  const paneSource = fs.readFileSync(
    path.join(FRONTEND_ROOT, 'src/components/mock/MockServiceWorkbenchPane.vue'),
    'utf8',
  )
  const hubSource = fs.readFileSync(
    path.join(FRONTEND_ROOT, 'src/components/mock/MockProjectListView.vue'),
    'utf8',
  )
  const topbarSource = fs.readFileSync(
    path.join(FRONTEND_ROOT, 'src/components/workbench/TopWorkbenchBar.vue'),
    'utf8',
  )
  assert.ok(appSource.includes('mockProjects.syncEditingProjectWithWorkspace('))
  assert.ok(paneSource.includes('workspace.hasUnsavedChanges'))
  assert.ok(paneSource.includes('workbench.requestConfirm('))
  assert.ok(paneSource.includes('tabs.closeWorkspaceTabs(prevWorkspaceId)'))
  assert.ok(hubSource.includes('input.checked = project.record.enabled'))
  assert.ok(hubSource.includes('handleToggleGateway(entry.local, $event)'))
  assert.ok(topbarSource.includes('resolveGatewayProjectErrors('))
})
