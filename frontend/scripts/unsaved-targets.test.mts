import assert from 'node:assert/strict'
import test from 'node:test'
import { createPinia, setActivePinia } from 'pinia'

import {
  HostClient,
  createBrowserDemoTransport,
  type HostTransport,
} from '../src/services/hostClient.ts'
import { PERSONAL_REQUEST_SCOPE, useRequestsStore } from '../src/stores/requests.ts'
import { useTabsStore } from '../src/stores/tabs.ts'
import type { SavedRequestSpec } from '../src/types/host.ts'
import { createDefaultApiSpec } from '../src/utils/apiDraft.ts'
import {
  collectUnsavedTargets,
  computeDirtyMockApiKeys,
  formatUnsavedTargetSummary,
  groupUnsavedTargetsByModule,
  pickNextUnsavedTarget,
} from '../src/utils/unsavedTargets.ts'

const LABELS = {
  apiCollection: 'API 调用集合',
  mockWorkspace: 'Mock 服务配置',
  collectionBadge: '集合',
  collectionSublabel: '目录或集合结构变更',
  mockConfigBadge: '配置',
}

function makeRequest(
  requests: ReturnType<typeof useRequestsStore>,
  id: string,
  name: string,
  url: string,
  method = 'POST',
): SavedRequestSpec {
  return {
    ...requests.createDefaultSavedRequest('http'),
    id,
    name,
    method,
    url,
  }
}

function setupRequestsStore() {
  setActivePinia(createPinia())
  const demoTransport = createBrowserDemoTransport()
  const transport: HostTransport = {
    invoke: demoTransport.invoke,
    createChannel: demoTransport.createChannel,
    listen: demoTransport.listen,
  }
  const client = new HostClient(transport)
  const requests = useRequestsStore()
  const tabs = useTabsStore()
  requests.setClient(client)
  return { requests, tabs }
}

test('collectUnsavedTargets returns empty array when everything is clean', () => {
  const targets = collectUnsavedTargets({
    tabs: [],
    savedRequests: [],
    dirtyRequestIds: [],
    requestsIsDirty: false,
    workspaceIsDirty: false,
    workspaceRequestsDirty: false,
    labels: LABELS,
  })
  assert.deepEqual(targets, [])
})

test('collectUnsavedTargets tracks dirty API tabs, deduplicates dirtyRequestIds, and includes closed dirty requests', () => {
  setActivePinia(createPinia())
  const requests = useRequestsStore()
  const tabs = useTabsStore()
  const reqOpen = makeRequest(requests, 'req-1', '查询库存', 'http://localhost:5173/wms/query', 'POST')
  const reqClosed = makeRequest(requests, 'req-2', '创建订单', 'http://localhost:5173/orders/create', 'PUT')

  const openTab = tabs.openRequestTab(PERSONAL_REQUEST_SCOPE, reqOpen)
  tabs.markTabDirty(openTab.id, true)
  const quickTab = tabs.openQuickRequestTab('http', { title: '临时调试', method: 'GET' })
  tabs.markTabDirty(quickTab.id, true)

  const targets = collectUnsavedTargets({
    tabs: tabs.tabs,
    savedRequests: [reqOpen, reqClosed],
    dirtyRequestIds: ['req-1', 'req-2', 'req-missing'],
    requestsIsDirty: true,
    workspaceIsDirty: false,
    labels: LABELS,
  })

  assert.equal(targets.length, 3)
  assert.deepEqual(
    targets.map((item) => ({
      id: item.id,
      kind: item.kind,
      module: item.module,
      label: item.label,
      sublabel: item.sublabel,
      tabId: item.tabId,
      requestId: item.requestId,
    })),
    [
      {
        id: `tab:${openTab.id}`,
        kind: 'api_tab',
        module: 'api_caller',
        label: '查询库存',
        sublabel: 'http://localhost:5173/wms/query',
        tabId: openTab.id,
        requestId: 'req-1',
      },
      {
        id: `tab:${quickTab.id}`,
        kind: 'api_tab',
        module: 'api_caller',
        label: '临时调试',
        sublabel: undefined,
        tabId: quickTab.id,
        requestId: undefined,
      },
      {
        id: 'req:req-2',
        kind: 'saved_request',
        module: 'api_caller',
        label: '创建订单',
        sublabel: 'http://localhost:5173/orders/create',
        tabId: undefined,
        requestId: 'req-2',
      },
    ],
  )
  assert.equal(formatUnsavedTargetSummary(targets[0]), 'POST 查询库存')
  assert.equal(formatUnsavedTargetSummary(targets[2]), 'PUT 创建订单')
})

test('collectUnsavedTargets falls back to api_collection and mock_workspace entries', () => {
  const targets = collectUnsavedTargets({
    tabs: [],
    savedRequests: [],
    dirtyRequestIds: [],
    requestsIsDirty: true,
    workspaceIsDirty: true,
    activeWorkspaceName: '电商演示',
    labels: LABELS,
  })

  assert.deepEqual(
    targets.map((t) => ({
      id: t.id,
      kind: t.kind,
      module: t.module,
      label: t.label,
      sublabel: t.sublabel,
      badgeLabel: t.badgeLabel,
    })),
    [
      {
        id: 'api-collection',
        kind: 'api_collection',
        module: 'api_caller',
        label: 'API 调用集合',
        sublabel: '目录或集合结构变更',
        badgeLabel: '集合',
      },
      {
        id: 'mock-workspace',
        kind: 'mock_workspace',
        module: 'mock_service',
        label: '电商演示',
        sublabel: 'Mock 服务配置',
        badgeLabel: '配置',
      },
    ],
  )
})

test('groupUnsavedTargetsByModule groups items by service module in first-seen order', () => {
  const api1 = {
    id: 'tab:1',
    kind: 'api_tab' as const,
    module: 'api_caller' as const,
    label: 'Query Inventory',
  }
  const mock1 = {
    id: 'mock-workspace',
    kind: 'mock_workspace' as const,
    module: 'mock_service' as const,
    label: 'ecommerce-demo',
  }
  const api2 = {
    id: 'req:2',
    kind: 'saved_request' as const,
    module: 'api_caller' as const,
    label: 'Create Order',
  }

  const groups = groupUnsavedTargetsByModule([api1, mock1, api2])
  assert.deepEqual(
    groups.map((g) => ({ module: g.module, ids: g.items.map((i) => i.id) })),
    [
      { module: 'api_caller', ids: ['tab:1', 'req:2'] },
      { module: 'mock_service', ids: ['mock-workspace'] },
    ],
  )
})

test('computeDirtyMockApiKeys identifies modified, added, and path-changed Mock routes', () => {
  const base = createDefaultApiSpec('http', 'orders')
  base.name = 'List Orders'
  base.path = '/orders'

  const unchanged = createDefaultApiSpec('http', 'orders')
  unchanged.name = 'Get Order'
  unchanged.path = '/orders/detail'

  const modified = { ...base, name: 'List Orders v2' }
  const added = { ...createDefaultApiSpec('http', 'users'), name: 'Create User', path: '/users' }
  const pathChanged = { ...base, path: '/orders/v2' }

  const cleanDirty = computeDirtyMockApiKeys([base, unchanged], [{ ...base }, { ...unchanged }])
  assert.equal(cleanDirty.size, 0)

  const changedDirty = computeDirtyMockApiKeys(
    [base, unchanged],
    [modified, unchanged, added, pathChanged],
  )
  assert.deepEqual(
    Array.from(changedDirty).sort(),
    [
      `http:GET:/orders`,
      `http:GET:/orders/v2`,
      `http:GET:/users`,
    ].sort(),
  )
})

test('pickNextUnsavedTarget jumps to first target and cycles from active dirty target', () => {
  const t1 = {
    id: 'tab:1',
    kind: 'api_tab' as const,
    module: 'api_caller' as const,
    label: 'A',
    tabId: '1',
  }
  const t2 = {
    id: 'tab:2',
    kind: 'api_tab' as const,
    module: 'api_caller' as const,
    label: 'B',
    tabId: '2',
  }

  assert.equal(pickNextUnsavedTarget([], '1', 'api_caller'), null)
  assert.equal(pickNextUnsavedTarget([t1], '1', 'api_caller'), t1)
  assert.equal(pickNextUnsavedTarget([t1, t2], 'clean-tab', 'api_caller'), t1)
  assert.equal(pickNextUnsavedTarget([t1, t2], '1', 'api_caller'), t2)
  assert.equal(pickNextUnsavedTarget([t1, t2], '2', 'api_caller'), t1)
})

test('useRequestsStore exposes reactive dirtyRequestIds across upsert, clear, delete, and save', async () => {
  const { requests } = setupRequestsStore()
  await requests.loadPersonalCollection(true)
  assert.deepEqual(requests.dirtyRequestIds, [])

  const reqA = makeRequest(requests, 'unsaved-a', '接口 A', 'https://example.com/a', 'GET')
  const reqB = makeRequest(requests, 'unsaved-b', '接口 B', 'https://example.com/b', 'POST')

  requests.upsertRequest(reqA)
  assert.deepEqual(requests.dirtyRequestIds, ['unsaved-a'])

  requests.upsertRequest(reqB)
  assert.deepEqual(requests.dirtyRequestIds, ['unsaved-a', 'unsaved-b'])

  requests.clearContentDirty('unsaved-a')
  assert.deepEqual(requests.dirtyRequestIds, ['unsaved-b'])

  requests.upsertRequest(reqA)
  requests.deleteRequest('unsaved-b')
  assert.deepEqual(requests.dirtyRequestIds, ['unsaved-a'])

  const saved = await requests.saveRequests()
  assert.ok(saved, JSON.stringify(requests.lastError))
  assert.deepEqual(requests.dirtyRequestIds, [])
  assert.equal(requests.isDirty, false)
})
