import assert from 'node:assert/strict'
import test from 'node:test'
import { createPinia, setActivePinia } from 'pinia'

import { HOST_IPC_COMMANDS, HostClient, createBrowserDemoTransport, type HostTransport } from '../src/services/hostClient.ts'
import { useDomainContextStore } from '../src/stores/domainContext.ts'
import { useRequestsStore } from '../src/stores/requests.ts'
import { useStorageStore } from '../src/stores/storage.ts'
import type { SavedRequestSpec } from '../src/types/host.ts'
import { buildPersonalRequestTree } from '../src/utils/requestTree.ts'

test('useDomainContextStore defaults to personal and switches cleanly to project and back', () => {
  setActivePinia(createPinia())
  const domain = useDomainContextStore()

  assert.equal(domain.isPersonal, true)
  assert.equal(domain.isProject, false)
  assert.equal(domain.formatBadgeLabel('zh-CN'), '[个人空间]')
  assert.equal(domain.formatBadgeLabel('en-US'), '[Personal]')

  domain.enterProject({
    projectRecordId: 'proj-1',
    workspaceId: 'ws-1',
    projectCode: 'orders-api',
  })
  assert.equal(domain.isProject, true)
  assert.equal(domain.activeProjectCode, 'orders-api')
  assert.equal(domain.activeProjectWorkspaceId, 'ws-1')
  assert.equal(domain.formatBadgeLabel('zh-CN'), '[项目: orders-api]')
  assert.equal(domain.formatBadgeLabel('en-US'), '[Project: orders-api]')

  domain.enterPersonal()
  assert.equal(domain.isPersonal, true)
  assert.equal(domain.activeProjectCode, null)
})

test('useRequestsStore personal directory CRUD, rename, duplicate, move, and buildPersonalRequestTree', async () => {
  setActivePinia(createPinia())
  const requests = useRequestsStore()
  const client = new HostClient(createBrowserDemoTransport())
  requests.setClient(client)

  assert.equal(await requests.createPersonalDirectory('orders'), true)
  assert.equal(await requests.createPersonalDirectory('billing'), true)
  assert.deepEqual(requests.personalDirectories, ['orders', 'billing'])

  const reqA = requests.createDefaultSavedRequest('http', 'orders')
  reqA.name = 'Get Orders'
  const savedA = await requests.savePersonalRequest(reqA)
  assert.ok(savedA)
  assert.equal(requests.personalRequests.length, 1)

  const renamed = await requests.renamePersonalRequest(savedA.id, 'List Orders')
  assert.equal(renamed?.name, 'List Orders')

  const copy = await requests.duplicatePersonalRequest(savedA.id)
  assert.ok(copy)
  assert.equal(requests.personalRequests.length, 2)

  assert.equal(await requests.movePersonalRequest(copy.id, 'billing'), true)
  assert.equal(
    requests.personalRequests.find((r) => r.id === copy.id)?.directory_path,
    'billing',
  )

  const tree = buildPersonalRequestTree(requests.personalDirectories, requests.personalRequests)
  assert.equal(tree.folders.length, 2)
  assert.equal(tree.folders.find((f) => f.dirPath === 'orders')?.requests.length, 1)
  assert.equal(tree.folders.find((f) => f.dirPath === 'billing')?.requests.length, 1)

  assert.equal(await requests.renamePersonalDirectory('orders', 'checkout'), true)
  assert.equal(requests.personalDirectories.includes('checkout'), true)
  assert.equal(
    requests.personalRequests.find((r) => r.id === savedA.id)?.directory_path,
    'checkout',
  )

  assert.equal(await requests.deletePersonalDirectory('billing', true), true)
  assert.equal(requests.personalDirectories.includes('billing'), false)
  assert.equal(requests.personalRequests.some((r) => r.id === copy.id), false)
})

test('storage:root-changed listener and storage.resetToDefault clear active personal env and notice', async () => {
  setActivePinia(createPinia())
  const storage = useStorageStore()
  const client = new HostClient(createBrowserDemoTransport())
  storage.setClient(client)

  await storage.initialize()
  storage.setActivePersonalEnvSlug('local-dev')
  storage.applyStorageStatus({
    root: '/fallback/MengDeck',
    initialized: true,
    used_fallback: true,
    notice: { code: 'desktop.storage_root_invalid', message_zh: '目录不可用', message_en: 'Root unavailable' },
  })
  assert.equal(storage.rootInvalidNotice?.code, 'desktop.storage_root_invalid')

  let eventReceived = false
  const unlisten = await client.onStorageRootChanged((next) => {
    eventReceived = next.root === '/Users/demo/Documents/MengDeck'
  })
  const reset = await storage.resetToDefault()
  assert.equal(reset?.root, '/Users/demo/Documents/MengDeck')
  assert.equal(storage.activePersonalEnvSlug, null)
  assert.equal(storage.rootInvalidNotice, null)
  assert.equal(eventReceived, true)
  unlisten()
})

test('personal request batch save forwards ordered requests and directories via IPC', async () => {
  setActivePinia(createPinia())
  const requests = useRequestsStore()
  let capturedDirs: string[] = []
  let capturedReqs: SavedRequestSpec[] = []
  const transport: HostTransport = {
    async invoke(cmd, args) {
      if (cmd === HOST_IPC_COMMANDS.personalRequestSaveBatch) {
        capturedReqs = args.requests as SavedRequestSpec[]
        capturedDirs = args.directories as string[]
        return { requests: capturedReqs, directories: capturedDirs, parse_errors: [] }
      }
      return null
    },
    async listen() {
      return () => {}
    },
  }
  requests.setClient(new HostClient(transport))
  const r = requests.createDefaultSavedRequest('http', 'alpha')
  assert.equal(await requests.savePersonalBatch([r], ['alpha', 'beta']), true)
  assert.deepEqual(capturedDirs, ['alpha', 'beta'])
  assert.equal(capturedReqs.length, 1)
})
