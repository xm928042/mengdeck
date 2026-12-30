import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { createPinia, setActivePinia } from 'pinia'

import {
  HostClient,
  createBrowserDemoTransport,
  type HostTransport,
} from '../src/services/hostClient.ts'
import zhCN from '../src/i18n/zh-CN.ts'
import { useRequestsStore } from '../src/stores/requests.ts'
import { useWorkbenchStore } from '../src/stores/workbench.ts'
import type { ApiSpec, SavedRequestSpec } from '../src/types/host.ts'
import {
  looksLikePostmanCollection,
  parseDemoPostmanCollectionToRequests,
} from '../src/utils/postmanRequestImport.ts'
import {
  exportRequestsCollection,
  looksLikeMengdeckRequestsBundle,
  parseMengdeckRequestsBundle,
  selectRequestsForExportScope,
} from '../src/utils/requestCollectionExport.ts'

function setup() {
  setActivePinia(createPinia())
  const demo = createBrowserDemoTransport()
  const transport: HostTransport = {
    invoke: (cmd, args) => demo.invoke(cmd, args),
    createChannel: demo.createChannel,
    listen: demo.listen,
  }
  const client = new HostClient(transport)
  const requests = useRequestsStore()
  const workbench = useWorkbenchStore()
  requests.setClient(client)
  return { client, requests, workbench }
}

test('looksLikePostmanCollection distinguishes Postman collections from plain JSON', () => {
  assert.equal(looksLikePostmanCollection('{"info":{"name":"A"},"item":[]}'), true)
  assert.equal(looksLikePostmanCollection('{"openapi":"3.0.0","paths":{}}'), false)
  assert.equal(looksLikePostmanCollection('not json'), false)
})

test('parseDemoPostmanCollectionToRequests preserves URL, folders, params, headers, auth, bodies, scripts, and scrubs secrets', () => {
  const payload = JSON.stringify({
    info: { name: 'Demo API' },
    auth: {
      type: 'bearer',
      bearer: [{ key: 'token', value: 'raw-secret-token' }],
    },
    event: [{ listen: 'prerequest', script: { exec: ['console.log(1)'] } }],
    item: [
      {
        name: 'Orders/Core',
        item: [
          {
            name: 'Create Order',
            event: [{ listen: 'test', script: { exec: ['pm.test("ok", () => {})'] } }],
            request: {
              method: 'POST',
              header: [
                { key: 'X-Api-Key', value: 'plain-key' },
                { key: 'Authorization', value: 'Bearer {{ACCESS_TOKEN}}' },
              ],
              url: {
                raw: 'https://api.example.com/v1/orders/:id?dry_run={{DRY_RUN}}',
                query: [{ key: 'dry_run', value: '{{DRY_RUN}}' }],
                variable: [{ key: 'id', value: '99' }],
              },
              body: {
                mode: 'raw',
                raw: '{"name":"{{USER}}"}',
                options: { raw: { language: 'json' } },
              },
              description: 'note smp_12345',
            },
          },
          {
            name: 'Upload Avatar',
            request: {
              method: 'POST',
              url: 'https://api.example.com/upload',
              body: {
                mode: 'formdata',
                formdata: [
                  { key: 'label', value: 'profile', type: 'text' },
                  { key: 'file', src: '/tmp/avatar.png', type: 'file' },
                ],
              },
            },
          },
          {
            name: 'GraphQL Users',
            request: {
              method: 'POST',
              url: 'https://api.example.com/graphql',
              body: {
                mode: 'graphql',
                graphql: {
                  query: 'query { users { id } }',
                  variables: '{"limit":"{{LIMIT}}"}',
                },
              },
            },
          },
        ],
      },
      { name: 'Empty Dir', item: [] },
    ],
  })

  const report = parseDemoPostmanCollectionToRequests(payload)
  assert.equal(report.collection_name, 'Demo API')
  assert.deepEqual(report.directories, ['Orders-Core', 'Empty Dir'])
  assert.equal(report.requests.length, 3)
  assert.equal(report.skipped_scripts.length, 2)

  const create = report.requests[0]
  assert.equal(create.directory_path, 'Orders-Core')
  assert.equal(create.url, 'https://api.example.com/v1/orders/:id')
  assert.equal(create.params[0].value, '${vars.DRY_RUN}')
  assert.equal(create.path_params[0].value, '99')
  assert.equal(create.auth.kind, 'bearer')
  assert.equal(create.auth.token, '${vars.BEARER_TOKEN}')
  assert.equal(create.headers[0].value, '${vars.X_API_KEY}')
  assert.equal(create.headers[1].value, 'Bearer ${vars.ACCESS_TOKEN}')
  assert.equal(create.body_mode, 'json')
  assert.equal(create.body_text, '{"name":"${vars.USER}"}')
  assert.equal(create.description.includes('smp_12345'), false)
  assert.equal(create.description.includes('${vars.SIMMOCK_TOKEN}'), true)

  const upload = report.requests[1]
  assert.equal(upload.body_mode, 'multipart')
  assert.equal(upload.multipart_fields[1].field_type, 'file')
  assert.equal(upload.multipart_fields[1].file_path, '/tmp/avatar.png')

  const gql = report.requests[2]
  assert.equal(gql.protocol, 'graphql')
  assert.equal(gql.graphql_variables, '{"limit":"${vars.LIMIT}"}')
})

test('requests.importSavedRequests preserves all request details and skips duplicates', async () => {
  const { client, requests } = setup()
  const report = await client.personalRequestImportPostman(
    JSON.stringify({
      info: { name: 'External' },
      item: [
        {
          name: 'Users',
          item: [
            {
              name: 'List Users',
              request: {
                method: 'GET',
                header: [{ key: 'Accept', value: 'application/json' }],
                url: 'https://users.example.com/api/list?page=1',
              },
            },
          ],
        },
      ],
    }),
  )

  const first = requests.importSavedRequests(report.requests, report.directories)
  assert.equal(first.added.length, 1)
  assert.equal(first.skippedDuplicates, 0)
  assert.equal(requests.activeRequests[0].url, 'https://users.example.com/api/list')
  assert.equal(requests.activeRequests[0].params[0].key, 'page')
  assert.equal(requests.activeRequests[0].headers[0].key, 'Accept')
  assert.deepEqual(requests.activeDirectories, ['Users'])

  const second = requests.importSavedRequests(report.requests, report.directories)
  assert.equal(second.added.length, 0)
  assert.equal(second.skippedDuplicates, 1)
})

test('workbench.setImportExportModalOpen sets targetMode and UI wiring exposes API sidebar import', () => {
  const { workbench } = setup()
  workbench.setImportExportModalOpen(true, { targetMode: 'requests_only' })
  assert.equal(workbench.importExportModalOpen, true)
  assert.equal(workbench.importExportDefaultTarget, 'requests_only')

  const sidebarSrc = readFileSync(
    new URL('../src/components/workbench/RequestCollectionSidebar.vue', import.meta.url),
    'utf8',
  )
  const modalSrc = readFileSync(
    new URL('../src/components/modals/ImportExportModal.vue', import.meta.url),
    'utf8',
  )

  assert.ok(sidebarSrc.includes('data-testid="sidebar-import-collection-btn"'))
  assert.ok(sidebarSrc.includes('data-testid="sidebar-export-collection-btn"'))
  assert.ok(sidebarSrc.includes('data-testid="sidebar-empty-import-btn"'))
  assert.ok(sidebarSrc.includes('data-testid="dir-menu-import-btn"'))
  assert.ok(sidebarSrc.includes('data-testid="dir-menu-export-btn"'))
  assert.ok(sidebarSrc.includes('data-testid="req-menu-export-btn"'))
  assert.ok(modalSrc.includes('personalRequestImportPostman'))
  assert.ok(modalSrc.includes('importSavedRequests'))
  assert.ok(modalSrc.includes("t('importExport.noWorkspaceMockHint')"))
  assert.ok(modalSrc.includes('data-testid="export-scope-selector"'))
  assert.ok(modalSrc.includes('data-testid="import-target-dir-banner"'))
  assert.ok(modalSrc.includes('height: min(640px, calc(100vh - 64px))'))

  assert.equal(zhCN.workbench.importCollection, '导入集合')
  assert.equal(zhCN.workbench.importCollectionShort, '导入集合')
  assert.equal(zhCN.workbench.exportCollection, '导出集合')
  assert.equal(/postman/i.test(zhCN.workbench.importCollection), false)
  assert.equal(/postman/i.test(zhCN.workbench.importCollectionShort), false)
  assert.equal(/postman/i.test(zhCN.workbench.exportCollection), false)

  workbench.setImportExportModalOpen(true, {
    tab: 'export',
    targetMode: 'requests_only',
    importTargetDir: 'Orders/Core',
    exportScope: { kind: 'directory', dirPath: 'Orders/Core' },
  })
  assert.equal(workbench.importExportDefaultTab, 'export')
  assert.equal(workbench.importExportTargetDir, 'Orders/Core')
  assert.deepEqual(workbench.importExportScope, { kind: 'directory', dirPath: 'Orders/Core' })

  workbench.setImportExportModalOpen(false)
  assert.equal(workbench.importExportTargetDir, '')
})

test('selectRequestsForExportScope filters all, root, directory subtree with empty subdirs, single request, and missing id', () => {
  const { requests } = setup()
  const rootReq = requests.createDefaultSavedRequest('http', '')
  rootReq.id = 'req-root'
  rootReq.name = 'Health'

  const ordersReq = requests.createDefaultSavedRequest('http', 'Orders')
  ordersReq.id = 'req-orders'
  ordersReq.name = 'List Orders'

  const nestedReq = requests.createDefaultSavedRequest('graphql', 'Orders/Sub')
  nestedReq.id = 'req-nested'
  nestedReq.name = 'Order Detail'

  const otherReq = requests.createDefaultSavedRequest('http', 'Billing')
  otherReq.id = 'req-other'
  otherReq.name = 'Invoices'

  const allReqs = [rootReq, ordersReq, nestedReq, otherReq]
  const allDirs = ['Orders', 'Orders/Sub', 'Orders/EmptyChild', 'Billing']

  const allSlice = selectRequestsForExportScope(allReqs, allDirs, { kind: 'all_requests' })
  assert.equal(allSlice.requests.length, 4)
  assert.deepEqual(allSlice.relativeDirectories, allDirs)

  const rootSlice = selectRequestsForExportScope(allReqs, allDirs, { kind: 'root_requests' })
  assert.deepEqual(rootSlice.requests.map((r) => r.id), ['req-root'])
  assert.deepEqual(rootSlice.relativeDirectories, [])

  const dirSlice = selectRequestsForExportScope(allReqs, allDirs, {
    kind: 'directory',
    dirPath: 'Orders',
  })
  assert.equal(dirSlice.collectionName, 'Orders')
  assert.deepEqual(
    dirSlice.requests.map((r) => [r.id, r.directory_path]),
    [
      ['req-orders', ''],
      ['req-nested', 'Sub'],
    ],
  )
  assert.deepEqual(dirSlice.relativeDirectories, ['Sub', 'EmptyChild'])

  const singleSlice = selectRequestsForExportScope(allReqs, allDirs, {
    kind: 'single_request',
    requestId: 'req-nested',
  })
  assert.equal(singleSlice.collectionName, 'Order Detail')
  assert.equal(singleSlice.requests.length, 1)
  assert.equal(singleSlice.requests[0].directory_path, '')

  const missingSlice = selectRequestsForExportScope(allReqs, allDirs, {
    kind: 'single_request',
    requestId: 'does-not-exist',
  })
  assert.equal(missingSlice.requests.length, 0)
  assert.deepEqual(missingSlice.relativeDirectories, [])
})

test('exportRequestsCollection round-trips Postman and MengDeck bundles, generates multi-protocol CLI, and scrubs all plaintext secrets', () => {
  const { requests } = setup()

  const httpReq: SavedRequestSpec = {
    ...requests.createDefaultSavedRequest('http', 'Orders/Sub'),
    id: 'r-http',
    name: 'Create Order',
    method: 'POST',
    url: '${vars.BASE_URL}/orders/:id',
    params: [
      { key: 'dryRun', value: 'true', enabled: true, description: 'dry run flag' },
      { key: 'api_token', value: 'plain-query-token', enabled: true, description: '' },
    ],
    path_params: [{ key: 'id', value: '42', enabled: true, description: 'order id' }],
    headers: [
      { key: 'Content-Type', value: 'application/json', enabled: true, description: '' },
      { key: 'X-Api-Key', value: 'plain-header-key-99', enabled: true, description: '' },
      { key: 'Authorization', value: 'Bearer plain-bearer-jwt', enabled: true, description: '' },
    ],
    auth: {
      kind: 'bearer',
      token: 'plain-auth-bearer-secret',
      username: '',
      password: '',
      api_key_name: '',
      api_key_value: '',
      api_key_in: 'header',
    },
    body_mode: 'json',
    body_text: '{"note":"ok","token":"smp_liveSecret123456"}',
    description: 'Uses ${vars.ENV_TAG}',
  }

  const basicAuthReq: SavedRequestSpec = {
    ...requests.createDefaultSavedRequest('http', 'Orders'),
    id: 'r-basic',
    name: 'Basic Ping',
    method: 'GET',
    url: 'https://api.example.com/ping',
    auth: {
      kind: 'basic',
      token: '',
      username: 'alice',
      password: 'super-secret-password',
      api_key_name: '',
      api_key_value: '',
      api_key_in: 'header',
    },
  }

  const apiKeyReq: SavedRequestSpec = {
    ...requests.createDefaultSavedRequest('http', 'Orders'),
    id: 'r-apikey',
    name: 'Key Check',
    method: 'GET',
    url: 'https://api.example.com/check',
    auth: {
      kind: 'api_key',
      token: '',
      username: '',
      password: '',
      api_key_name: 'X-Partner-Key',
      api_key_value: 'partner-raw-secret',
      api_key_in: 'header',
    },
  }

  const gqlReq: SavedRequestSpec = {
    ...requests.createDefaultSavedRequest('graphql', 'Orders'),
    id: 'r-gql',
    name: 'Order Query',
    method: 'POST',
    url: 'https://api.example.com/graphql',
    graphql_query: 'query($id: ID!) { order(id: $id) { id } }',
    graphql_variables: '{"id":"1"}',
  }

  const wsReq: SavedRequestSpec = {
    ...requests.createDefaultSavedRequest('websocket', 'Orders'),
    id: 'r-ws',
    name: 'Order Events',
    url: 'wss://api.example.com/ws/orders',
    ws_send_text: '{"op":"sub"}',
  }

  const grpcReq: SavedRequestSpec = {
    ...requests.createDefaultSavedRequest('grpc', 'Orders'),
    id: 'r-grpc',
    name: 'Get Order RPC',
    url: '127.0.0.1:50051',
    grpc_service: 'orders.OrderService',
    grpc_method: 'GetOrder',
    grpc_message_json: '{"id":1}',
  }

  const allReqs = [httpReq, basicAuthReq, apiKeyReq, gqlReq, wsReq, grpcReq]
  const allDirs = ['Orders', 'Orders/Sub', 'Orders/Empty']
  const secretNeedles = [
    'plain-query-token',
    'plain-header-key-99',
    'plain-bearer-jwt',
    'plain-auth-bearer-secret',
    'smp_liveSecret123456',
    'super-secret-password',
    'partner-raw-secret',
  ]

  // 1. Postman export + round-trip
  const pmExport = exportRequestsCollection(
    allReqs,
    allDirs,
    { kind: 'directory', dirPath: 'Orders' },
    'postman',
  )
  assert.ok(pmExport.scrubbedSecretCount > 0)
  for (const needle of secretNeedles) {
    assert.equal(pmExport.content.includes(needle), false, `Postman export leaked ${needle}`)
  }
  const pmJson = JSON.parse(pmExport.content) as { info: { schema: string } }
  assert.equal(
    pmJson.info.schema,
    'https://schema.getpostman.com/json/collection/latest/collection.json',
  )
  assert.ok(pmExport.content.includes('{{BASE_URL}}/orders/:id'))

  const pmReimport = parseDemoPostmanCollectionToRequests(pmExport.content)
  assert.equal(pmReimport.requests.length, 6)
  assert.ok(pmReimport.directories.includes('Sub'))
  assert.ok(pmReimport.directories.includes('Empty'))
  const reHttp = pmReimport.requests.find((r) => r.name === 'Create Order')!
  assert.equal(reHttp.url, '${vars.BASE_URL}/orders/:id')
  assert.equal(reHttp.params[0].key, 'dryRun')
  assert.equal(reHttp.path_params?.[0].key, 'id')
  assert.equal(reHttp.auth?.kind, 'bearer')
  const reGql = pmReimport.requests.find((r) => r.name === 'Order Query')!
  assert.equal(reGql.protocol, 'graphql')
  assert.ok(reGql.graphql_query.includes('order(id: $id)'))

  // 2. MengDeck bundle export + lossless round-trip
  const bundleExport = exportRequestsCollection(
    allReqs,
    allDirs,
    { kind: 'directory', dirPath: 'Orders' },
    'mengdeck_requests',
  )
  assert.ok(bundleExport.scrubbedSecretCount > 0)
  for (const needle of secretNeedles) {
    assert.equal(bundleExport.content.includes(needle), false, `Bundle export leaked ${needle}`)
  }
  assert.equal(looksLikeMengdeckRequestsBundle(bundleExport.content), true)
  const bundleReimport = parseMengdeckRequestsBundle(bundleExport.content)
  assert.equal(bundleReimport.requests.length, 6)
  assert.deepEqual(bundleReimport.directories.sort(), ['Empty', 'Sub'])
  assert.equal(bundleReimport.requests.find((r) => r.id === 'r-ws')?.protocol, 'websocket')
  assert.equal(bundleReimport.requests.find((r) => r.id === 'r-grpc')?.grpc_service, 'orders.OrderService')

  // 3. Multi-protocol CLI export
  const curlExport = exportRequestsCollection(
    allReqs,
    allDirs,
    { kind: 'directory', dirPath: 'Orders' },
    'curl',
  )
  assert.ok(curlExport.scrubbedSecretCount > 0)
  for (const needle of secretNeedles) {
    assert.equal(curlExport.content.includes(needle), false, `cURL export leaked ${needle}`)
  }
  assert.ok(curlExport.content.includes('curl '))
  assert.ok(curlExport.content.includes('websocat '))
  assert.ok(curlExport.content.includes('grpcurl '))
})

test('requests.importSavedRequests and copyFromMockApis prefix targetDir and isolate cross-folder duplicates', () => {
  const { requests } = setup()
  const baseReq = {
    ...requests.createDefaultSavedRequest('http', 'Sub'),
    id: 'imp-1',
    name: 'List Items',
    method: 'GET',
    url: 'https://api.example.com/items',
  }

  const first = requests.importSavedRequests([baseReq], ['Sub', 'Empty'], {
    targetDir: 'Orders/Api',
  })
  assert.equal(first.added.length, 1)
  assert.equal(first.added[0].directory_path, 'Orders/Api/Sub')
  assert.ok(requests.activeDirectories.includes('Orders/Api'))
  assert.ok(requests.activeDirectories.includes('Orders/Api/Empty'))

  const sameFolderDup = requests.importSavedRequests([baseReq], ['Sub'], {
    targetDir: 'Orders/Api',
  })
  assert.equal(sameFolderDup.added.length, 0)
  assert.equal(sameFolderDup.skippedDuplicates, 1)

  const otherFolder = requests.importSavedRequests([baseReq], ['Sub'], {
    targetDir: 'Billing',
  })
  assert.equal(otherFolder.added.length, 1)
  assert.equal(otherFolder.added[0].directory_path, 'Billing/Sub')

  const mockApis: ApiSpec[] = [
    {
      protocol: 'http',
      method: 'GET',
      path: '/orders',
      name: 'Mock Orders',
      directory_path: 'Core',
      examples: [],
      assertions: [],
      description: '',
    },
  ]
  const copied = requests.copyFromMockApis(mockApis, 'http://127.0.0.1:9000', {
    targetDir: 'ImportedMock',
  })
  assert.equal(copied.length, 1)
  assert.equal(copied[0].directory_path, 'ImportedMock/Core')
  assert.ok(requests.activeDirectories.includes('ImportedMock'))
  assert.ok(requests.activeDirectories.includes('ImportedMock/Core'))
})
