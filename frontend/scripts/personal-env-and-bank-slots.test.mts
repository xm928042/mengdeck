import assert from 'node:assert/strict'
import test from 'node:test'
import { createPinia, setActivePinia } from 'pinia'

import { HOST_IPC_COMMANDS, HostClient, createBrowserDemoTransport } from '../src/services/hostClient.ts'
import { useBankStore } from '../src/stores/bank.ts'
import { useStorageStore } from '../src/stores/storage.ts'
import {
  buildBankSetSecretSlot,
  buildDatasourceSecretSlot,
  buildEnvSecretSlot,
  defaultDatasourceSecretRef,
  isValidBankVarSymbol,
} from '../src/utils/envBankDraft.ts'
import { collectWorkspaceVarCatalog } from '../src/utils/varContext.ts'

test('personal env CRUD defaults local scope and updates active env on slug rename', async () => {
  setActivePinia(createPinia())
  const storage = useStorageStore()
  const client = new HostClient(createBrowserDemoTransport())
  storage.setClient(client)

  await storage.initialize()
  const saved = await storage.savePersonalEnv({
    slug: 'dev-local',
    name: 'Dev Local',
    scope: 'local',
    is_default: false,
    variables: [{ key: 'API_HOST', default_value: 'http://127.0.0.1:9000', is_secret: false, description: 'Host' }],
  })
  assert.equal(saved?.slug, 'dev-local')
  assert.equal(saved?.scope, 'local')

  storage.setActivePersonalEnvSlug('dev-local')
  const renamed = await storage.savePersonalEnv(
    {
      slug: 'dev-local-renamed',
      name: 'Dev Local Renamed',
      scope: 'local',
      is_default: false,
      variables: [],
    },
    'dev-local',
  )
  assert.equal(renamed?.slug, 'dev-local-renamed')
  assert.equal(storage.activePersonalEnvSlug, 'dev-local-renamed')

  assert.equal(await storage.deletePersonalEnv('dev-local-renamed'), true)
  assert.equal(storage.activePersonalEnvSlug, 'local-default')
})

test('canonical secret slot helpers and personal datasource slots align with Rust ds scope', async () => {
  const envSlot = buildEnvSecretSlot({ domain: 'personal', envSlug: 'local', varKey: 'TOKEN' })
  const setSlot = buildBankSetSecretSlot({ domain: 'personal', setSlug: 'global', varKey: 'KEY' })
  const dsSlot = buildDatasourceSecretSlot({ domain: 'personal', datasourceKey: 'pg_main' })

  assert.deepEqual(envSlot, { kind: 'env', domain: 'personal', env_slug: 'local', var_key: 'TOKEN' })
  assert.deepEqual(setSlot, { kind: 'bank_set', domain: 'personal', set_slug: 'global', var_key: 'KEY' })
  assert.deepEqual(dsSlot, { kind: 'datasource', domain: 'personal', datasource_key: 'pg_main' })
  assert.equal(defaultDatasourceSecretRef('pg_main', 'personal'), 'keychain://simmock/personal/ds/pg_main/password')
  assert.equal(defaultDatasourceSecretRef('pg_main', 'project', 'orders'), 'keychain://simmock/project/orders/ds/pg_main/password')

  const client = new HostClient(createBrowserDemoTransport())
  const storedInOs = await client.secretSetSlot(dsSlot, 'pw-123')
  // Browser demo simulates encrypted fallback file (false)
  assert.equal(storedInOs, false)
  assert.equal(await client.secretHasSlot(dsSlot), true)
  await client.secretDeleteSlot(dsSlot)
  assert.equal(await client.secretHasSlot(dsSlot), false)

  const bound = await client.authSecretStoreAndBind({
    domain: 'personal',
    preferred_key: 'bearer-token',
    secret_value: 'sk-live-secret',
  })
  assert.equal(bound.expression, '${env.BEARER_TOKEN}')
  assert.equal(bound.var_key, 'BEARER_TOKEN')
})

test('collectWorkspaceVarCatalog hydrates personal envs, sets, and canonical bank-set secret keys', () => {
  const catalog = collectWorkspaceVarCatalog(
    null,
    'local-dev',
    { 'personal/env/local-dev': ['PERSONAL_KEY'], 'personal/bank-set/orders': ['BANK_TOK'] },
    [],
    [
      {
        slug: 'local-dev',
        name: 'Local Dev',
        scope: 'local',
        is_default: true,
        variables: [{ key: 'BASE_URL', default_value: 'http://127.0.0.1:9000', is_secret: false, description: 'Base' }],
      },
    ],
    [
      {
        slug: 'orders',
        name: 'Orders',
        description: '',
        is_builtin: false,
        variables: [{ key: 'tenant', name: 'tenant_id', value: 't1', is_secret: false, source: 'manual' }],
        operations: [],
      },
    ],
  )
  assert.equal(catalog.activeEnvSlug, 'local-dev')
  assert.equal(catalog.envVars.some((e) => e.key === 'PERSONAL_KEY' && e.isSecret), true)
  assert.equal(
    catalog.varSets.find((s) => s.slug === 'orders')?.variables.some((v) => v.name === 'BANK_TOK' && v.isSecret),
    true,
  )
  assert.equal(isValidBankVarSymbol('tenant_id'), true)
  assert.equal(isValidBankVarSymbol('1tenant'), false)
})

test('useBankStore personal datasource test and delete flow', async () => {
  setActivePinia(createPinia())
  const bank = useBankStore()
  const called: string[] = []
  bank.setClient(new HostClient({
    async invoke(cmd, args) {
      called.push(cmd)
      if (cmd === HOST_IPC_COMMANDS.personalBankDatasourceTest) {
        return { datasource_key: String(args.key), db_type: 'sqlite', ok: true, latency_ms: 4 }
      }
      if (cmd === HOST_IPC_COMMANDS.personalBankDatasourceDelete) return true
      if (cmd === HOST_IPC_COMMANDS.personalBankDatasourceList) return { datasources: [], parse_errors: [] }
      return null
    },
  }))

  const health = await bank.testPersonalDatasource('local_sqlite')
  assert.equal(health?.ok, true)
  assert.equal(bank.healthByKey.local_sqlite?.latency_ms, 4)
  assert.equal(await bank.deletePersonalDatasource('local_sqlite'), true)
  assert.ok(called.includes(HOST_IPC_COMMANDS.personalBankDatasourceTest))
})
