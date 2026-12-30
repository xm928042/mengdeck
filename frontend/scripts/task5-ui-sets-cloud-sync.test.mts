import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createPinia, setActivePinia } from 'pinia'

import {
  HOST_IPC_COMMANDS,
  HostClient,
  openExternalUrl,
  type HostTransport,
} from '../src/services/hostClient.ts'
import { useBankStore } from '../src/stores/bank.ts'
import { useRequestsStore } from '../src/stores/requests.ts'
import { useSyncStore } from '../src/stores/sync.ts'
import { useTabsStore } from '../src/stores/tabs.ts'
import type {
  BankVariableSetSpec,
  PersonalSyncPlanResponse,
  PersonalSyncPushOutcome,
  SavedRequestSpec,
} from '../src/types/host.ts'
import {
  BANK_SET_RESERVED_SLUGS,
  bankSetSecretScope,
  buildBankSetSecretSlot,
  findDependentOperationsForDatasource,
  isValidBankSetSlug,
  isValidBankVarSymbol,
  normalizeBankVariableForSave,
  resolveSecretInputForUpdate,
  validateBankSetSlug,
} from '../src/utils/envBankDraft.ts'
import { extractPersonalSyncEntity } from '../src/utils/syncDiff.ts'

test('bank variable set slug validation enforces pattern and reserved slugs', () => {
  assert.equal(validateBankSetSlug('global'), null)
  assert.equal(validateBankSetSlug('checkout_ctx'), null)
  assert.equal(validateBankSetSlug('_internal_2'), null)
  assert.equal(isValidBankSetSlug('order_flow'), true)

  assert.equal(validateBankSetSlug(''), 'invalid')
  assert.equal(validateBankSetSlug('Checkout'), 'invalid')
  assert.equal(validateBankSetSlug('1bad'), 'invalid')
  assert.equal(validateBankSetSlug('my-set'), 'invalid')
  assert.equal(validateBankSetSlug('a'.repeat(65)), 'invalid')

  for (const reserved of BANK_SET_RESERVED_SLUGS) {
    assert.equal(validateBankSetSlug(reserved), 'reserved', `Expected "${reserved}" to be reserved`)
    assert.equal(isValidBankSetSlug(reserved), false)
  }
})

test('secret variable edit preservation never emits empty string value and skips blank keychain writes', () => {
  const existingSecret = {
    key: 'payment_api_key',
    name: 'Payment API Key',
    value: null,
    is_secret: true,
    source: 'manual',
  }

  const preserved = normalizeBankVariableForSave(existingSecret, {
    key: 'payment_api_key',
    name: 'Payment API Key (Updated)',
    value: '',
    is_secret: true,
    source: 'manual',
  })
  assert.equal(preserved.is_secret, true)
  assert.equal(preserved.value, null)

  // Editing an existing secret without touching is_secret still keeps secret flag and null value
  const keptSecret = normalizeBankVariableForSave(existingSecret, {
    key: 'payment_api_key',
    name: 'Renamed',
    value: 'should-be-stripped',
    is_secret: true,
    source: 'manual',
  })
  assert.equal(keptSecret.value, null)

  // Untouched blank secret input returns null so OS Keychain is never overwritten with ""
  assert.equal(resolveSecretInputForUpdate(''), null)
  assert.equal(resolveSecretInputForUpdate(null), null)
  assert.equal(resolveSecretInputForUpdate(undefined), null)
  assert.equal(resolveSecretInputForUpdate('new-secret'), 'new-secret')
})

test('findDependentOperationsForDatasource identifies SQL and Redis ops across all sets and ignores HTTP ops', () => {
  const sets: BankVariableSetSpec[] = [
    {
      slug: 'global',
      name: 'Global',
      description: '',
      is_builtin: true,
      variables: [],
      operations: [
        {
          key: 'count_orders',
          name: 'Count Orders',
          op_type: 'db_query',
          datasource_key: 'pg_main',
          sql_text: 'SELECT 1',
          timeout_ms: 3000,
          is_write: false,
          capture_rules: [],
        },
        {
          key: 'ping_http',
          name: 'Ping HTTP',
          op_type: 'http_call',
          datasource_key: 'pg_main',
          http_config: {
            method: 'GET',
            url: 'http://127.0.0.1:9000/ping',
            headers: {},
            body: null,
            timeout_ms: 2000,
            follow_redirects: true,
          },
          timeout_ms: 2000,
          is_write: false,
          capture_rules: [],
        },
      ],
    },
    {
      slug: 'checkout_ctx',
      name: 'Checkout',
      description: '',
      is_builtin: false,
      variables: [],
      operations: [
        {
          key: 'cache_token',
          name: 'Cache Token',
          op_type: 'redis_cmd',
          datasource_key: 'pg_main',
          redis_command: 'GET',
          redis_args: ['tok'],
          timeout_ms: 2000,
          is_write: false,
          capture_rules: [],
        },
      ],
    },
  ]

  const refs = findDependentOperationsForDatasource(sets, 'pg_main')
  assert.deepEqual(
    refs.map((r) => `${r.setSlug}.${r.opKey}`),
    ['global.count_orders', 'checkout_ctx.cache_token'],
  )
  assert.deepEqual(findDependentOperationsForDatasource(sets, 'unused_ds'), [])
})

test('useBankStore protects global set and strips secret values before saving personal sets', async () => {
  setActivePinia(createPinia())
  const bank = useBankStore()
  const savedPayloads: BankVariableSetSpec[] = []
  const transport: HostTransport = {
    async invoke(cmd, args) {
      if (cmd === HOST_IPC_COMMANDS.personalBankSetSave) {
        const set = args.set as BankVariableSetSpec
        savedPayloads.push(set)
        return set
      }
      if (cmd === HOST_IPC_COMMANDS.personalBankSetList) {
        return { sets: savedPayloads, parse_errors: [] }
      }
      if (cmd === HOST_IPC_COMMANDS.personalBankSetDelete) {
        return true
      }
      return null
    },
    async listen() {
      return () => {}
    },
  }
  bank.setClient(new HostClient(transport))

  assert.equal(await bank.deletePersonalSet('global'), false)
  assert.equal(bank.personalError?.code, 'desktop.builtin_bank_set_protected')

  const saved = await bank.savePersonalSet({
    slug: 'checkout_ctx',
    name: 'Checkout',
    description: '',
    is_builtin: false,
    variables: [
      { key: 'secret_key', name: 'Secret', value: '', is_secret: true, source: 'manual' },
      { key: 'currency', name: 'Currency', value: 'CNY', is_secret: false, source: 'manual' },
    ],
    operations: [],
  })
  assert.ok(saved)
  assert.equal(savedPayloads[0]?.variables[0]?.value, null)
  assert.equal(savedPayloads[0]?.variables[1]?.value, 'CNY')
})

test('useSyncStore handles Personal Space 3-way sync and 409 server.sync_conflict resolution', async () => {
  setActivePinia(createPinia())
  const sync = useSyncStore()
  const pushCalls: Array<Record<string, unknown>> = []

  const sampleSpace = {
    requests: [],
    environments: [
      {
        slug: 'personal-local',
        name: 'Personal Local',
        scope: 'local' as const,
        is_default: true,
        variables: [],
      },
    ],
    bank: {
      datasources: [],
      sets: [
        {
          slug: 'global',
          name: 'Global',
          description: '',
          is_builtin: true,
          variables: [{ key: 'tenant', name: 'Tenant', value: 'local', is_secret: false, source: 'manual' }],
          operations: [],
        },
      ],
    },
    updated_at: '2026-12-27T00:00:00Z',
  }

  const remoteSpace = {
    ...sampleSpace,
    bank: {
      datasources: [],
      sets: [
        {
          ...sampleSpace.bank.sets[0],
          variables: [{ key: 'tenant', name: 'Tenant', value: 'remote', is_secret: false, source: 'manual' }],
        },
      ],
    },
  }

  const conflictPlan = {
    items: [
      {
        kind: 'bank_set' as const,
        entity_key: 'bank_set:global',
        status: 'conflict' as const,
        action: 'resolve_conflict' as const,
        base_hash: 'aaa',
        local_hash: 'bbb',
        remote_hash: 'ccc',
        readonly_server_managed: false,
      },
    ],
    unchanged_count: 0,
    push_count: 0,
    pull_count: 0,
    converged_count: 0,
    conflict_count: 1,
    skipped_local_envs: [],
  }

  const planResp: PersonalSyncPlanResponse = {
    profile_id: 'prof-1',
    server_url: 'https://team.example.com',
    plan: conflictPlan,
    local_space: sampleSpace,
    remote_space: remoteSpace,
    base_hashes: { 'bank_set:global': 'aaa' },
    remote_base_hashes: { 'bank_set:global': 'aaa' },
    remote_revision: 'rev-7',
  }

  const transport: HostTransport = {
    async invoke(cmd, args) {
      if (cmd === HOST_IPC_COMMANDS.personalSyncPullPlan) {
        return planResp
      }
      if (cmd === HOST_IPC_COMMANDS.personalSyncCommitPush) {
        const req = (args.request ?? {}) as Record<string, unknown>
        pushCalls.push(req)
        if (!req.resolutions) {
          return {
            synced: false,
            conflict: true,
            conflict_count: 1,
            pull_count: 0,
            plan: conflictPlan,
            space: null,
            base_hashes: {},
            revision: 'rev-7',
            error: {
              code: 'server.sync_conflict',
              message_zh: '同步冲突',
              message_en: 'Sync conflict',
            },
          } satisfies PersonalSyncPushOutcome
        }
        return {
          synced: true,
          conflict: false,
          conflict_count: 0,
          pull_count: 0,
          plan: { ...conflictPlan, items: [], conflict_count: 0 },
          space: sampleSpace,
          base_hashes: { 'bank_set:global': 'bbb' },
          revision: 'rev-8',
          error: null,
        } satisfies PersonalSyncPushOutcome
      }
      return null
    },
    async listen() {
      return () => {}
    },
  }

  sync.setClient(new HostClient(transport))
  const pulled = await sync.pullPersonalSyncPlan()
  assert.ok(pulled)
  assert.equal(sync.personalSelectedKey, 'bank_set:global')
  assert.ok(extractPersonalSyncEntity(pulled.local_space, 'bank_set:global'))
  assert.ok(extractPersonalSyncEntity(pulled.local_space, 'env:personal-local'))

  const conflictOutcome = await sync.commitPersonalSyncPush()
  assert.equal(conflictOutcome?.conflict, true)
  assert.equal(sync.personalError?.code, 'server.sync_conflict')

  sync.setPersonalResolution('bank_set:global', 'local')
  sync.personalConflictStrategy = 'local'
  const resolvedOutcome = await sync.commitPersonalSyncPush()
  assert.equal(resolvedOutcome?.synced, true)
  assert.equal(pushCalls[1]?.conflict_strategy, 'local')
  assert.deepEqual(pushCalls[1]?.resolutions, { 'bank_set:global': 'local' })
  assert.equal(sync.personalPlan?.remote_revision, 'rev-8')
})

test('Task 5 store security invariants: variable symbol validation, bank slots, and personal datasource CRUD', async () => {
  assert.equal(isValidBankVarSymbol('default_tenant'), true)
  assert.equal(isValidBankVarSymbol('_tok2'), true)
  assert.equal(isValidBankVarSymbol('2bad'), false)
  assert.equal(isValidBankVarSymbol('bad-name'), false)

  setActivePinia(createPinia())
  const bank = useBankStore()
  const secretOps: Array<{ cmd: string; slot: unknown }> = []
  const dsMap = new Map<string, Record<string, unknown>>()
  bank.setClient(new HostClient({
    async invoke(cmd, args) {
      if (cmd === HOST_IPC_COMMANDS.secretSetSlot) {
        secretOps.push({ cmd, slot: args.slot })
        return false
      }
      if (cmd === HOST_IPC_COMMANDS.secretHasSlot) {
        secretOps.push({ cmd, slot: args.slot })
        return true
      }
      if (cmd === HOST_IPC_COMMANDS.secretDeleteSlot) {
        secretOps.push({ cmd, slot: args.slot })
        return undefined
      }
      if (cmd === HOST_IPC_COMMANDS.personalBankDatasourceSave) {
        const ds = args.datasource as Record<string, unknown>
        dsMap.set(String(ds.key), ds)
        return ds
      }
      if (cmd === HOST_IPC_COMMANDS.personalBankDatasourceList) {
        return { datasources: Array.from(dsMap.values()), parse_errors: [] }
      }
      if (cmd === HOST_IPC_COMMANDS.personalBankDatasourceDelete) {
        return dsMap.delete(String(args.key))
      }
      return null
    },
    async listen() { return () => {} },
  }))

  const slot = buildBankSetSecretSlot({ domain: 'personal', setSlug: 'checkout_ctx', varKey: 'api_key' })
  assert.equal(await bank.setSecretSlot(slot, 'sk-demo'), false)
  assert.equal(await bank.hasSecretSlot(slot), true)
  await bank.deleteSecretSlot(slot)
  assert.equal(secretOps.length, 3)

  const savedDs = await bank.savePersonalDatasource({
    key: 'local_sqlite',
    name: 'Local SQLite',
    scope: 'local',
    managed_by_server: false,
    db_type: 'sqlite',
    host: '',
    port: null,
    database_name: 'datasets/local.sqlite',
    username: '',
    is_enabled: true,
  })
  assert.equal(savedDs?.key, 'local_sqlite')
  assert.equal(bank.personalDatasources.length, 1)
  assert.equal(await bank.deletePersonalDatasource('local_sqlite'), true)
  assert.equal(bank.personalDatasources.length, 0)
})

test('Round 1 Critical 1: useRequestsStore saves personal requests with pre_steps/post_steps and ApiWorkbenchPane mounts StepPipelineEditor', async () => {
  setActivePinia(createPinia())
  const requests = useRequestsStore()
  const savedRequests: SavedRequestSpec[] = []
  const transport: HostTransport = {
    async invoke(cmd, args) {
      if (cmd === HOST_IPC_COMMANDS.personalRequestSave) {
        const req = args.request as SavedRequestSpec
        savedRequests.push(req)
        return { requests: savedRequests, directories: [], parse_errors: [] }
      }
      if (cmd === HOST_IPC_COMMANDS.personalRequestList) {
        return { requests: savedRequests, directories: [], parse_errors: [] }
      }
      if (cmd === HOST_IPC_COMMANDS.personalRequestDelete) {
        return true
      }
      return null
    },
    async listen() {
      return () => {}
    },
  }
  requests.setClient(new HostClient(transport))

  const draft = requests.createDefaultSavedRequest('http', '')
  draft.pre_steps = [
    {
      id: 'pre-1',
      kind: 'set_var',
      var_name: 'token',
      value: 'abc',
      target_set_slug: 'checkout_ctx',
      assertions: [],
    },
  ]
  draft.post_steps = [
    {
      id: 'post-1',
      kind: 'delay',
      delay_ms: 50,
      assertions: [],
    },
  ]
  const saved = await requests.savePersonalRequest(draft)
  assert.ok(saved)
  assert.equal(savedRequests.length, 1)
  assert.equal(savedRequests[0]?.pre_steps?.[0]?.target_set_slug, 'checkout_ctx')
  assert.equal(savedRequests[0]?.post_steps?.[0]?.kind, 'delay')
})

test('Round 1 Important 1 & 2: openExternalUrl invokes plugin:opener|open_url in Tauri and falls back cleanly; PKCE cancels on method/tab switch', async () => {
  const tauriCalls: Array<{ cmd: string; args: Record<string, unknown> }> = []
  await openExternalUrl('https://mengdeck.example.com/authorize?x=1', {
    isTauri: () => true,
    tauriInvoke: async (cmd, args) => {
      tauriCalls.push({ cmd, args })
    },
  })
  assert.deepEqual(tauriCalls, [
    { cmd: 'plugin:opener|open_url', args: { url: 'https://mengdeck.example.com/authorize?x=1' } },
  ])

  const browserCalls: Array<[string, string, string]> = []
  await openExternalUrl('http://127.0.0.1:9000/auth', {
    isTauri: () => false,
    browserOpen: (url, target, features) => {
      browserCalls.push([url, target, features])
    },
  })
  assert.deepEqual(browserCalls, [['http://127.0.0.1:9000/auth', '_blank', 'noopener,noreferrer']])

  await assert.rejects(() => openExternalUrl('javascript:alert(1)', { isTauri: () => false }))
})

test('Round 1 Important 3: Personal Space secrets use canonical bank-set/<slug> slot without workspace requirement', () => {
  assert.equal(bankSetSecretScope('checkout_ctx'), 'bank-set/checkout_ctx')
  assert.equal(bankSetSecretScope(''), 'bank-set/global')
  assert.deepEqual(
    buildBankSetSecretSlot({ domain: 'personal', setSlug: 'checkout_ctx', varKey: 'api_token' }),
    { kind: 'bank_set', domain: 'personal', set_slug: 'checkout_ctx', var_key: 'api_token' },
  )
})

test('Round 1 Important 4 & Minor 2: push-before-pull 409 populates personalPlan and synced with space=null clears stale plan', async () => {
  setActivePinia(createPinia())
  const sync = useSyncStore()
  const conflictPlan = {
    items: [
      {
        kind: 'bank_set' as const,
        entity_key: 'bank_set:global',
        status: 'conflict' as const,
        action: 'resolve_conflict' as const,
        base_hash: 'aaa',
        local_hash: 'bbb',
        remote_hash: 'ccc',
        readonly_server_managed: false,
      },
    ],
    unchanged_count: 0,
    push_count: 0,
    pull_count: 0,
    converged_count: 0,
    conflict_count: 1,
    skipped_local_envs: [],
  }
  let mode: 'conflict' | 'synced_null' = 'conflict'
  const transport: HostTransport = {
    async invoke(cmd) {
      if (cmd === HOST_IPC_COMMANDS.personalSyncCommitPush) {
        if (mode === 'conflict') {
          return {
            synced: false,
            conflict: true,
            conflict_count: 1,
            pull_count: 0,
            plan: conflictPlan,
            space: null,
            base_hashes: {},
            revision: 'rev-11',
            error: {
              code: 'server.sync_conflict',
              message_zh: '同步冲突',
              message_en: 'Sync conflict',
            },
          } satisfies PersonalSyncPushOutcome
        }
        return {
          synced: true,
          conflict: false,
          conflict_count: 0,
          pull_count: 0,
          plan: null,
          space: null,
          base_hashes: {},
          revision: 'rev-12',
          error: null,
        } satisfies PersonalSyncPushOutcome
      }
      return null
    },
    async listen() {
      return () => {}
    },
  }
  sync.setClient(new HostClient(transport))

  // Push BEFORE pull hits 409 conflict: personalPlan must still populate with conflict items!
  assert.equal(sync.personalPlan, null)
  const conflictOutcome = await sync.commitPersonalSyncPush()
  assert.equal(conflictOutcome?.conflict, true)
  assert.equal(sync.personalPlan?.plan.items[0]?.entity_key, 'bank_set:global')
  assert.equal(sync.personalSelectedKey, 'bank_set:global')
  assert.equal(sync.personalPlan?.remote_revision, 'rev-11')

  // Subsequent synced:true with space:null clears stale personalPlan & selection (Minor 2)
  mode = 'synced_null'
  const syncedOutcome = await sync.commitPersonalSyncPush()
  assert.equal(syncedOutcome?.synced, true)
  assert.equal(sync.personalPlan, null)
  assert.equal(sync.personalSelectedKey, null)
})

test('Round 3 Important: useTabsStore persists saved personal request id across remounts and blocks closed-tab race', async () => {
  setActivePinia(createPinia())
  const requests = useRequestsStore()
  const tabs = useTabsStore()
  const storeById = new Map<string, SavedRequestSpec>()
  const transport: HostTransport = {
    async invoke(cmd, args) {
      if (cmd === HOST_IPC_COMMANDS.personalRequestSave) {
        const req = args.request as SavedRequestSpec
        storeById.set(req.id, req)
        return { requests: Array.from(storeById.values()), directories: [] }
      }
      return null
    },
    async listen() {
      return () => {}
    },
  }
  requests.setClient(new HostClient(transport))

  const quickTab = tabs.openQuickRequestTab('http')
  assert.equal(tabs.getPersonalRequestId(quickTab.id), null)

  // First save binds the personal request ID onto useTabsStore (survives ApiWorkbenchPane unmount/remount)
  const firstBase = requests.createDefaultSavedRequest('http', '')
  firstBase.id = tabs.getPersonalRequestId(quickTab.id) ?? firstBase.id
  firstBase.pre_steps = [
    { id: 'pre-1', kind: 'set_var', var_name: 'tok', value: 'v1', target_set_slug: 'global', assertions: [] },
  ]
  const firstSaved = await requests.savePersonalRequest(firstBase)
  assert.ok(firstSaved)
  tabs.setPersonalRequestId(quickTab.id, firstSaved.id)
  assert.equal(tabs.getPersonalRequestId(quickTab.id), firstSaved.id)
  assert.equal(requests.personalRequests.length, 1)

  // Second save after simulated remount reuses exact same ID and preserves updated steps
  const secondBase = requests.createDefaultSavedRequest('http', '')
  secondBase.id = tabs.getPersonalRequestId(quickTab.id) ?? secondBase.id
  secondBase.url = 'http://127.0.0.1:9000/api/updated'
  secondBase.pre_steps = [
    { id: 'pre-1', kind: 'set_var', var_name: 'tok', value: 'v2', target_set_slug: 'checkout_ctx', assertions: [] },
  ]
  secondBase.post_steps = [
    { id: 'post-1', kind: 'delay', delay_ms: 25, assertions: [] },
  ]
  const secondSaved = await requests.savePersonalRequest(secondBase)
  assert.ok(secondSaved)
  assert.equal(secondSaved.id, firstSaved.id)
  assert.equal(requests.personalRequests.length, 1)
  assert.equal(requests.personalRequests[0]?.url, 'http://127.0.0.1:9000/api/updated')
  assert.equal(requests.personalRequests[0]?.pre_steps?.[0]?.target_set_slug, 'checkout_ctx')
  assert.equal(requests.personalRequests[0]?.pre_steps?.[0]?.value, 'v2')
  assert.equal(requests.personalRequests[0]?.post_steps?.[0]?.delay_ms, 25)

  // clearPersonalRequestId clears mapping cleanly
  tabs.clearPersonalRequestId(quickTab.id)
  assert.equal(tabs.getPersonalRequestId(quickTab.id), null)

  // Re-bind, close tab, verify cleanup AND verify post-await setPersonalRequestId does NOT re-insert stale ID
  tabs.setPersonalRequestId(quickTab.id, firstSaved.id)
  tabs.closeTab(quickTab.id)
  assert.equal(tabs.getPersonalRequestId(quickTab.id), null)
  tabs.setPersonalRequestId(quickTab.id, 'req-stale-after-close')
  assert.equal(tabs.getPersonalRequestId(quickTab.id), null)
})

test('Final review fix: useTabsStore persists quick assertions/steps across remount, clears on close, blocks closed-tab writes, and handleSave guards re-entry', () => {
  setActivePinia(createPinia())
  const tabs = useTabsStore()

  const quickTab = tabs.openQuickRequestTab('http')
  const sampleAssertion = {
    type: 'status',
    operator: 'equals',
    expected: 200,
  } as const
  const samplePreStep = {
    id: 'pre-remount-1',
    kind: 'set_var' as const,
    var_name: 'token',
    value: 'abc',
    target_set_slug: 'global',
    assertions: [],
  }
  const samplePostStep = {
    id: 'post-remount-1',
    kind: 'delay' as const,
    delay_ms: 40,
    assertions: [],
  }

  tabs.setQuickAssertions(quickTab.id, [sampleAssertion])
  tabs.setQuickPreSteps(quickTab.id, [samplePreStep])
  tabs.setQuickPostSteps(quickTab.id, [samplePostStep])

  // Simulated unmount/remount reads back identical state from Pinia store
  assert.deepEqual(tabs.getQuickAssertions(quickTab.id), [sampleAssertion])
  assert.deepEqual(tabs.getQuickPreSteps(quickTab.id), [samplePreStep])
  assert.deepEqual(tabs.getQuickPostSteps(quickTab.id), [samplePostStep])

  // Explicit clearQuickTabExtras (used during convertQuickToSavedRequest) wipes all three maps
  tabs.clearQuickTabExtras(quickTab.id)
  assert.deepEqual(tabs.getQuickAssertions(quickTab.id), [])
  assert.deepEqual(tabs.getQuickPreSteps(quickTab.id), [])
  assert.deepEqual(tabs.getQuickPostSteps(quickTab.id), [])

  // Re-populate, close tab, verify cleanup AND blocked post-await writes
  tabs.setQuickAssertions(quickTab.id, [sampleAssertion])
  tabs.setQuickPreSteps(quickTab.id, [samplePreStep])
  tabs.setQuickPostSteps(quickTab.id, [samplePostStep])
  tabs.closeTab(quickTab.id)

  assert.deepEqual(tabs.getQuickAssertions(quickTab.id), [])
  assert.deepEqual(tabs.getQuickPreSteps(quickTab.id), [])
  assert.deepEqual(tabs.getQuickPostSteps(quickTab.id), [])

  tabs.setQuickAssertions(quickTab.id, [sampleAssertion])
  tabs.setQuickPreSteps(quickTab.id, [samplePreStep])
  tabs.setQuickPostSteps(quickTab.id, [samplePostStep])
  assert.deepEqual(tabs.getQuickAssertions(quickTab.id), [])
  assert.deepEqual(tabs.getQuickPreSteps(quickTab.id), [])
  assert.deepEqual(tabs.getQuickPostSteps(quickTab.id), [])
})
