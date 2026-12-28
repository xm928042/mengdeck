import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createPinia, setActivePinia } from 'pinia'

import { HOST_IPC_COMMANDS, HostClient, type HostTransport } from '../src/services/hostClient.ts'
import { useBankStore } from '../src/stores/bank.ts'
import { useSyncStore } from '../src/stores/sync.ts'
import type {
  BankVariableSetSpec,
  PersonalSyncPlanResponse,
  PersonalSyncPushOutcome,
} from '../src/types/host.ts'
import {
  BANK_SET_RESERVED_SLUGS,
  findDependentOperationsForDatasource,
  isValidBankSetSlug,
  normalizeBankVariableForSave,
  resolveSecretInputForUpdate,
  validateBankSetSlug,
} from '../src/utils/envBankDraft.ts'
import { extractPersonalSyncEntity } from '../src/utils/syncDiff.ts'

const frontendRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const srcDir = path.join(frontendRoot, 'src')

function readSrc(relPath: string): string {
  return fs.readFileSync(path.join(srcDir, relPath), 'utf8')
}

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
        return savedPayloads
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

test('Task 5 UI security & feature wiring invariants hold across components', () => {
  const bankSrc = readSrc('components/bank/DataBankWorkbenchPane.vue')
  assert.ok(bankSrc.includes('validateBankSetSlug'))
  assert.ok(bankSrc.includes('normalizeBankVariableForSave'))
  assert.ok(bankSrc.includes('resolveSecretInputForUpdate'))
  assert.ok(bankSrc.includes('findDependentOperationsForDatasource'))
  assert.ok(bankSrc.includes('bank.varOverwriteTitle'))
  assert.ok(bankSrc.includes('bank.dsCascadeWarnTitle'))
  assert.ok(bankSrc.includes('http_call'))
  assert.ok(bankSrc.includes('personalReadonlyDsNote'))

  const settingsSrc = readSrc('components/modals/SettingsModal.vue')
  assert.ok(settingsSrc.includes('storage.root'))
  assert.ok(settingsSrc.includes('storage.status?.notice'))
  assert.ok(settingsSrc.includes('storage.changeRoot'))
  assert.ok(settingsSrc.includes("id: 'cloud'"))
  assert.ok(settingsSrc.includes('serverAuthStartPkce'))
  assert.ok(settingsSrc.includes('cloudPkceCopyUrlBtn'))
  assert.ok(settingsSrc.includes('serverAuthPkceStatus'))
  assert.ok(settingsSrc.includes('serverAuthCancelPkce'))
  assert.ok(settingsSrc.includes('clearPkcePollTimer'))
  assert.ok(settingsSrc.includes('auth.password_change_required'))
  assert.ok(settingsSrc.includes('cloudAllowInsecureHttp = ref(false)'))
  assert.ok(settingsSrc.includes('wipeCloudSecrets()'))
  assert.equal(/localStorage|sessionStorage/.test(settingsSrc), false)

  const syncSrc = readSrc('components/sync/SyncWorkbenchPane.vue')
  assert.ok(syncSrc.includes('pullPersonalSyncPlan'))
  assert.ok(syncSrc.includes('commitPersonalSyncPush'))
  assert.ok(syncSrc.includes('personal-sync-conflict-banner'))
  assert.ok(syncSrc.includes('extractPersonalSyncEntity'))
  assert.ok(syncSrc.includes('sync-projects-overview'))

  const topbarSrc = readSrc('components/workbench/TopWorkbenchBar.vue')
  assert.ok(topbarSrc.includes("workbench.openSettingsModal('cloud')"))
  assert.ok(topbarSrc.includes("workbench.setActiveModule('sync')"))
})
