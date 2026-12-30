import assert from 'node:assert/strict'
import test from 'node:test'
import { createPinia, setActivePinia } from 'pinia'

import { HOST_IPC_COMMANDS, HostClient } from '../src/services/hostClient.ts'
import { useSyncStore } from '../src/stores/sync.ts'
import type { PersonalSpaceEnvelope, SimMockProjectEnvelope } from '../src/types/host.ts'
import {
  applySyncMerge,
  extractPersonalSyncEntity,
  extractSyncEntity,
} from '../src/utils/syncDiff.ts'

test('extractSyncEntity and extractPersonalSyncEntity resolve canonical bank_ds: prefix and kind fallback', () => {
  const ds = {
    key: 'pg_main',
    name: 'Main PG',
    scope: 'server' as const,
    managed_by_server: true,
    db_type: 'postgres' as const,
    host: 'db.internal',
    port: 5432,
    database_name: 'simmock',
    username: 'ro',
    is_enabled: true,
  }
  const project = {
    format: 'simmock-project',
    exported_at: '2026-12-28T00:00:00Z',
    project: { code: 'demo', name: 'Demo', description: '', default_port: 9000, directories: [] },
    environments: [],
    apis: [],
    bank: { datasources: [ds], sets: [] },
    scenarios: [],
    load_plans: [],
    assets_manifest: [],
  } as unknown as SimMockProjectEnvelope

  const space = {
    environments: [],
    bank: { datasources: [ds], sets: [] },
    requests: [],
    request_directories: [],
  } as unknown as PersonalSpaceEnvelope

  assert.deepEqual(extractSyncEntity(project, 'bank_ds:pg_main'), ds)
  assert.deepEqual(extractSyncEntity(project, 'bank_datasource:pg_main', 'bank_datasource'), ds)
  assert.deepEqual(extractPersonalSyncEntity(space, 'bank_ds:pg_main'), ds)
  assert.deepEqual(extractPersonalSyncEntity(space, 'bank_datasource:pg_main', 'bank_datasource'), ds)

  const merged = applySyncMerge(
    { ...project, bank: { datasources: [], sets: [] } },
    project,
    {
      items: [
        {
          kind: 'bank_datasource',
          entity_key: 'bank_ds:pg_main',
          status: 'remote_modified',
          action: 'pull',
          base_hash: null,
          local_hash: null,
          remote_hash: 'h1',
          readonly_server_managed: true,
        },
      ],
      unchanged_count: 0,
      push_count: 0,
      pull_count: 1,
      converged_count: 0,
      conflict_count: 0,
      skipped_local_envs: [],
    },
    {},
  )
  assert.equal(merged.mergedProject.bank.datasources.length, 1)
  assert.equal(merged.mergedProject.bank.datasources[0]?.key, 'pg_main')
})

test('useSyncStore captures protocol.secret_plaintext_forbidden, applies pull-merge, and resets on storage root change', async () => {
  setActivePinia(createPinia())
  const sync = useSyncStore()
  let mode: 'plaintext' | 'apply_ok' = 'plaintext'
  sync.setClient(new HostClient({
    async invoke(cmd) {
      if (cmd === HOST_IPC_COMMANDS.personalSyncCommitPush && mode === 'plaintext') {
        throw {
          code: 'protocol.secret_plaintext_forbidden',
          message_zh: '禁止明文密钥同步',
          message_en: 'Plaintext secret forbidden',
        }
      }
      if (cmd === HOST_IPC_COMMANDS.personalSyncApplyPull) {
        return {
          profile_id: 'srv-1',
          server_url: 'https://team.example.com',
          applied: true,
          conflicts: [],
          actions: { 'env:server-dev': 'take_remote' },
          applied_upserts: ['env:server-dev'],
          applied_deletes: [],
          base_hashes: { 'env:server-dev': 'h1' },
          revision: 'rev-2',
          space: null,
        }
      }
      return null
    },
  }))

  assert.equal(await sync.commitPersonalSyncPush(), null)
  assert.equal(sync.plaintextSecretError?.code, 'protocol.secret_plaintext_forbidden')

  mode = 'apply_ok'
  const pulled = await sync.applyPersonalSyncPull()
  assert.equal(pulled?.applied, true)
  assert.deepEqual(pulled?.applied_upserts, ['env:server-dev'])

  sync.resetForStorageRootChange()
  assert.equal(sync.plaintextSecretError, null)
  assert.equal(sync.personalPullApplyResult, null)
  assert.equal(sync.personalPlan, null)
})
