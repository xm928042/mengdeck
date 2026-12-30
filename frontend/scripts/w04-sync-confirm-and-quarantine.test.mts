import assert from 'node:assert/strict'
import test from 'node:test'
import { createPinia, setActivePinia } from 'pinia'
import {
  HOST_IPC_COMMANDS,
  HostClient,
  type HostTransport,
} from '../src/services/hostClient.ts'
import { useBankStore } from '../src/stores/bank.ts'
import { useRequestsStore } from '../src/stores/requests.ts'
import { useStorageStore } from '../src/stores/storage.ts'
import { useSyncStore } from '../src/stores/sync.ts'
import type { PersonalSyncPushOutcome, WorkspaceParseError } from '../src/types/host.ts'

test('useSyncStore defaults conflict_strategy to fail and gates server.sync_confirm_deletes_required', async () => {
  setActivePinia(createPinia())
  const sync = useSyncStore()
  const pushCalls: Array<Record<string, unknown>> = []

  const transport: HostTransport = {
    async invoke(cmd, args) {
      if (cmd === HOST_IPC_COMMANDS.personalSyncCommitPush) {
        const req = (args.request ?? {}) as Record<string, unknown>
        pushCalls.push(req)
        if (!req.confirm_deletes) {
          return {
            synced: false,
            conflict: false,
            conflict_count: 0,
            pull_count: 0,
            confirm_required: true,
            confirm_code: 'server.sync_confirm_deletes_required',
            pending_delete_keys: ['request:a'],
            plan: null,
            space: null,
            base_hashes: {},
            revision: 'rev-1',
            error: {
              code: 'server.sync_confirm_deletes_required',
              message_zh: '需要确认删除云端实体',
              message_en: 'Delete confirmation required',
            },
          } satisfies PersonalSyncPushOutcome
        }
        return {
          synced: true,
          conflict: false,
          conflict_count: 0,
          pull_count: 0,
          confirm_required: false,
          confirm_code: null,
          pending_delete_keys: [],
          plan: null,
          space: null,
          base_hashes: { 'bank_set:global': 'hash-1' },
          revision: 'rev-2',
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
  assert.equal(sync.personalConflictStrategy, 'fail')

  // First push: server requests delete confirmation. Store must pause and NOT auto-resend.
  const first = await sync.commitPersonalSyncPush()
  assert.equal(first?.confirm_required, true)
  assert.equal(pushCalls.length, 1)
  assert.equal(pushCalls[0]?.conflict_strategy, 'fail')
  assert.equal(pushCalls[0]?.confirm_deletes, undefined)
  assert.ok(sync.pendingDeleteConfirmation)
  assert.equal(sync.pendingDeleteConfirmation.code, 'server.sync_confirm_deletes_required')
  assert.deepEqual(sync.pendingDeleteConfirmation.pending_delete_keys, ['request:a'])

  // Cancelling clears confirmation without sending any network request.
  sync.cancelPendingDeletes()
  assert.equal(sync.pendingDeleteConfirmation, null)
  assert.equal(pushCalls.length, 1)

  // Trigger again and explicitly confirm -> sends second push with confirm_deletes: true.
  await sync.commitPersonalSyncPush()
  assert.equal(pushCalls.length, 2)
  assert.ok(sync.pendingDeleteConfirmation)

  const confirmed = await sync.confirmPendingDeletes()
  assert.equal(confirmed?.synced, true)
  assert.equal(pushCalls.length, 3)
  assert.equal(pushCalls[2]?.conflict_strategy, 'fail')
  assert.equal(pushCalls[2]?.confirm_deletes, true)
  assert.equal(sync.pendingDeleteConfirmation, null)
  assert.equal(sync.personalConflictStrategy, 'fail')
})

test('useSyncStore forwards confirm_replace when server returns server.sync_confirm_replace_required', async () => {
  setActivePinia(createPinia())
  const sync = useSyncStore()
  const pushCalls: Array<Record<string, unknown>> = []

  const transport: HostTransport = {
    async invoke(cmd, args) {
      if (cmd === HOST_IPC_COMMANDS.personalSyncCommitPush) {
        const req = (args.request ?? {}) as Record<string, unknown>
        pushCalls.push(req)
        if (!req.confirm_replace) {
          return {
            synced: false,
            conflict: false,
            conflict_count: 0,
            pull_count: 0,
            confirm_required: true,
            confirm_code: 'server.sync_confirm_replace_required',
            pending_delete_keys: ['env:remote-only'],
            plan: null,
            space: null,
            base_hashes: {},
            revision: 'rev-10',
            error: {
              code: 'server.sync_confirm_replace_required',
              message_zh: '需要确认替换云端空间',
              message_en: 'Replace confirmation required',
            },
          } satisfies PersonalSyncPushOutcome
        }
        return {
          synced: true,
          conflict: false,
          conflict_count: 0,
          pull_count: 0,
          confirm_required: false,
          confirm_code: null,
          pending_delete_keys: [],
          plan: null,
          space: null,
          base_hashes: { 'bank_set:global': 'hash-2' },
          revision: 'rev-11',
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
  await sync.commitPersonalSyncPush()
  assert.equal(pushCalls.length, 1)
  assert.equal(sync.pendingDeleteConfirmation?.code, 'server.sync_confirm_replace_required')
  assert.deepEqual(sync.pendingDeleteConfirmation?.pending_delete_keys, ['env:remote-only'])

  const result = await sync.confirmPendingDeletes()
  assert.equal(result?.synced, true)
  assert.equal(pushCalls.length, 2)
  assert.equal(pushCalls[1]?.confirm_replace, true)
  assert.equal(pushCalls[1]?.confirm_deletes, undefined)
})

test('personal domain stores surface parse_errors without dropping healthy records', async () => {
  setActivePinia(createPinia())
  const storage = useStorageStore()
  const bank = useBankStore()
  const requests = useRequestsStore()

  const envErr: WorkspaceParseError = {
    relative_path: 'environments/broken.env.json',
    error: { code: 'desktop.invalid_json', message_zh: 'JSON 语法错误', message_en: 'Invalid JSON' },
  }
  const bankErr: WorkspaceParseError = {
    relative_path: 'bank/sets/broken.set.json',
    error: { code: 'desktop.invalid_json', message_zh: 'JSON 语法错误', message_en: 'Invalid JSON' },
  }
  const reqErr: WorkspaceParseError = {
    relative_path: 'requests/broken.req.json',
    error: { code: 'desktop.invalid_json', message_zh: 'JSON 语法错误', message_en: 'Invalid JSON' },
  }

  const transport: HostTransport = {
    async invoke(cmd) {
      if (cmd === HOST_IPC_COMMANDS.personalEnvList) {
        return {
          environments: [{ slug: 'dev', name: 'Dev', scope: 'local', is_default: true, variables: [] }],
          parse_errors: [envErr],
        }
      }
      if (cmd === HOST_IPC_COMMANDS.personalBankSetList) {
        return {
          sets: [{ slug: 'global', name: 'Global', description: '', is_builtin: true, variables: [], operations: [] }],
          parse_errors: [bankErr],
        }
      }
      if (cmd === HOST_IPC_COMMANDS.personalRequestList) {
        return {
          requests: [],
          directories: ['smoke'],
          parse_errors: [reqErr],
        }
      }
      return null
    },
    async listen() {
      return () => {}
    },
  }

  const client = new HostClient(transport)
  storage.setClient(client)
  bank.setClient(client)
  requests.setClient(client)

  const envs = await storage.refreshPersonalEnvs()
  assert.equal(envs.length, 1)
  assert.deepEqual(storage.personalEnvParseErrors, [envErr])

  const sets = await bank.refreshPersonalSets()
  assert.equal(sets.length, 1)
  assert.deepEqual(bank.personalBankParseErrors, [bankErr])

  await requests.refreshPersonalRequests()
  assert.deepEqual(requests.personalDirectories, ['smoke'])
  assert.deepEqual(requests.personalRequestParseErrors, [reqErr])
})
