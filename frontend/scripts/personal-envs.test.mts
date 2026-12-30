import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { createPinia, setActivePinia } from 'pinia'

import {
  HostClient,
  HOST_IPC_COMMANDS,
  type HostTransport,
} from '../src/services/hostClient.ts'
import { useStorageStore } from '../src/stores/storage.ts'
import type { EnvironmentSpec } from '../src/types/host.ts'
import { buildSnippetVariableContext } from '../src/utils/codeSnippetGen.ts'

function makeEnv(slug: string, name: string, isDefault = false, baseUrl = 'http://127.0.0.1:9000'): EnvironmentSpec {
  return {
    slug,
    name,
    scope: 'local',
    is_default: isDefault,
    variables: [
      {
        key: 'BASE_URL',
        default_value: baseUrl,
        is_secret: false,
        description: 'Base URL',
      },
    ],
  }
}

function installMemoryLocalStorage() {
  const store = new Map<string, string>()
  const prev = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => {
        store.set(key, value)
      },
      removeItem: (key: string) => {
        store.delete(key)
      },
      clear: () => {
        store.clear()
      },
    },
  })
  return {
    store,
    restore() {
      if (prev) {
        Object.defineProperty(globalThis, 'localStorage', prev)
      } else {
        delete (globalThis as { localStorage?: unknown }).localStorage
      }
    },
  }
}

function createFakeTransport(initial: EnvironmentSpec[]) {
  const envs = new Map<string, EnvironmentSpec>(initial.map((e) => [e.slug, structuredClone(e)]))
  const saved: string[] = []
  const deleted: string[] = []

  const transport: HostTransport = {
    async invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
      if (cmd === HOST_IPC_COMMANDS.personalEnvList) {
        return {
          environments: Array.from(envs.values()).map((e) => structuredClone(e)),
          parse_errors: [],
        } as T
      }
      if (cmd === HOST_IPC_COMMANDS.personalEnvSave) {
        const env = structuredClone(args?.env as EnvironmentSpec)
        envs.set(env.slug, env)
        saved.push(env.slug)
        return structuredClone(env) as T
      }
      if (cmd === HOST_IPC_COMMANDS.personalEnvDelete) {
        const slug = String(args?.slug ?? '')
        deleted.push(slug)
        return envs.delete(slug) as T
      }
      throw new Error(`Unexpected command: ${cmd}`)
    },
    async listen() {
      return () => {}
    },
  }

  return { client: new HostClient(transport), envs, saved, deleted }
}

test('refreshPersonalEnvs auto-selects default environment on initial load', async (t) => {
  const mem = installMemoryLocalStorage()
  t.after(() => mem.restore())
  setActivePinia(createPinia())
  const { client } = createFakeTransport([
    makeEnv('staging', 'Staging', false, 'https://staging.example.com'),
    makeEnv('local-default', 'Local Default', true, 'http://127.0.0.1:9000'),
  ])

  const storage = useStorageStore()
  storage.setClient(client)
  await storage.refreshPersonalEnvs()

  assert.equal(storage.activePersonalEnvSlug, 'local-default')
})

test('setActivePersonalEnvSlug(null) preserves explicit none across refreshPersonalEnvs', async (t) => {
  const mem = installMemoryLocalStorage()
  t.after(() => mem.restore())
  setActivePinia(createPinia())
  const { client } = createFakeTransport([
    makeEnv('local-default', 'Local Default', true),
  ])

  const storage = useStorageStore()
  storage.setClient(client)
  await storage.refreshPersonalEnvs()
  assert.equal(storage.activePersonalEnvSlug, 'local-default')

  storage.setActivePersonalEnvSlug(null)
  await storage.refreshPersonalEnvs()
  assert.equal(storage.activePersonalEnvSlug, null)

  // New store instance honors persisted __none__ sentinel
  setActivePinia(createPinia())
  const storage2 = useStorageStore()
  storage2.setClient(client)
  await storage2.refreshPersonalEnvs()
  assert.equal(storage2.activePersonalEnvSlug, null)
})

test('savePersonalEnvBatch saves, deletes renamed old slug, updates active slug, and falls back on delete', async (t) => {
  const mem = installMemoryLocalStorage()
  t.after(() => mem.restore())
  setActivePinia(createPinia())
  const initial = [
    makeEnv('local-default', 'Local Default', true, 'http://127.0.0.1:9000'),
    makeEnv('qa', 'QA', false, 'https://qa.example.com'),
  ]
  const { client, saved, deleted } = createFakeTransport(initial)

  const storage = useStorageStore()
  storage.setClient(client)
  await storage.refreshPersonalEnvs()
  assert.equal(storage.activePersonalEnvSlug, 'local-default')

  // Rename active env local-default -> local-dev
  const renamedOk = await storage.savePersonalEnvBatch(
    [
      makeEnv('local-dev', 'Local Dev', true, 'http://127.0.0.1:9001'),
      makeEnv('qa', 'QA', false, 'https://qa.example.com'),
    ],
    ['local-default'],
    { 'local-default': 'local-dev' },
  )
  assert.equal(renamedOk, true)
  assert.deepEqual(saved, ['local-dev', 'qa'])
  assert.deepEqual(deleted, ['local-default'])
  assert.equal(storage.activePersonalEnvSlug, 'local-dev')

  // Delete active env local-dev -> auto-select remaining qa
  const deleteOk = await storage.savePersonalEnvBatch(
    [makeEnv('qa', 'QA', true, 'https://qa.example.com')],
    ['local-dev'],
    {},
  )
  assert.equal(deleteOk, true)
  assert.equal(storage.activePersonalEnvSlug, 'qa')
  assert.deepEqual(
    storage.personalEnvs.map((e) => e.slug),
    ['qa'],
  )
})

test('buildSnippetVariableContext resolves personal env BASE_URL when no project workspace is open', () => {
  const ctx = buildSnippetVariableContext(
    null,
    'local-default',
    {},
    [makeEnv('local-default', 'Local Default', true, 'http://127.0.0.1:9000')],
  )
  assert.equal(ctx.envVars.BASE_URL, 'http://127.0.0.1:9000')
})

test('EnvironmentManagerModal enforces singleton built-in local env and hides raw slug in UI', () => {
  const modalSrc = readFileSync(
    new URL('../src/components/modals/EnvironmentManagerModal.vue', import.meta.url),
    'utf8',
  )
  const topbarSrc = readFileSync(
    new URL('../src/components/workbench/TopWorkbenchBar.vue', import.meta.url),
    'utf8',
  )

  assert.equal(modalSrc.includes('data-testid="env-add-local"'), false)
  assert.ok(modalSrc.includes('data-testid="env-add-server"'))
  assert.ok(modalSrc.includes("if (scope !== 'server') return"))
  assert.ok(modalSrc.includes("if (env.scope === 'local') return"))
  assert.ok(modalSrc.includes("if (draftScope.value === 'local' || nextScope === 'local') return"))
  assert.ok(modalSrc.includes('v-if="!isSelectedLocalEnv" class="sm-field"'))
  assert.ok(modalSrc.includes('data-testid="env-local-system-badge"'))
  assert.ok(modalSrc.includes('data-testid="env-local-locked-hint"'))
  assert.ok(modalSrc.includes("t('envManager.systemBadge')"))
  assert.ok(topbarSrc.includes("t('envManager.systemDefaultSub', { n: env.variables.length })"))
})
