import { ref, shallowRef } from 'vue'
import { defineStore } from 'pinia'
import { hostClient, type HostClient } from '../services/hostClient.ts'
import type {
  BankOperationResult,
  BankVariableSetSpec,
  DataSourceHealthReport,
  DataSourceSpec,
  DesktopHostError,
  JsonValue,
  SecretSlotDescriptor,
  WorkspaceParseError,
} from '../types/host.ts'
import { parseHostError } from '../utils/hostError.ts'
import { useWorkspaceStore } from './workspace.ts'

export const useBankStore = defineStore('bank', () => {
  let client: HostClient = hostClient
  let resetGeneration = 0
  const perDatasourceSeq = new Map<string, number>()
  const perOperationSeq = new Map<string, number>()

  const workspace = useWorkspaceStore()

  const testingByKey = ref<Record<string, boolean>>({})
  const healthByKey = ref<Record<string, DataSourceHealthReport>>({})
  const testErrorByKey = ref<Record<string, DesktopHostError | null>>({})
  const executingByKey = ref<Record<string, boolean>>({})
  const execResultByKey = shallowRef<Record<string, BankOperationResult>>({})
  const execErrorByKey = ref<Record<string, DesktopHostError | null>>({})
  const opVarsDraftByKey = ref<Record<string, string>>({})
  const lastError = ref<DesktopHostError | null>(null)

  // Personal Domain variable sets, datasources & operations
  const bankMode = ref<'workspace' | 'personal'>('personal')
  const personalSets = ref<BankVariableSetSpec[]>([])
  const personalBankParseErrors = ref<WorkspaceParseError[]>([])
  const personalDatasources = ref<DataSourceSpec[]>([])
  const personalDatasourceParseErrors = ref<DesktopHostError[]>([])
  const personalLoading = ref(false)
  const personalDsLoading = ref(false)
  const personalSaving = ref(false)
  const personalError = ref<DesktopHostError | null>(null)

  function setClient(customClient: HostClient): void {
    client = customClient
  }

  function clearError(): void {
    lastError.value = null
    personalError.value = null
  }

  function setBankMode(mode: 'workspace' | 'personal'): void {
    bankMode.value = mode
  }

  async function refreshPersonalSets(): Promise<BankVariableSetSpec[]> {
    personalLoading.value = true
    personalError.value = null
    try {
      const snap = await client.personalBankSetList()
      personalSets.value = snap.sets ?? []
      personalBankParseErrors.value = snap.parse_errors ?? []
      return personalSets.value
    } catch (err: unknown) {
      personalError.value = parseHostError(err)
      return personalSets.value
    } finally {
      personalLoading.value = false
    }
  }

  async function savePersonalSet(
    set: BankVariableSetSpec,
    previousSlug?: string | null,
    renamedKeys?: Record<string, string> | null,
  ): Promise<BankVariableSetSpec | null> {
    personalSaving.value = true
    personalError.value = null
    try {
      const sanitized: BankVariableSetSpec = {
        ...set,
        variables: (set.variables ?? []).map((v) =>
          v.is_secret ? { ...v, value: null } : v,
        ),
        operations: set.operations ?? [],
      }
      const saved = await client.personalBankSetSave(
        sanitized,
        previousSlug ?? null,
        renamedKeys ?? null,
      )
      await refreshPersonalSets()
      return saved
    } catch (err: unknown) {
      personalError.value = parseHostError(err)
      return null
    } finally {
      personalSaving.value = false
    }
  }

  async function refreshPersonalDatasources(): Promise<DataSourceSpec[]> {
    personalDsLoading.value = true
    try {
      const snap = await client.personalBankDatasourceList()
      personalDatasources.value = snap.datasources ?? []
      personalDatasourceParseErrors.value = snap.parse_errors ?? []
      return personalDatasources.value
    } catch (err: unknown) {
      personalError.value = parseHostError(err)
      return personalDatasources.value
    } finally {
      personalDsLoading.value = false
    }
  }

  async function savePersonalDatasource(
    datasource: DataSourceSpec,
    password?: string | null,
  ): Promise<DataSourceSpec | null> {
    personalSaving.value = true
    personalError.value = null
    try {
      const saved = await client.personalBankDatasourceSave(datasource, password ?? null)
      await refreshPersonalDatasources()
      return saved
    } catch (err: unknown) {
      personalError.value = parseHostError(err)
      return null
    } finally {
      personalSaving.value = false
    }
  }

  async function deletePersonalDatasource(key: string): Promise<boolean> {
    personalSaving.value = true
    personalError.value = null
    try {
      const ok = await client.personalBankDatasourceDelete(key)
      if (ok) await refreshPersonalDatasources()
      return ok
    } catch (err: unknown) {
      personalError.value = parseHostError(err)
      return false
    } finally {
      personalSaving.value = false
    }
  }

  async function testPersonalDatasource(key: string): Promise<DataSourceHealthReport | null> {
    const cleanKey = key.trim()
    if (!cleanKey) return null
    testingByKey.value = { ...testingByKey.value, [cleanKey]: true }
    testErrorByKey.value = { ...testErrorByKey.value, [cleanKey]: null }
    personalError.value = null
    try {
      const report = await client.personalBankDatasourceTest(cleanKey)
      healthByKey.value = { ...healthByKey.value, [cleanKey]: report }
      return report
    } catch (err: unknown) {
      const parsed = parseHostError(err)
      testErrorByKey.value = { ...testErrorByKey.value, [cleanKey]: parsed }
      personalError.value = parsed
      return null
    } finally {
      testingByKey.value = { ...testingByKey.value, [cleanKey]: false }
    }
  }

  async function setSecretSlot(slot: SecretSlotDescriptor, value: string): Promise<boolean> {
    return client.secretSetSlot(slot, value)
  }

  async function hasSecretSlot(slot: SecretSlotDescriptor): Promise<boolean> {
    return client.secretHasSlot(slot)
  }

  async function deleteSecretSlot(slot: SecretSlotDescriptor): Promise<void> {
    await client.secretDeleteSlot(slot)
  }

  async function deletePersonalSet(slug: string): Promise<boolean> {
    if (slug.trim() === 'global') {
      personalError.value = {
        code: 'desktop.builtin_bank_set_protected',
        message_zh: '内置 global 变量集不允许删除',
        message_en: 'Built-in global variable set cannot be deleted',
      }
      return false
    }
    personalSaving.value = true
    personalError.value = null
    try {
      const ok = await client.personalBankSetDelete(slug)
      if (ok) await refreshPersonalSets()
      return ok
    } catch (err: unknown) {
      personalError.value = parseHostError(err)
      return false
    } finally {
      personalSaving.value = false
    }
  }

  async function runPersonalOperation(
    setSlug: string,
    operationKey: string,
    envSlug?: string | null,
    extraVars?: Record<string, JsonValue>,
  ): Promise<BankOperationResult | null> {
    const key = `${setSlug}:${operationKey}`
    executingByKey.value = { ...executingByKey.value, [key]: true }
    execErrorByKey.value = { ...execErrorByKey.value, [key]: null }
    personalError.value = null
    try {
      const result = await client.personalBankOpRun(
        setSlug,
        operationKey,
        envSlug ?? null,
        extraVars ?? null,
      )
      execResultByKey.value = { ...execResultByKey.value, [key]: result }
      await refreshPersonalSets()
      return result
    } catch (err: unknown) {
      const parsed = parseHostError(err)
      execErrorByKey.value = { ...execErrorByKey.value, [key]: parsed }
      personalError.value = parsed
      return null
    } finally {
      executingByKey.value = { ...executingByKey.value, [key]: false }
    }
  }

  function resetForWorkspace(): void {
    resetGeneration += 1
    perDatasourceSeq.clear()
    perOperationSeq.clear()
    testingByKey.value = {}
    healthByKey.value = {}
    testErrorByKey.value = {}
    executingByKey.value = {}
    execResultByKey.value = {}
    execErrorByKey.value = {}
    opVarsDraftByKey.value = {}
    lastError.value = null
  }

  function setOpVarsDraft(operationKey: string, jsonText: string): void {
    opVarsDraftByKey.value = {
      ...opVarsDraftByKey.value,
      [operationKey]: jsonText,
    }
  }

  async function testDatasource(
    datasourceKey: string,
  ): Promise<DataSourceHealthReport | null> {
    const wsId = workspace.activeWorkspaceId
    if (!wsId) return null

    const gen = resetGeneration
    const keySeq = (perDatasourceSeq.get(datasourceKey) ?? 0) + 1
    perDatasourceSeq.set(datasourceKey, keySeq)

    testingByKey.value = { ...testingByKey.value, [datasourceKey]: true }
    testErrorByKey.value = { ...testErrorByKey.value, [datasourceKey]: null }
    lastError.value = null

    try {
      const report = await client.bankTestDatasource(wsId, datasourceKey)
      if (
        gen !== resetGeneration ||
        workspace.activeWorkspaceId !== wsId ||
        perDatasourceSeq.get(datasourceKey) !== keySeq
      ) {
        return null
      }
      healthByKey.value = {
        ...healthByKey.value,
        [datasourceKey]: report,
      }
      return report
    } catch (err: unknown) {
      if (
        gen === resetGeneration &&
        workspace.activeWorkspaceId === wsId &&
        perDatasourceSeq.get(datasourceKey) === keySeq
      ) {
        const parsed = parseHostError(err)
        testErrorByKey.value = {
          ...testErrorByKey.value,
          [datasourceKey]: parsed,
        }
        lastError.value = parsed
      }
      return null
    } finally {
      if (
        gen === resetGeneration &&
        perDatasourceSeq.get(datasourceKey) === keySeq
      ) {
        testingByKey.value = { ...testingByKey.value, [datasourceKey]: false }
      }
    }
  }

  async function executeOperation(
    operationKey: string,
    vars?: Record<string, JsonValue>,
  ): Promise<BankOperationResult | null> {
    const wsId = workspace.activeWorkspaceId
    if (!wsId) return null

    const gen = resetGeneration
    const keySeq = (perOperationSeq.get(operationKey) ?? 0) + 1
    perOperationSeq.set(operationKey, keySeq)

    executingByKey.value = { ...executingByKey.value, [operationKey]: true }
    execErrorByKey.value = { ...execErrorByKey.value, [operationKey]: null }
    lastError.value = null

    try {
      const result = await client.bankExecuteOperation({
        workspace_id: wsId,
        operation_key: operationKey,
        vars,
      })
      if (
        gen !== resetGeneration ||
        workspace.activeWorkspaceId !== wsId ||
        perOperationSeq.get(operationKey) !== keySeq
      ) {
        return null
      }
      execResultByKey.value = {
        ...execResultByKey.value,
        [operationKey]: result,
      }
      return result
    } catch (err: unknown) {
      if (
        gen === resetGeneration &&
        workspace.activeWorkspaceId === wsId &&
        perOperationSeq.get(operationKey) === keySeq
      ) {
        const parsed = parseHostError(err)
        execErrorByKey.value = {
          ...execErrorByKey.value,
          [operationKey]: parsed,
        }
        lastError.value = parsed
      }
      return null
    } finally {
      if (
        gen === resetGeneration &&
        perOperationSeq.get(operationKey) === keySeq
      ) {
        executingByKey.value = { ...executingByKey.value, [operationKey]: false }
      }
    }
  }

  return {
    testingByKey,
    healthByKey,
    testErrorByKey,
    executingByKey,
    execResultByKey,
    execErrorByKey,
    opVarsDraftByKey,
    lastError,
    bankMode,
    personalSets,
    personalBankParseErrors,
    personalDatasources,
    personalDatasourceParseErrors,
    personalLoading,
    personalDsLoading,
    personalSaving,
    personalError,
    setClient,
    clearError,
    setBankMode,
    refreshPersonalSets,
    savePersonalSet,
    deletePersonalSet,
    refreshPersonalDatasources,
    savePersonalDatasource,
    deletePersonalDatasource,
    testPersonalDatasource,
    setSecretSlot,
    hasSecretSlot,
    deleteSecretSlot,
    runPersonalOperation,
    resetForWorkspace,
    setOpVarsDraft,
    testDatasource,
    executeOperation,
  }
})
