import { computed, ref, shallowRef } from 'vue'
import { defineStore } from 'pinia'
import { hostClient, type HostClient } from '../services/hostClient.ts'
import type {
  DesktopHostError,
  PersonalSyncApplyPullResponse,
  PersonalSyncPlanResponse,
  PersonalSyncPushOutcome,
  PersonalSyncPushRequest,
  SimMockProjectEnvelope,
  SyncPlan,
  SyncPushOutcome,
  WorkspaceSnapshot,
} from '../types/host.ts'
import { defaultSyncTokenSecretRef } from '../utils/envBankDraft.ts'
import { parseHostError } from '../utils/hostError.ts'
import { applySyncMerge, type SyncResolutionChoice } from '../utils/syncDiff.ts'
import { useDebugStore } from './debug.ts'
import { PERSONAL_REQUEST_SCOPE, useRequestsStore } from './requests.ts'
import { useStorageStore } from './storage.ts'
import { useTabsStore } from './tabs.ts'
import { useWorkspaceStore } from './workspace.ts'

export interface PendingDeleteConfirmation {
  code: 'server.sync_confirm_deletes_required' | 'server.sync_confirm_replace_required'
  message: DesktopHostError
  pending_delete_keys: string[]
  request: PersonalSyncPushRequest
}

interface RememberedSyncConfig {
  serverUrl: string
  projectId: string
  tokenSecretRef: string
  includeLocalEnvs: boolean
}

export const useSyncStore = defineStore('sync', () => {
  let client: HostClient = hostClient
  let workspaceGeneration = 0
  let pullSeq = 0
  let commitSeq = 0
  let pushSeq = 0
  const configByWorkspace = new Map<string, RememberedSyncConfig>()

  const workspace = useWorkspaceStore()

  const boundWorkspaceId = ref<string | null>(null)
  const serverUrl = ref<string>('')
  const projectId = ref<string>('')
  const tokenSecretRef = ref<string>('')
  const includeLocalEnvs = ref<boolean>(false)

  const pulling = ref<boolean>(false)
  const committing = ref<boolean>(false)
  const pushing = ref<boolean>(false)
  const remoteProject = shallowRef<SimMockProjectEnvelope | null>(null)
  const syncPlan = shallowRef<SyncPlan | null>(null)
  const planSnapshotRevision = ref<number | null>(null)
  const resolutions = ref<Record<string, SyncResolutionChoice>>({})
  const selectedEntityKey = ref<string | null>(null)
  const lastOutcome = shallowRef<SyncPushOutcome | null>(null)
  const lastError = ref<DesktopHostError | null>(null)

  // Unified Sync Center tab & Personal Space 3-way sync state
  const centerTab = ref<'personal' | 'projects'>('personal')
  const personalPlan = shallowRef<PersonalSyncPlanResponse | null>(null)
  const personalPulling = ref<boolean>(false)
  const personalPullApplying = ref<boolean>(false)
  const personalPullApplyResult = shallowRef<PersonalSyncApplyPullResponse | null>(null)
  const personalPushing = ref<boolean>(false)
  const personalOutcome = shallowRef<PersonalSyncPushOutcome | null>(null)
  const personalError = ref<DesktopHostError | null>(null)
  const personalConflictStrategy = ref<string>('fail')
  const personalResolutions = ref<Record<string, 'local' | 'remote'>>({})
  const personalSelectedKey = ref<string | null>(null)
  const pendingDeleteConfirmation = ref<PendingDeleteConfirmation | null>(null)
  const plaintextSecretError = ref<DesktopHostError | null>(null)

  const conflictKeys = computed<string[]>(() =>
    (syncPlan.value?.items ?? [])
      .filter((item) => item.status === 'conflict')
      .map((item) => item.entity_key),
  )

  const unresolvedConflictKeys = computed<string[]>(() =>
    conflictKeys.value.filter((key) => !resolutions.value[key]),
  )

  const isBusy = computed<boolean>(
    () => pulling.value || committing.value || pushing.value,
  )

  const isPlanCurrent = computed<boolean>(
    () =>
      syncPlan.value !== null &&
      planSnapshotRevision.value !== null &&
      planSnapshotRevision.value === workspace.persistedRevision,
  )

  const canApplyCommit = computed<boolean>(
    () =>
      Boolean(remoteProject.value && syncPlan.value) &&
      !workspace.isDirty &&
      isPlanCurrent.value &&
      !isBusy.value &&
      unresolvedConflictKeys.value.length === 0 &&
      ((syncPlan.value?.pull_count ?? 0) > 0 ||
        (syncPlan.value?.conflict_count ?? 0) > 0 ||
        (syncPlan.value?.converged_count ?? 0) > 0),
  )

  const canPush = computed<boolean>(
    () =>
      Boolean(workspace.activeWorkspaceId) &&
      syncPlan.value !== null &&
      !workspace.isDirty &&
      isPlanCurrent.value &&
      !isBusy.value &&
      syncPlan.value.conflict_count === 0 &&
      syncPlan.value.pull_count === 0,
  )

  function setClient(customClient: HostClient): void {
    client = customClient
  }

  function clearError(): void {
    lastError.value = null
    personalError.value = null
    plaintextSecretError.value = null
  }

  function resetForStorageRootChange(): void {
    workspaceGeneration += 1
    pullSeq += 1
    commitSeq += 1
    pushSeq += 1
    configByWorkspace.clear()
    boundWorkspaceId.value = null
    remoteProject.value = null
    syncPlan.value = null
    planSnapshotRevision.value = null
    resolutions.value = {}
    selectedEntityKey.value = null
    lastOutcome.value = null
    lastError.value = null
    personalPlan.value = null
    personalPullApplyResult.value = null
    personalOutcome.value = null
    personalError.value = null
    personalResolutions.value = {}
    personalSelectedKey.value = null
    pendingDeleteConfirmation.value = null
    plaintextSecretError.value = null
  }

  async function applyPersonalSyncPull(): Promise<PersonalSyncApplyPullResponse | null> {
    personalPullApplying.value = true
    personalError.value = null
    personalPullApplyResult.value = null
    try {
      const res = await client.personalSyncApplyPull()
      personalPullApplyResult.value = res
      return res
    } catch (err: unknown) {
      const parsed = parseHostError(err)
      personalError.value = parsed
      if (parsed.code === 'protocol.secret_plaintext_forbidden') {
        plaintextSecretError.value = parsed
      }
      return null
    } finally {
      personalPullApplying.value = false
    }
  }

  function setCenterTab(tab: 'personal' | 'projects'): void {
    centerTab.value = tab
  }

  function setPersonalResolution(entityKey: string, choice: 'local' | 'remote'): void {
    personalResolutions.value = {
      ...personalResolutions.value,
      [entityKey]: choice,
    }
  }

  function clearPersonalResolutions(): void {
    personalResolutions.value = {}
  }

  async function pullPersonalSyncPlan(): Promise<PersonalSyncPlanResponse | null> {
    personalPulling.value = true
    personalError.value = null
    personalOutcome.value = null
    pendingDeleteConfirmation.value = null
    try {
      const res = await client.personalSyncPullPlan()
      personalPlan.value = res
      personalResolutions.value = {}
      const preferred =
        res.plan.items.find((item) => item.status === 'conflict') ??
        res.plan.items.find((item) => item.status !== 'unchanged') ??
        res.plan.items[0] ??
        null
      personalSelectedKey.value = preferred?.entity_key ?? null
      return res
    } catch (err: unknown) {
      personalError.value = parseHostError(err)
      return null
    } finally {
      personalPulling.value = false
    }
  }

  async function commitPersonalSyncPush(
    override?: PersonalSyncPushRequest,
  ): Promise<PersonalSyncPushOutcome | null> {
    personalPushing.value = true
    personalError.value = null
    try {
      const strategy =
        (override?.conflict_strategy ?? personalConflictStrategy.value).trim() || 'fail'
      const resMap = override?.resolutions ?? personalResolutions.value
      const hasResolutions = Object.keys(resMap).length > 0
      const req: PersonalSyncPushRequest = {
        conflict_strategy: strategy,
        resolutions: hasResolutions ? { ...resMap } : null,
        expected_revision:
          override?.expected_revision ?? personalPlan.value?.remote_revision ?? null,
        ...(override?.confirm_deletes ? { confirm_deletes: true } : {}),
        ...(override?.confirm_replace ? { confirm_replace: true } : {}),
      }
      const outcome = await client.personalSyncCommitPush(req)
      personalOutcome.value = outcome
      const confirmCode = outcome.confirm_code ?? outcome.error?.code ?? null
      if (
        outcome.confirm_required ||
        confirmCode === 'server.sync_confirm_deletes_required' ||
        confirmCode === 'server.sync_confirm_replace_required'
      ) {
        const normalizedCode =
          confirmCode === 'server.sync_confirm_replace_required'
            ? 'server.sync_confirm_replace_required'
            : 'server.sync_confirm_deletes_required'
        pendingDeleteConfirmation.value = {
          code: normalizedCode,
          message: outcome.error ?? {
            code: normalizedCode,
            message_zh: '本次推送涉及删除云端实体，请二次确认后重试。',
            message_en:
              'This push will delete remote entities; confirm explicitly before retrying.',
          },
          pending_delete_keys: [...(outcome.pending_delete_keys ?? [])],
          request: {
            conflict_strategy: req.conflict_strategy,
            resolutions: req.resolutions ? { ...req.resolutions } : null,
            expected_revision: req.expected_revision,
          },
        }
        return outcome
      }
      if (outcome.conflict) {
        if (outcome.error) {
          personalError.value = outcome.error
        }
        if (outcome.plan) {
          const emptySpace = {
            requests: [],
            environments: [],
            bank: { datasources: [], sets: [] },
            updated_at: '',
          }
          personalPlan.value = personalPlan.value
            ? {
                ...personalPlan.value,
                plan: outcome.plan,
                remote_revision: outcome.revision ?? personalPlan.value.remote_revision,
              }
            : {
                profile_id: '',
                server_url: '',
                plan: outcome.plan,
                local_space: outcome.space ?? emptySpace,
                remote_space: emptySpace,
                base_hashes: outcome.base_hashes ?? {},
                remote_base_hashes: {},
                remote_revision: outcome.revision ?? '',
              }
          const firstConflict =
            outcome.plan.items.find((item) => item.status === 'conflict') ??
            outcome.plan.items[0] ??
            null
          if (firstConflict) {
            personalSelectedKey.value = firstConflict.entity_key
          }
        }
      } else if (outcome.synced) {
        pendingDeleteConfirmation.value = null
        personalResolutions.value = {}
        personalConflictStrategy.value = 'fail'
        if (personalPlan.value && outcome.space) {
          personalPlan.value = {
            ...personalPlan.value,
            local_space: outcome.space,
            remote_space: outcome.space,
            base_hashes: outcome.base_hashes,
            remote_revision: outcome.revision ?? personalPlan.value.remote_revision,
            plan: outcome.plan ?? {
              items: [],
              unchanged_count: 0,
              push_count: 0,
              pull_count: 0,
              converged_count: 0,
              conflict_count: 0,
              skipped_local_envs: [],
            },
          }
        } else {
          personalPlan.value = null
          personalSelectedKey.value = null
        }
        const requestsStore = useRequestsStore()
        const storageStore = useStorageStore()
        const tabsStore = useTabsStore()
        const debugStore = useDebugStore()
        await Promise.all([
          requestsStore.loadPersonalCollection(true),
          storageStore.refreshPersonalEnvs(),
        ])
        const { syncedTabs } = tabsStore.reconcileWorkspaceRequests(
          PERSONAL_REQUEST_SCOPE,
          requestsStore.activeRequests,
        )
        for (const item of syncedTabs) {
          debugStore.hydrateFromSavedRequest(item.tabId, item.request)
        }
      }
      return outcome
    } catch (err: unknown) {
      const parsed = parseHostError(err)
      personalError.value = parsed
      if (parsed.code === 'protocol.secret_plaintext_forbidden') {
        plaintextSecretError.value = parsed
      }
      return null
    } finally {
      personalPushing.value = false
    }
  }

  async function confirmPendingDeletes(): Promise<PersonalSyncPushOutcome | null> {
    const pending = pendingDeleteConfirmation.value
    if (!pending) return null
    pendingDeleteConfirmation.value = null
    const retryReq: PersonalSyncPushRequest =
      pending.code === 'server.sync_confirm_replace_required'
        ? { ...pending.request, confirm_replace: true }
        : { ...pending.request, confirm_deletes: true }
    return commitPersonalSyncPush(retryReq)
  }

  function cancelPendingDeletes(): void {
    pendingDeleteConfirmation.value = null
  }

  function saveCurrentWorkspaceConfig(): void {
    if (!boundWorkspaceId.value) return
    configByWorkspace.set(boundWorkspaceId.value, {
      serverUrl: serverUrl.value,
      projectId: projectId.value,
      tokenSecretRef: tokenSecretRef.value,
      includeLocalEnvs: includeLocalEnvs.value,
    })
  }

  function clearAsyncState(): void {
    pulling.value = false
    committing.value = false
    pushing.value = false
    remoteProject.value = null
    syncPlan.value = null
    planSnapshotRevision.value = null
    resolutions.value = {}
    selectedEntityKey.value = null
    lastOutcome.value = null
    lastError.value = null
  }

  function syncFromActiveWorkspace(): void {
    const activeId = workspace.activeWorkspaceId
    const record = workspace.snapshot?.record ?? null

    if (boundWorkspaceId.value !== activeId) {
      saveCurrentWorkspaceConfig()
      workspaceGeneration += 1
      clearAsyncState()
      boundWorkspaceId.value = activeId

      if (!activeId) {
        serverUrl.value = ''
        projectId.value = ''
        tokenSecretRef.value = ''
        includeLocalEnvs.value = false
        return
      }

      const remembered = configByWorkspace.get(activeId)
      if (remembered) {
        serverUrl.value = remembered.serverUrl
        projectId.value = remembered.projectId
        tokenSecretRef.value = remembered.tokenSecretRef
        includeLocalEnvs.value = remembered.includeLocalEnvs
      } else {
        serverUrl.value = record?.remote_server_url ?? ''
        projectId.value = record?.remote_project_id ?? ''
        tokenSecretRef.value = defaultSyncTokenSecretRef(record?.project_code)
        includeLocalEnvs.value = false
      }
      return
    }

    if (activeId && record) {
      if (!serverUrl.value.trim() && record.remote_server_url) {
        serverUrl.value = record.remote_server_url
      }
      if (!projectId.value.trim() && record.remote_project_id) {
        projectId.value = record.remote_project_id
      }
      if (!tokenSecretRef.value.trim()) {
        tokenSecretRef.value = defaultSyncTokenSecretRef(record.project_code)
      }
    }
  }

  function resetForWorkspace(): void {
    workspaceGeneration += 1
    clearAsyncState()
    const activeId = workspace.activeWorkspaceId
    const record = workspace.snapshot?.record ?? null
    boundWorkspaceId.value = activeId
    if (!activeId) {
      serverUrl.value = ''
      projectId.value = ''
      tokenSecretRef.value = ''
      includeLocalEnvs.value = false
      return
    }
    configByWorkspace.delete(activeId)
    serverUrl.value = record?.remote_server_url ?? ''
    projectId.value = record?.remote_project_id ?? ''
    tokenSecretRef.value = defaultSyncTokenSecretRef(record?.project_code)
    includeLocalEnvs.value = false
  }

  function syncSelectionAndResolutions(plan: SyncPlan): void {
    const activeConflicts = new Set(
      plan.items.filter((item) => item.status === 'conflict').map((item) => item.entity_key),
    )
    const nextResolutions: Record<string, SyncResolutionChoice> = {}
    for (const [key, choice] of Object.entries(resolutions.value)) {
      if (activeConflicts.has(key)) {
        nextResolutions[key] = choice
      }
    }
    resolutions.value = nextResolutions

    if (
      selectedEntityKey.value &&
      plan.items.some((item) => item.entity_key === selectedEntityKey.value)
    ) {
      return
    }
    const firstPreferred =
      plan.items.find((item) => item.status === 'conflict') ??
      plan.items.find((item) => item.status !== 'unchanged') ??
      plan.items[0] ??
      null
    selectedEntityKey.value = firstPreferred?.entity_key ?? null
  }

  async function pullAndComputePlan(): Promise<SyncPlan | null> {
    const wsId = workspace.activeWorkspaceId
    if (!wsId) {
      lastError.value = {
        code: 'desktop.invalid_input',
        message_zh: '请先打开一个工作区后再执行同步拉取',
        message_en: 'Open a workspace before pulling remote sync state',
      }
      return null
    }
    const cleanUrl = serverUrl.value.trim()
    const cleanProj = projectId.value.trim()
    const cleanRef = tokenSecretRef.value.trim()
    if (!cleanUrl || !cleanProj || !cleanRef) {
      lastError.value = {
        code: 'desktop.invalid_input',
        message_zh: '请填写完整的 Server 地址、项目 ID 与同步令牌凭据引用',
        message_en: 'Server URL, Project ID, and Sync Token secret reference are required',
      }
      return null
    }

    const gen = workspaceGeneration
    const seq = ++pullSeq
    pulling.value = true
    lastError.value = null
    lastOutcome.value = null
    try {
      const remote = await client.syncPull(wsId, cleanUrl, cleanProj, cleanRef)
      if (gen !== workspaceGeneration || seq !== pullSeq || workspace.activeWorkspaceId !== wsId) {
        return null
      }
      const revBeforePlan = workspace.persistedRevision
      const plan = await client.syncComputePlan(wsId, remote, includeLocalEnvs.value)
      if (gen !== workspaceGeneration || seq !== pullSeq || workspace.activeWorkspaceId !== wsId) {
        return null
      }
      remoteProject.value = remote
      syncPlan.value = plan
      planSnapshotRevision.value = revBeforePlan
      syncSelectionAndResolutions(plan)
      return plan
    } catch (err: unknown) {
      if (gen === workspaceGeneration && seq === pullSeq && workspace.activeWorkspaceId === wsId) {
        lastError.value = parseHostError(err)
      }
      return null
    } finally {
      if (gen === workspaceGeneration && seq === pullSeq) {
        pulling.value = false
      }
    }
  }

  async function recomputePlan(): Promise<SyncPlan | null> {
    const wsId = workspace.activeWorkspaceId
    const remote = remoteProject.value
    if (!wsId || !remote) return null

    const gen = workspaceGeneration
    const seq = ++pullSeq
    pulling.value = true
    lastError.value = null
    lastOutcome.value = null
    try {
      const revBeforePlan = workspace.persistedRevision
      const plan = await client.syncComputePlan(wsId, remote, includeLocalEnvs.value)
      if (gen !== workspaceGeneration || seq !== pullSeq || workspace.activeWorkspaceId !== wsId) {
        return null
      }
      syncPlan.value = plan
      planSnapshotRevision.value = revBeforePlan
      syncSelectionAndResolutions(plan)
      return plan
    } catch (err: unknown) {
      if (gen === workspaceGeneration && seq === pullSeq && workspace.activeWorkspaceId === wsId) {
        lastError.value = parseHostError(err)
      }
      return null
    } finally {
      if (gen === workspaceGeneration && seq === pullSeq) {
        pulling.value = false
      }
    }
  }

  function setResolution(key: string, choice: SyncResolutionChoice): void {
    resolutions.value = {
      ...resolutions.value,
      [key]: choice,
    }
  }

  function resolveAllConflicts(choice: SyncResolutionChoice): void {
    if (!syncPlan.value) return
    const next: Record<string, SyncResolutionChoice> = { ...resolutions.value }
    for (const item of syncPlan.value.items) {
      if (item.status === 'conflict') {
        next[item.entity_key] = choice
      }
    }
    resolutions.value = next
  }

  async function applyPullAndResolutions(): Promise<WorkspaceSnapshot | null> {
    const wsId = workspace.activeWorkspaceId
    const local = workspace.snapshot?.project ?? null
    const remote = remoteProject.value
    const plan = syncPlan.value
    if (!wsId || !local || !remote || !plan) {
      return null
    }

    if (workspace.isDirty) {
      lastError.value = {
        code: 'desktop.sync_dirty_workspace',
        message_zh: '工作区存在未保存的草稿改动，请先保存后再提交同步合并',
        message_en: 'Workspace has unsaved draft changes; save before committing sync merge',
      }
      return null
    }

    if (planSnapshotRevision.value !== workspace.persistedRevision) {
      lastError.value = {
        code: 'desktop.sync_stale_plan',
        message_zh: '本地工作区快照已变更，当前同步计划已过期，请重新拉取或重算差异',
        message_en:
          'Workspace snapshot changed and the sync plan is stale; recompute or re-pull before committing',
      }
      return null
    }

    const mergeResult = applySyncMerge(
      local,
      remote,
      plan,
      resolutions.value,
      includeLocalEnvs.value,
    )
    if (mergeResult.unresolvedConflicts.length > 0) {
      lastError.value = {
        code: 'desktop.sync_unresolved_conflicts',
        message_zh: `仍有 ${mergeResult.unresolvedConflicts.length} 项冲突未裁决`,
        message_en: `${mergeResult.unresolvedConflicts.length} conflict(s) still require resolution`,
      }
      return null
    }

    const gen = workspaceGeneration
    const seq = ++commitSeq
    committing.value = true
    lastError.value = null
    lastOutcome.value = null
    try {
      const snap = await client.syncCommitResolution({
        workspace_id: wsId,
        merged_project: mergeResult.mergedProject,
        remote_project: remote,
        acknowledged_entity_keys: mergeResult.acknowledgedKeys,
        include_local_envs: includeLocalEnvs.value,
        server_url: serverUrl.value.trim() || undefined,
        project_id: projectId.value.trim() || undefined,
        token_secret_ref: tokenSecretRef.value.trim() || undefined,
      })
      if (
        gen !== workspaceGeneration ||
        seq !== commitSeq ||
        workspace.activeWorkspaceId !== wsId
      ) {
        return null
      }
      workspace.applyCommittedSnapshot(snap)
      resolutions.value = {}
      const revBeforePlan = workspace.persistedRevision
      const refreshedPlan = await client.syncComputePlan(wsId, remote, includeLocalEnvs.value)
      if (
        gen !== workspaceGeneration ||
        seq !== commitSeq ||
        workspace.activeWorkspaceId !== wsId
      ) {
        return snap
      }
      syncPlan.value = refreshedPlan
      planSnapshotRevision.value = revBeforePlan
      syncSelectionAndResolutions(refreshedPlan)
      return snap
    } catch (err: unknown) {
      if (
        gen === workspaceGeneration &&
        seq === commitSeq &&
        workspace.activeWorkspaceId === wsId
      ) {
        lastError.value = parseHostError(err)
      }
      return null
    } finally {
      if (gen === workspaceGeneration && seq === commitSeq) {
        committing.value = false
      }
    }
  }

  async function pushToServer(): Promise<SyncPushOutcome | null> {
    const wsId = workspace.activeWorkspaceId
    if (!wsId) {
      return null
    }
    if (workspace.isDirty) {
      lastError.value = {
        code: 'desktop.sync_dirty_workspace',
        message_zh: '工作区存在未保存的草稿改动，请先保存后再推送至 Server',
        message_en: 'Workspace has unsaved draft changes; save before pushing to Server',
      }
      return null
    }
    const cleanUrl = serverUrl.value.trim()
    const cleanProj = projectId.value.trim()
    const cleanRef = tokenSecretRef.value.trim()
    if (!cleanUrl || !cleanProj || !cleanRef) {
      lastError.value = {
        code: 'desktop.invalid_input',
        message_zh: '请填写完整的 Server 地址、项目 ID 与同步令牌凭据引用',
        message_en: 'Server URL, Project ID, and Sync Token secret reference are required',
      }
      return null
    }

    const gen = workspaceGeneration
    const seq = ++pushSeq
    const revAtStart = workspace.persistedRevision
    pushing.value = true
    lastError.value = null
    try {
      const outcome = await client.syncPush(
        wsId,
        cleanUrl,
        cleanProj,
        cleanRef,
        includeLocalEnvs.value,
      )
      if (gen !== workspaceGeneration || seq !== pushSeq || workspace.activeWorkspaceId !== wsId) {
        return null
      }
      lastOutcome.value = outcome
      if (outcome.pushed) {
        remoteProject.value = null
        syncPlan.value = null
        planSnapshotRevision.value = null
        resolutions.value = {}
        selectedEntityKey.value = null
        if (!workspace.isDirty) {
          try {
            const fresh = await client.workspaceGetSnapshot(wsId)
            if (
              gen === workspaceGeneration &&
              seq === pushSeq &&
              workspace.activeWorkspaceId === wsId &&
              !workspace.isDirty
            ) {
              workspace.applyCommittedSnapshot(fresh)
            }
          } catch {
            // Non-fatal: `outcome` already reflects successful push.
          }
        }
      } else {
        remoteProject.value = null
        syncPlan.value = outcome.plan
        planSnapshotRevision.value = revAtStart
        syncSelectionAndResolutions(outcome.plan)
      }
      return outcome
    } catch (err: unknown) {
      if (gen === workspaceGeneration && seq === pushSeq && workspace.activeWorkspaceId === wsId) {
        lastError.value = parseHostError(err)
      }
      return null
    } finally {
      if (gen === workspaceGeneration && seq === pushSeq) {
        pushing.value = false
      }
    }
  }

  return {
    boundWorkspaceId,
    serverUrl,
    projectId,
    tokenSecretRef,
    includeLocalEnvs,
    pulling,
    committing,
    pushing,
    remoteProject,
    syncPlan,
    planSnapshotRevision,
    resolutions,
    selectedEntityKey,
    lastOutcome,
    lastError,
    centerTab,
    personalPlan,
    personalPulling,
    personalPullApplying,
    personalPullApplyResult,
    personalPushing,
    personalOutcome,
    personalError,
    personalConflictStrategy,
    personalResolutions,
    personalSelectedKey,
    pendingDeleteConfirmation,
    plaintextSecretError,
    conflictKeys,
    unresolvedConflictKeys,
    isBusy,
    isPlanCurrent,
    canApplyCommit,
    canPush,
    setClient,
    clearError,
    resetForStorageRootChange,
    setCenterTab,
    setPersonalResolution,
    clearPersonalResolutions,
    pullPersonalSyncPlan,
    applyPersonalSyncPull,
    commitPersonalSyncPush,
    confirmPendingDeletes,
    cancelPendingDeletes,
    syncFromActiveWorkspace,
    resetForWorkspace,
    pullAndComputePlan,
    recomputePlan,
    setResolution,
    resolveAllConflicts,
    applyPullAndResolutions,
    pushToServer,
  }
})
