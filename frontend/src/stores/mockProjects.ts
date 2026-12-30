import { computed, reactive, ref } from 'vue'
import { defineStore } from 'pinia'
import { hostClient, type HostClient } from '../services/hostClient.ts'
import type {
  CloudProjectItem,
  DesktopHostError,
  MockProjectCreateParams,
  MockProjectSummary,
  MockProjectSyncStatus,
} from '../types/host.ts'
import { parseHostError } from '../utils/hostError.ts'
import {
  buildMockHubEntries,
  filterMockHubEntries,
  resolveEditingProjectIdForWorkspace,
  type MockHubEntry,
  type MockHubSourceFilter,
} from '../utils/mockHub.ts'
import { useStorageStore } from './storage.ts'
import { useWorkspaceStore } from './workspace.ts'

export const useMockProjectsStore = defineStore('mockProjects', () => {
  let client: HostClient = hostClient
  const storage = useStorageStore()

  const projects = ref<MockProjectSummary[]>([])
  const cloudProjects = ref<CloudProjectItem[]>([])
  const syncStatuses = ref<MockProjectSyncStatus[]>([])
  const loading = ref(false)
  const cloudLoading = ref(false)
  const busyMap = reactive<Record<string, boolean>>({})
  const searchQuery = ref('')
  const sourceFilter = ref<MockHubSourceFilter>('all')
  const editingProjectId = ref<string | null>(null)
  const lastError = ref<DesktopHostError | null>(null)
  const cloudError = ref<DesktopHostError | null>(null)

  const syncStatusById = computed<Record<string, MockProjectSyncStatus>>(() => {
    const out: Record<string, MockProjectSyncStatus> = {}
    for (const st of syncStatuses.value) {
      out[st.id] = st
    }
    return out
  })

  const hubEntries = computed<MockHubEntry[]>(() =>
    buildMockHubEntries(
      projects.value as MockProjectSummary[],
      cloudProjects.value,
      storage.activeServerProfile?.server_url,
      searchQuery.value,
    ),
  )

  const filteredHubEntries = computed<MockHubEntry[]>(() =>
    filterMockHubEntries(hubEntries.value, sourceFilter.value),
  )

  const activeEditingProject = computed<MockProjectSummary | null>(() => {
    if (!editingProjectId.value) return null
    return projects.value.find((item) => item.record.id === editingProjectId.value) ?? null
  })

  const mountedProjects = computed<MockProjectSummary[]>(() =>
    projects.value.filter((item) => item.mounted_on_gateway),
  )

  const standaloneProjects = computed<MockProjectSummary[]>(() =>
    projects.value.filter((item) => item.standalone_bound_port !== null),
  )

  function setClient(customClient: HostClient): void {
    client = customClient
  }

  function isProjectBusy(key: string): boolean {
    return Boolean(busyMap[key])
  }

  function clearError(): void {
    lastError.value = null
    cloudError.value = null
  }

  async function refreshProjects(): Promise<MockProjectSummary[]> {
    loading.value = true
    try {
      const list = await client.mockProjectList()
      projects.value = list
      if (editingProjectId.value && !list.some((item) => item.record.id === editingProjectId.value)) {
        editingProjectId.value = null
      }
      return list
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return projects.value
    } finally {
      loading.value = false
    }
  }

  let cloudProjectsInflight: Promise<CloudProjectItem[]> | null = null
  let lastCloudProjectsFetchedAt = 0
  let lastCloudProjectsFailureAt = 0
  const CLOUD_PROJECTS_DEDUP_TTL_MS = 10_000
  const CLOUD_PROJECTS_FAILURE_COOLDOWN_MS = 30_000

  /**
   * Refreshes the cloud project list.
   * - `force = false` (page mount, tab switch, auto refresh):
   *   - non-interactive (`interactive = false`): NEVER pops an OS keychain prompt;
   *   - deduplicates concurrent calls;
   *   - 10s success TTL + 30s failure cooldown so re-clicking "Mock 服务" never re-triggers keychain;
   *   - keeps previously loaded items when skipped.
   * - `force = true` (user clicks Refresh / after sign-in / publish): interactive (`interactive = true`)
   *   and bypasses cooldown, so the user explicitly authorizes OS keychain once.
   */
  function refreshCloudProjects(force = false): Promise<CloudProjectItem[]> {
    if (!storage.isServerSignedIn) {
      cloudProjects.value = []
      cloudError.value = null
      lastCloudProjectsFetchedAt = 0
      lastCloudProjectsFailureAt = 0
      return Promise.resolve([])
    }
    if (!force) {
      if (cloudProjectsInflight) return cloudProjectsInflight
      const now = Date.now()
      if (
        lastCloudProjectsFetchedAt > 0 &&
        now - lastCloudProjectsFetchedAt < CLOUD_PROJECTS_DEDUP_TTL_MS
      ) {
        return Promise.resolve(cloudProjects.value)
      }
      if (
        lastCloudProjectsFailureAt > 0 &&
        now - lastCloudProjectsFailureAt < CLOUD_PROJECTS_FAILURE_COOLDOWN_MS
      ) {
        return Promise.resolve(cloudProjects.value)
      }
    }
    cloudLoading.value = true
    cloudError.value = null
    const task = (async () => {
      try {
        const res = await client.cloudProjectList(force)
        cloudProjects.value = res.items
        lastCloudProjectsFetchedAt = Date.now()
        lastCloudProjectsFailureAt = 0
        return res.items
      } catch (err: unknown) {
        lastCloudProjectsFailureAt = Date.now()
        const parsed = parseHostError(err)
        // For non-interactive background fetches, surface a gentle non-blocking notice only if
        // there are no previously loaded cloud items (never show scary "re-login" banners on tab click).
        if (force || cloudProjects.value.length === 0) {
          cloudError.value = parsed
        }
        return cloudProjects.value
      } finally {
        cloudLoading.value = false
      }
    })()
    cloudProjectsInflight = task
    void task.finally(() => {
      if (cloudProjectsInflight === task) {
        cloudProjectsInflight = null
      }
    })
    return task
  }

  async function refreshSyncStatuses(): Promise<MockProjectSyncStatus[]> {
    try {
      const list = await client.mockProjectSyncStatuses()
      syncStatuses.value = list
      return list
    } catch {
      return syncStatuses.value
    }
  }

  async function refreshAll(options?: { forceCloud?: boolean }): Promise<void> {
    await Promise.all([
      storage.refreshGatewayStatus(),
      refreshProjects(),
      refreshSyncStatuses(),
      refreshCloudProjects(Boolean(options?.forceCloud)),
    ])
  }

  async function deleteProject(id: string, deleteFiles = false): Promise<boolean> {
    busyMap[id] = true
    lastError.value = null
    try {
      const ok = await client.mockProjectDelete(id, deleteFiles)
      if (ok) {
        if (editingProjectId.value === id) {
          editingProjectId.value = null
        }
        await Promise.all([refreshProjects(), refreshSyncStatuses(), storage.refreshGatewayStatus()])
      }
      return ok
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return false
    } finally {
      busyMap[id] = false
    }
  }

  async function createProject(params: MockProjectCreateParams): Promise<MockProjectSummary | null> {
    lastError.value = null
    try {
      const created = await client.mockProjectCreate(params)
      await Promise.all([refreshProjects(), storage.refreshGatewayStatus()])
      return created
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return null
    }
  }

  async function importLegacyProject(sourceDir: string): Promise<MockProjectSummary | null> {
    lastError.value = null
    try {
      const imported = await client.mockProjectImportLegacy(sourceDir)
      await Promise.all([refreshProjects(), storage.refreshGatewayStatus()])
      return imported
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return null
    }
  }

  async function toggleGateway(id: string, enabled: boolean): Promise<MockProjectSummary | null> {
    busyMap[id] = true
    lastError.value = null
    try {
      const updated = await client.mockProjectToggleGateway(id, enabled)
      await Promise.all([refreshProjects(), storage.refreshGatewayStatus()])
      return updated
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return null
    } finally {
      busyMap[id] = false
    }
  }

  async function setStandalone(
    id: string,
    port: number | null,
    keepPrefix: boolean,
  ): Promise<MockProjectSummary | null> {
    busyMap[id] = true
    lastError.value = null
    try {
      const updated = await client.mockProjectSetStandalone(id, port, keepPrefix)
      await Promise.all([refreshProjects(), storage.refreshGatewayStatus()])
      return updated
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return null
    } finally {
      busyMap[id] = false
    }
  }

  async function pullCloudProject(projectCode: string): Promise<MockProjectSummary | null> {
    const busyKey = `cloud:${projectCode}`
    busyMap[busyKey] = true
    lastError.value = null
    try {
      const pulled = await client.cloudProjectPull(projectCode)
      await refreshActiveWorkspaceAfterCloudPull(pulled)
      await Promise.all([refreshProjects(), storage.refreshGatewayStatus()])
      return pulled
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return null
    } finally {
      busyMap[busyKey] = false
    }
  }

  async function refreshActiveWorkspaceAfterCloudPull(
    pulled: MockProjectSummary,
  ): Promise<void> {
    const workspace = useWorkspaceStore()
    const activeId = workspace.activeWorkspaceId
    const rootPath =
      workspace.snapshot?.record.root_path ?? workspace.activeWorkspace?.record.root_path
    if (!activeId || !rootPath || workspace.isDirty || workspace.requestsDirty) {
      return
    }
    const normalize = (value: string): string => value.replace(/\\/g, '/').replace(/\/+$/, '')
    const relative = pulled.record.relative_path.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '')
    if (!relative) {
      return
    }
    const normalizedRoot = normalize(rootPath)
    if (!(normalizedRoot === relative || normalizedRoot.endsWith(`/${relative}`))) {
      return
    }
    try {
      const fresh = await client.workspaceGetSnapshot(activeId)
      if (
        workspace.activeWorkspaceId === activeId &&
        !workspace.isDirty &&
        !workspace.requestsDirty
      ) {
        workspace.applyCommittedSnapshot(fresh)
      }
    } catch {
      // Refreshing the open editor view is best-effort; the cloud pull itself succeeded.
    }
  }

  async function publishLocalProject(projectId: string): Promise<MockProjectSummary | null> {
    busyMap[projectId] = true
    lastError.value = null
    try {
      const published = await client.localProjectPublish(projectId)
      await Promise.all([refreshProjects(), refreshCloudProjects(true)])
      return published
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return null
    } finally {
      busyMap[projectId] = false
    }
  }

  function enterProjectEditor(projectId: string): void {
    editingProjectId.value = projectId
  }

  function backToHub(): void {
    editingProjectId.value = null
  }

  function syncEditingProjectWithWorkspace(activeRootPath: string | null | undefined): void {
    editingProjectId.value = resolveEditingProjectIdForWorkspace(
      editingProjectId.value,
      projects.value,
      storage.root,
      activeRootPath,
    )
  }

  return {
    projects,
    cloudProjects,
    syncStatuses,
    syncStatusById,
    loading,
    cloudLoading,
    searchQuery,
    sourceFilter,
    editingProjectId,
    lastError,
    cloudError,
    hubEntries,
    filteredHubEntries,
    activeEditingProject,
    mountedProjects,
    standaloneProjects,
    setClient,
    isProjectBusy,
    clearError,
    refreshProjects,
    refreshSyncStatuses,
    refreshCloudProjects,
    refreshAll,
    createProject,
    importLegacyProject,
    deleteProject,
    toggleGateway,
    setStandalone,
    pullCloudProject,
    publishLocalProject,
    enterProjectEditor,
    backToHub,
    syncEditingProjectWithWorkspace,
  }
})
