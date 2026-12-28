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

  async function refreshCloudProjects(): Promise<CloudProjectItem[]> {
    if (!storage.isServerSignedIn) {
      cloudProjects.value = []
      cloudError.value = null
      return []
    }
    cloudLoading.value = true
    cloudError.value = null
    try {
      const res = await client.cloudProjectList()
      cloudProjects.value = res.items
      return res.items
    } catch (err: unknown) {
      cloudError.value = parseHostError(err)
      return cloudProjects.value
    } finally {
      cloudLoading.value = false
    }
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

  async function refreshAll(): Promise<void> {
    await Promise.all([
      storage.refreshGatewayStatus(),
      refreshProjects(),
      refreshSyncStatuses(),
      refreshCloudProjects(),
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
      await Promise.all([refreshProjects(), storage.refreshGatewayStatus()])
      return pulled
    } catch (err: unknown) {
      lastError.value = parseHostError(err)
      return null
    } finally {
      busyMap[busyKey] = false
    }
  }

  async function publishLocalProject(projectId: string): Promise<MockProjectSummary | null> {
    busyMap[projectId] = true
    lastError.value = null
    try {
      const published = await client.localProjectPublish(projectId)
      await Promise.all([refreshProjects(), refreshCloudProjects()])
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
