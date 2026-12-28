import type { CloudProjectItem, DesktopHostError, MockProjectSummary } from '../types/host.ts'
import { normalizePathForCompare } from './workspacePath.ts'

export type MockHubSyncStatus = 'local_only' | 'synced' | 'cloud_only'
export type MockHubSourceFilter = 'all' | MockHubSyncStatus

export interface MockHubEntry {
  key: string
  code: string
  name: string
  syncStatus: MockHubSyncStatus
  local: MockProjectSummary | null
  cloud: CloudProjectItem | null
  remoteServerUrl: string | null
  standalonePort: number | null
  standaloneKeepPrefix: boolean
}

/** Canonical project code pattern matching `simmock-protocol::validate_project_code`. */
export const MOCK_PROJECT_CODE_RE = /^[a-z0-9][a-z0-9_-]{1,62}$/

/** System-reserved project codes mirroring `simmock-protocol::RESERVED_PROJECT_CODES`. */
export const RESERVED_MOCK_PROJECT_CODES: readonly string[] = [
  'api',
  'mock',
  'health',
  'admin',
  'auth',
  'assets',
  'static',
  'login',
  'desktop-auth',
  'personal',
  'settings',
  'system',
  'users',
  'projects',
  'audit-logs',
  'sync',
  'ws',
  'sse',
  'grpc',
  'graphql',
  'metrics',
]

export function normalizeServerOrigin(rawUrl: string | null | undefined): string {
  return (rawUrl ?? '').trim().replace(/\/+$/, '').toLowerCase()
}

export function validateMockProjectCode(rawCode: string): boolean {
  const trimmed = rawCode.trim()
  if (!trimmed || trimmed.includes('..') || /[?#%.]/.test(trimmed)) {
    return false
  }
  if (!MOCK_PROJECT_CODE_RE.test(trimmed)) {
    return false
  }
  return !RESERVED_MOCK_PROJECT_CODES.includes(trimmed)
}

/** Builds a local unified-gateway URL using `local_route_slug` when present. */
export function buildLocalMockUrl(
  port: number,
  localRouteSlugOrCode: string,
  subPath = '',
): string {
  const slug = localRouteSlugOrCode.trim().replace(/^\/+|\/+$/g, '')
  const base = `http://127.0.0.1:${port}/mock/${slug}`
  const cleanSub = subPath.trim()
  if (!cleanSub || cleanSub === '/') return base
  return `${base}${cleanSub.startsWith('/') ? cleanSub : `/${cleanSub}`}`
}

/** Filters Mock Hub entries by source category (`all`, `local_only`, `synced`, `cloud_only`). */
export function filterMockHubEntries(
  entries: readonly MockHubEntry[],
  filter: MockHubSourceFilter,
): MockHubEntry[] {
  if (filter === 'all') return [...entries]
  return entries.filter((entry) => entry.syncStatus === filter)
}

export function validateOptionalStandalonePort(raw: string | number | null | undefined): {
  valid: boolean
  port: number | null
} {
  const trimmed = String(raw ?? '').trim()
  if (!trimmed) {
    return { valid: true, port: null }
  }
  if (!/^\d+$/.test(trimmed)) {
    return { valid: false, port: null }
  }
  const parsed = Number(trimmed)
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    return { valid: false, port: null }
  }
  return { valid: true, port: parsed }
}

export function joinStoragePath(root: string, relativePath: string): string {
  const cleanRoot = root.trim().replace(/[\\/]+$/, '')
  const cleanRel = relativePath.trim().replace(/^[\\/]+/, '')
  if (!cleanRoot) return cleanRel
  if (!cleanRel) return cleanRoot
  const sep = cleanRoot.includes('\\') && !cleanRoot.includes('/') ? '\\' : '/'
  const normalizedRel = sep === '\\' ? cleanRel.replace(/\//g, '\\') : cleanRel.replace(/\\/g, '/')
  return `${cleanRoot}${sep}${normalizedRel}`
}

export function classifyLocalProjectSyncStatus(project: MockProjectSummary): MockHubSyncStatus {
  const hasRemoteUrl = Boolean(project.record.remote_server_url?.trim())
  const hasRemoteId = Boolean(project.record.remote_project_id?.trim())
  return hasRemoteUrl || hasRemoteId ? 'synced' : 'local_only'
}

export function standalonePrefixMode(keepPrefix: boolean): 'prefix_only' | 'dual_match' {
  return keepPrefix ? 'prefix_only' : 'dual_match'
}

export interface ResolvedGatewayProjectError {
  id: string
  code: string
  error: DesktopHostError
}

export function resolveGatewayProjectErrors(
  projectErrors: Record<string, DesktopHostError> | null | undefined,
  projects: MockProjectSummary[],
): ResolvedGatewayProjectError[] {
  if (!projectErrors) return []
  const codeById = new Map<string, string>()
  for (const item of projects) {
    codeById.set(item.record.id, item.record.project_code)
  }
  return Object.entries(projectErrors)
    .map(([id, error]) => ({
      id,
      code: codeById.get(id) ?? id,
      error,
    }))
    .sort((a, b) => a.code.localeCompare(b.code))
}

export function resolveEditingProjectIdForWorkspace(
  editingProjectId: string | null,
  projects: MockProjectSummary[],
  storageRoot: string,
  activeRootPath: string | null | undefined,
): string | null {
  if (!editingProjectId) return null
  if (!storageRoot.trim() || !activeRootPath?.trim()) return null
  const project = projects.find((item) => item.record.id === editingProjectId)
  if (!project) return null
  const expectedPath = normalizePathForCompare(joinStoragePath(storageRoot, project.record.relative_path))
  const actualPath = normalizePathForCompare(activeRootPath)
  if (!expectedPath || expectedPath !== actualPath) {
    return null
  }
  return editingProjectId
}

export function buildMockHubEntries(
  localProjects: MockProjectSummary[],
  cloudProjects: CloudProjectItem[],
  activeServerUrl: string | null | undefined,
  searchQuery = '',
): MockHubEntry[] {
  const activeOrigin = normalizeServerOrigin(activeServerUrl)
  const matchedCloudIds = new Set<string>()
  const cloudById = new Map<string, CloudProjectItem>()
  const cloudByCode = new Map<string, CloudProjectItem>()

  for (const item of cloudProjects) {
    cloudById.set(item.id, item)
    cloudByCode.set(item.code.toLowerCase(), item)
  }

  const entries: MockHubEntry[] = []

  for (const local of localProjects) {
    const rec = local.record
    const recOrigin = normalizeServerOrigin(rec.remote_server_url)
    let matchedCloud: CloudProjectItem | null = null
    if (activeOrigin && recOrigin === activeOrigin) {
      if (rec.remote_project_id && cloudById.has(rec.remote_project_id)) {
        matchedCloud = cloudById.get(rec.remote_project_id) ?? null
      } else if (cloudByCode.has(rec.project_code.toLowerCase())) {
        matchedCloud = cloudByCode.get(rec.project_code.toLowerCase()) ?? null
      }
      if (matchedCloud) {
        matchedCloudIds.add(matchedCloud.id)
      }
    }

    entries.push({
      key: `local:${rec.id}`,
      code: rec.project_code,
      name: rec.name || rec.project_code,
      syncStatus: classifyLocalProjectSyncStatus(local),
      local,
      cloud: matchedCloud,
      remoteServerUrl: rec.remote_server_url,
      standalonePort: rec.standalone_port,
      standaloneKeepPrefix: rec.standalone_keep_prefix,
    })
  }

  for (const cloud of cloudProjects) {
    if (matchedCloudIds.has(cloud.id)) continue
    entries.push({
      key: `cloud:${cloud.id}`,
      code: cloud.code,
      name: cloud.name || cloud.code,
      syncStatus: 'cloud_only',
      local: null,
      cloud,
      remoteServerUrl: activeServerUrl?.trim() || null,
      standalonePort: null,
      standaloneKeepPrefix: true,
    })
  }

  const query = searchQuery.trim().toLowerCase()
  const filtered = query
    ? entries.filter((entry) => {
        const hay = [
          entry.code,
          entry.name,
          entry.local?.record.relative_path ?? '',
          entry.cloud?.base_path ?? '',
          entry.cloud?.description ?? '',
          entry.standalonePort !== null ? String(entry.standalonePort) : '',
        ]
          .join(' ')
          .toLowerCase()
        return hay.includes(query)
      })
    : entries

  const statusRank: Record<MockHubSyncStatus, number> = {
    synced: 0,
    local_only: 1,
    cloud_only: 2,
  }

  return filtered.sort((a, b) => {
    const rankDiff = statusRank[a.syncStatus] - statusRank[b.syncStatus]
    if (rankDiff !== 0) return rankDiff
    return a.code.localeCompare(b.code)
  })
}
