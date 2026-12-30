import type { WorkbenchTab } from '../stores/tabs.ts'
import type { ApiSpec, ProtocolKind, SavedRequestSpec } from '../types/host.ts'
import { computeApiKey, defaultMethodForProtocol } from './apiDraft.ts'

export type UnsavedTargetKind = 'api_tab' | 'saved_request' | 'api_collection' | 'mock_workspace'
export type UnsavedTargetModule = 'api_caller' | 'mock_service'

export interface UnsavedTarget {
  id: string
  kind: UnsavedTargetKind
  module: UnsavedTargetModule
  label: string
  sublabel?: string
  badgeLabel?: string
  protocol?: ProtocolKind
  method?: string
  tabId?: string
  requestId?: string
}

export interface UnsavedTargetGroup {
  module: UnsavedTargetModule
  items: UnsavedTarget[]
}

export interface CollectUnsavedTargetsInput {
  tabs: readonly WorkbenchTab[]
  savedRequests: readonly SavedRequestSpec[]
  dirtyRequestIds: readonly string[]
  requestsIsDirty: boolean
  workspaceIsDirty: boolean
  workspaceRequestsDirty?: boolean
  activeWorkspaceName?: string
  labels: {
    apiCollection: string
    mockWorkspace: string
    collectionBadge?: string
    collectionSublabel?: string
    mockConfigBadge?: string
  }
}

export function collectUnsavedTargets(input: CollectUnsavedTargetsInput): UnsavedTarget[] {
  const targets: UnsavedTarget[] = []
  const reqById = new Map<string, SavedRequestSpec>()
  for (const req of input.savedRequests) {
    reqById.set(req.id, req)
  }

  const seenRequestIds = new Set<string>()
  const openTabByRequestId = new Map<string, WorkbenchTab>()
  for (const tab of input.tabs) {
    if (tab.kind === 'saved_request' && tab.requestId) {
      openTabByRequestId.set(tab.requestId, tab)
    }
  }

  let hasApiCallerTarget = false
  let hasMockServiceTarget = false

  for (const tab of input.tabs) {
    if (!tab.dirty || (tab.kind !== 'saved_request' && tab.kind !== 'quick_request')) {
      continue
    }
    const matchedReq = tab.requestId ? reqById.get(tab.requestId) : undefined
    const label =
      tab.title.trim() ||
      matchedReq?.name.trim() ||
      matchedReq?.url.trim() ||
      tab.id
    const reqUrl = matchedReq?.url.trim() || ''
    const sublabel = reqUrl && reqUrl !== label ? reqUrl : tab.tooltip?.trim() || undefined

    if (tab.requestId) {
      seenRequestIds.add(tab.requestId)
    }
    hasApiCallerTarget = true
    targets.push({
      id: `tab:${tab.id}`,
      kind: 'api_tab',
      module: 'api_caller',
      label,
      sublabel,
      protocol: tab.protocol,
      method: tab.method,
      tabId: tab.id,
      requestId: tab.requestId ?? undefined,
    })
  }

  for (const requestId of input.dirtyRequestIds) {
    if (seenRequestIds.has(requestId)) continue
    const req = reqById.get(requestId)
    if (!req) continue
    seenRequestIds.add(requestId)
    const existingTab = openTabByRequestId.get(requestId)
    const label = req.name.trim() || req.url.trim() || req.id
    const reqUrl = req.url.trim()
    const sublabel = reqUrl && reqUrl !== label ? reqUrl : undefined
    hasApiCallerTarget = true
    targets.push({
      id: `req:${req.id}`,
      kind: 'saved_request',
      module: 'api_caller',
      label,
      sublabel,
      protocol: req.protocol,
      method: (req.method || defaultMethodForProtocol(req.protocol)).toUpperCase(),
      tabId: existingTab?.id,
      requestId: req.id,
    })
  }

  for (const tab of input.tabs) {
    if (!tab.dirty || tab.kind !== 'api') continue
    const label = tab.title.trim() || tab.apiKey || tab.id
    hasMockServiceTarget = true
    targets.push({
      id: `tab:${tab.id}`,
      kind: 'api_tab',
      module: 'mock_service',
      label,
      sublabel: tab.tooltip?.trim() || undefined,
      protocol: tab.protocol,
      method: tab.method,
      tabId: tab.id,
    })
  }

  if ((input.requestsIsDirty || input.workspaceRequestsDirty) && !hasApiCallerTarget) {
    targets.push({
      id: 'api-collection',
      kind: 'api_collection',
      module: 'api_caller',
      label: input.labels.apiCollection,
      sublabel: input.labels.collectionSublabel,
      badgeLabel: input.labels.collectionBadge,
    })
  }

  if (input.workspaceIsDirty && !hasMockServiceTarget) {
    const wsName = input.activeWorkspaceName?.trim()
    targets.push({
      id: 'mock-workspace',
      kind: 'mock_workspace',
      module: 'mock_service',
      label: wsName || input.labels.mockWorkspace,
      sublabel: wsName ? input.labels.mockWorkspace : undefined,
      badgeLabel: input.labels.mockConfigBadge,
    })
  }

  return targets
}

export function groupUnsavedTargetsByModule(
  targets: readonly UnsavedTarget[],
): UnsavedTargetGroup[] {
  const groups: UnsavedTargetGroup[] = []
  const byModule = new Map<UnsavedTargetModule, UnsavedTargetGroup>()
  for (const target of targets) {
    let group = byModule.get(target.module)
    if (!group) {
      group = { module: target.module, items: [] }
      byModule.set(target.module, group)
      groups.push(group)
    }
    group.items.push(target)
  }
  return groups
}

export function formatUnsavedTargetSummary(target: UnsavedTarget): string {
  return target.method ? `${target.method} ${target.label}` : target.label
}

export function pickNextUnsavedTarget(
  targets: readonly UnsavedTarget[],
  activeTabId: string | null,
  activeModule: string,
): UnsavedTarget | null {
  if (targets.length === 0) return null
  if (targets.length === 1) return targets[0]

  const currentIdx = targets.findIndex((target) => {
    if (target.tabId) {
      return target.module === activeModule && target.tabId === activeTabId
    }
    return target.module === activeModule
  })

  if (currentIdx < 0) return targets[0]
  return targets[(currentIdx + 1) % targets.length]
}

export function computeDirtyMockApiKeys(
  persistedApis: readonly ApiSpec[],
  draftApis: readonly ApiSpec[],
): Set<string> {
  const persistedByKey = new Map<string, string>()
  for (const api of persistedApis) {
    persistedByKey.set(computeApiKey(api), JSON.stringify(api))
  }
  const dirtyKeys = new Set<string>()
  for (const api of draftApis) {
    const key = computeApiKey(api)
    const persisted = persistedByKey.get(key)
    if (persisted === undefined || persisted !== JSON.stringify(api)) {
      dirtyKeys.add(key)
    }
  }
  return dirtyKeys
}
