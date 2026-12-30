import type { ActivityModule } from '../stores/workbench.ts'
import type { WorkspaceParseError } from '../types/host.ts'

export type ParseErrorDomain = 'none' | 'personal_requests' | 'mock_project'

export interface ActiveParseErrorsInput {
  homePageOpen: boolean
  activeModule: ActivityModule
  editingProjectId: string | null
  activeWorkspaceId: string | null
  requestParseErrors: WorkspaceParseError[]
  workspaceParseErrors: WorkspaceParseError[]
}

export interface ActiveParseErrorsResult {
  domain: ParseErrorDomain
  errors: WorkspaceParseError[]
}

/**
 * Resolves which parse-error domain is relevant to the currently visible workbench view
 * so Mock project errors never bleed into API Caller, Home, Capture, Bank, or Sync views.
 */
export function resolveActiveParseErrors(
  input: ActiveParseErrorsInput,
): ActiveParseErrorsResult {
  if (input.homePageOpen) {
    return { domain: 'none', errors: [] }
  }
  if (input.activeModule === 'api_caller') {
    return { domain: 'personal_requests', errors: input.requestParseErrors }
  }
  if (input.activeModule === 'mock_service') {
    if (input.editingProjectId && input.activeWorkspaceId) {
      return { domain: 'mock_project', errors: input.workspaceParseErrors }
    }
    return { domain: 'none', errors: [] }
  }
  if (input.activeModule === 'scenarios' || input.activeModule === 'load') {
    if (input.activeWorkspaceId) {
      return { domain: 'mock_project', errors: input.workspaceParseErrors }
    }
    return { domain: 'none', errors: [] }
  }
  return { domain: 'none', errors: [] }
}
