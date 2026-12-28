import { computed, ref } from 'vue'
import { defineStore } from 'pinia'

export type DomainContext =
  | { kind: 'personal' }
  | {
      kind: 'project'
      projectRecordId: string
      workspaceId: string
      projectCode: string
    }

export const useDomainContextStore = defineStore('domainContext', () => {
  const context = ref<DomainContext>({ kind: 'personal' })

  const isPersonal = computed(() => context.value.kind === 'personal')
  const isProject = computed(() => context.value.kind === 'project')
  const activeProjectCode = computed(() =>
    context.value.kind === 'project' ? context.value.projectCode : null,
  )
  const activeProjectRecordId = computed(() =>
    context.value.kind === 'project' ? context.value.projectRecordId : null,
  )
  const activeProjectWorkspaceId = computed(() =>
    context.value.kind === 'project' ? context.value.workspaceId : null,
  )

  function enterPersonal(): void {
    context.value = { kind: 'personal' }
  }

  function enterProject(params: {
    projectRecordId: string
    workspaceId: string
    projectCode: string
  }): void {
    context.value = {
      kind: 'project',
      projectRecordId: params.projectRecordId.trim(),
      workspaceId: params.workspaceId.trim(),
      projectCode: params.projectCode.trim(),
    }
  }

  function formatBadgeLabel(locale: 'zh-CN' | 'en-US' = 'zh-CN'): string {
    if (context.value.kind === 'project') {
      return locale === 'en-US'
        ? `[Project: ${context.value.projectCode}]`
        : `[项目: ${context.value.projectCode}]`
    }
    return locale === 'en-US' ? '[Personal]' : '[个人空间]'
  }

  return {
    context,
    isPersonal,
    isProject,
    activeProjectCode,
    activeProjectRecordId,
    activeProjectWorkspaceId,
    enterPersonal,
    enterProject,
    formatBadgeLabel,
  }
})
