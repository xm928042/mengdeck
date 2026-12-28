import { computed, onMounted, ref } from 'vue'
import { useBankStore } from '../stores/bank.ts'
import { useStorageStore } from '../stores/storage.ts'
import { useWorkbenchStore } from '../stores/workbench.ts'
import { useWorkspaceStore } from '../stores/workspace.ts'
import type { FunctionMeta } from '../utils/fnText.ts'
import { getCachedTemplateFunctions, loadTemplateFunctionCatalog } from '../utils/templateCatalog.ts'
import { collectWorkspaceVarCatalog } from '../utils/varContext.ts'
import type {
  VarSuggestContext,
  VarSuggestMode,
  VarSuggestScene,
  VarSuggestSetEntry,
} from '../utils/varSuggest.ts'

export interface UseTemplateVarContextOptions {
  mode?: () => VarSuggestMode
  scene?: () => VarSuggestScene | undefined
  varSets?: () => VarSuggestSetEntry[]
}

const sharedFunctions = ref<FunctionMeta[]>(getCachedTemplateFunctions())
const sharedLoaded = ref(sharedFunctions.value.length > 0)

export async function ensureTemplateFunctionsLoaded(): Promise<FunctionMeta[]> {
  if (sharedFunctions.value.length > 0) {
    sharedLoaded.value = true
    return sharedFunctions.value
  }
  const items = await loadTemplateFunctionCatalog()
  if (items.length > 0) {
    sharedFunctions.value = items
    sharedLoaded.value = true
  }
  return items
}

export function useTemplateVarContext(options: UseTemplateVarContextOptions = {}) {
  const workspace = useWorkspaceStore()
  const workbench = useWorkbenchStore()
  const storage = useStorageStore()
  const bank = useBankStore()

  onMounted(() => {
    void ensureTemplateFunctionsLoaded()
  })

  const varCatalog = computed(() =>
    collectWorkspaceVarCatalog(
      workspace.draftProject,
      workspace.activeWorkspaceId ? workspace.activeEnvSlug : storage.activePersonalEnvSlug,
      workspace.secretKeyCache,
      options.varSets?.() ?? [],
      storage.personalEnvs,
      bank.personalSets,
    ),
  )

  const suggestContext = computed<VarSuggestContext>(() => ({
    mode: options.mode?.() ?? 'request',
    scene: options.scene?.(),
    envVars: varCatalog.value.envVars,
    globalVars: varCatalog.value.globalVars,
    varSets: varCatalog.value.varSets,
    functions: sharedFunctions.value,
    locale: workbench.locale,
  }))

  return {
    varCatalog,
    suggestContext,
    functionsLoaded: sharedLoaded,
    ensureLoaded: ensureTemplateFunctionsLoaded,
  }
}
