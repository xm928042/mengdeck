<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  Layers,
  Plus,
  RefreshCw,
  Save,
  Star,
  Trash2,
  X,
} from 'lucide-vue-next'
import { useNotificationsStore } from '../../stores/notifications.ts'
import { hostClient } from '../../services/hostClient.ts'
import { useStorageStore } from '../../stores/storage.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import { useWorkspaceStore } from '../../stores/workspace.ts'
import type { EnvVariableSpec, EnvironmentScope, EnvironmentSpec } from '../../types/host.ts'
import {
  buildEnvSecretSlot,
  createDefaultEnvVariable,
  createDefaultEnvironment,
  envSecretScope,
  isValidEntityKey,
  isValidEnvSlug,
} from '../../utils/envBankDraft.ts'
import { formatHostError } from '../../utils/hostError.ts'
import VarInput from '../common/VarInput.vue'

interface EditableEnvVariable extends EnvVariableSpec {
  _rowId: number
}

const { t } = useI18n()
const workbench = useWorkbenchStore()
const workspace = useWorkspaceStore()
const storage = useStorageStore()

const isProjectMode = computed(() => Boolean(workspace.activeWorkspaceId))
const isPersonalMode = computed(() => !isProjectMode.value)
const secretFallbackWarn = ref('')
const slotSecretExists = ref<Record<string, boolean>>({})

// Local draft buffer used when editing Personal Domain environments.
const personalDraftEnvs = ref<EnvironmentSpec[]>([])
const personalDeletedSlugs = ref<Set<string>>(new Set())
const personalRenamedMap = ref<Record<string, string>>({})
const personalDirty = ref(false)
const personalSaving = ref(false)

function cloneEnv(env: EnvironmentSpec): EnvironmentSpec {
  return {
    ...env,
    variables: env.variables.map((v) => ({ ...v })),
  }
}

function syncPersonalDraftFromStore(): void {
  personalDraftEnvs.value = storage.personalEnvs.map((env) => cloneEnv(env))
  personalDeletedSlugs.value = new Set()
  personalRenamedMap.value = {}
  personalDirty.value = false
}

const activeEnvList = computed<EnvironmentSpec[]>(() =>
  isProjectMode.value ? workspace.activeEnvironments : personalDraftEnvs.value,
)

const currentActiveEnvSlug = computed<string | null>(() =>
  isProjectMode.value ? workspace.activeEnvSlug : storage.activePersonalEnvSlug,
)

const isModalDirty = computed(() =>
  isProjectMode.value ? workspace.isDirty : personalDirty.value,
)

const isModalSaving = computed(() =>
  isProjectMode.value ? workspace.saving : personalSaving.value,
)

let nextRowId = 1
let envSelectSeq = 0

const selectedSlug = ref<string | null>(null)
const committedSlug = ref<string>('')
const initialSelectedSlug = ref<string>('')
const draftName = ref('')
const draftSlug = ref('')
const draftScope = ref<EnvironmentScope>('local')
const draftIsDefault = ref(false)
const draftVariables = ref<EditableEnvVariable[]>([])

const slugError = ref('')

// Ephemeral plaintext secret input buffers keyed by local row ID (NEVER persisted).
const secretInputs = ref<Record<number, string>>({})
const secretBusy = ref(false)
const statusMessage = ref('')
const errorMessage = ref('')
const notifications = useNotificationsStore()

watch(errorMessage, (msg) => {
  if (msg) notifications.notify({ level: 'error', source: 'workspace', title: msg })
})
watch(statusMessage, (msg) => {
  if (msg) notifications.notify({ level: 'success', source: 'workspace', title: msg })
})

const localEnvs = computed(() =>
  activeEnvList.value.filter((env) => env.scope === 'local'),
)

const serverEnvs = computed(() =>
  activeEnvList.value.filter((env) => env.scope === 'server'),
)

const isSelectedLocalEnv = computed(() => draftScope.value === 'local')

const currentSecretScope = computed(() =>
  committedSlug.value ? envSecretScope(committedSlug.value) : '',
)

const storedSecretKeys = computed<string[]>(() => {
  const scope = currentSecretScope.value
  if (!scope) return []
  return workspace.secretKeyCache[scope] ?? []
})

const initialScopeSecretsCount = computed(() => {
  if (!initialSelectedSlug.value) return 0
  return (workspace.secretKeyCache[envSecretScope(initialSelectedSlug.value)] ?? []).length
})

const hasPendingSlugRename = computed(
  () => Boolean(committedSlug.value && draftSlug.value.trim() !== committedSlug.value),
)

const showSlugRenameSecretWarning = computed(() => {
  if (initialScopeSecretsCount.value === 0) return false
  return (
    draftSlug.value.trim() !== initialSelectedSlug.value ||
    committedSlug.value !== initialSelectedSlug.value
  )
})

const renameWarningScopeLabel = computed(() =>
  initialSelectedSlug.value ? envSecretScope(initialSelectedSlug.value) : '',
)

const renameWarningCountValue = computed(() => initialScopeSecretsCount.value)

const selectedEnvIsActive = computed(
  () => Boolean(committedSlug.value && currentActiveEnvSlug.value === committedSlug.value),
)

const canSetSelectedEnvActive = computed(() => {
  if (!committedSlug.value || slugError.value || selectedEnvIsActive.value) return false
  if (isProjectMode.value) {
    return Boolean(
      workspace.snapshot?.project.environments.some((e) => e.slug === committedSlug.value) &&
        workspace.activeEnvironments.some((e) => e.slug === committedSlug.value),
    )
  }
  return personalDraftEnvs.value.some((e) => e.slug === committedSlug.value)
})

function envHasInvalidVariables(env: EnvironmentSpec): boolean {
  const seen = new Set<string>()
  for (const variable of env.variables) {
    const clean = variable.key.trim()
    if (!isValidEntityKey(clean) || seen.has(clean)) {
      return true
    }
    seen.add(clean)
  }
  return false
}

const workspaceHasInvalidVars = computed<boolean>(
  () =>
    activeEnvList.value.some((env) => envHasInvalidVariables(env)) ||
    draftVariables.value.some((row) => !isValidVarKey(row)),
)

function clearSecretBuffers(): void {
  for (const key of Object.keys(secretInputs.value)) {
    secretInputs.value[Number(key)] = ''
  }
  secretInputs.value = {}
}

function clearNotices(): void {
  statusMessage.value = ''
  errorMessage.value = ''
  secretFallbackWarn.value = ''
}

function buildCurrentSlot(envSlug: string, varKey: string) {
  return buildEnvSecretSlot({
    domain: isPersonalMode.value ? 'personal' : 'project',
    projectCode: isPersonalMode.value ? null : workspace.snapshot?.record.project_code ?? null,
    envSlug,
    varKey,
  })
}

async function refreshSlotPresence(env: EnvironmentSpec | null): Promise<void> {
  if (!env) {
    slotSecretExists.value = {}
    return
  }
  const map: Record<string, boolean> = {}
  await Promise.all(
    env.variables
      .filter((v) => v.is_secret && v.key.trim())
      .map(async (v) => {
        try {
          map[v.key.trim()] = await hostClient.secretHasSlot(buildCurrentSlot(env.slug, v.key.trim()))
        } catch {
          map[v.key.trim()] = false
        }
      }),
  )
  slotSecretExists.value = map
}

function toEditableVars(variables: EnvVariableSpec[]): EditableEnvVariable[] {
  return variables.map((v) => ({
    key: v.key,
    default_value: v.is_secret ? null : v.default_value,
    is_secret: v.is_secret,
    description: v.description,
    _rowId: nextRowId++,
  }))
}

function loadEnvIntoEditor(env: EnvironmentSpec | null): void {
  clearSecretBuffers()
  slugError.value = ''

  if (!env) {
    selectedSlug.value = null
    committedSlug.value = ''
    initialSelectedSlug.value = ''
    draftName.value = ''
    draftSlug.value = ''
    draftScope.value = 'local'
    draftIsDefault.value = false
    draftVariables.value = []
    return
  }

  selectedSlug.value = env.slug
  committedSlug.value = env.slug
  initialSelectedSlug.value = env.slug
  draftName.value = env.name
  draftSlug.value = env.slug
  draftScope.value = env.scope
  draftIsDefault.value = env.is_default
  draftVariables.value = toEditableVars(env.variables)
}

function upsertPersonalDraft(spec: EnvironmentSpec, replaceSlug?: string): EnvironmentSpec | null {
  const targetKey = replaceSlug ?? spec.slug
  const collision = personalDraftEnvs.value.some(
    (e) => e.slug !== targetKey && e.slug === spec.slug,
  )
  if (collision) return null

  const nextList = personalDraftEnvs.value.map((e) => cloneEnv(e))
  if (spec.is_default) {
    for (const item of nextList) {
      item.is_default = false
    }
  }
  const normalized = cloneEnv(spec)
  const idx = nextList.findIndex((e) => e.slug === targetKey)
  if (idx >= 0) {
    nextList[idx] = normalized
  } else {
    nextList.push(normalized)
  }
  personalDraftEnvs.value = nextList

  if (replaceSlug && replaceSlug !== spec.slug) {
    if (storage.personalEnvs.some((e) => e.slug === replaceSlug)) {
      const nextDeleted = new Set(personalDeletedSlugs.value)
      nextDeleted.add(replaceSlug)
      personalDeletedSlugs.value = nextDeleted
    }
    const nextMap = { ...personalRenamedMap.value }
    let remapped = false
    for (const [orig, dest] of Object.entries(nextMap)) {
      if (dest === replaceSlug) {
        if (orig === spec.slug) {
          delete nextMap[orig]
        } else {
          nextMap[orig] = spec.slug
        }
        remapped = true
      }
    }
    if (!remapped && storage.personalEnvs.some((e) => e.slug === replaceSlug)) {
      nextMap[replaceSlug] = spec.slug
    }
    personalRenamedMap.value = nextMap
  }
  if (personalDeletedSlugs.value.has(spec.slug)) {
    const nextDeleted = new Set(personalDeletedSlugs.value)
    nextDeleted.delete(spec.slug)
    personalDeletedSlugs.value = nextDeleted
  }

  personalDirty.value = true
  return normalized
}

function deletePersonalDraft(slug: string): boolean {
  const exists = personalDraftEnvs.value.some((e) => e.slug === slug)
  if (!exists) return false
  personalDraftEnvs.value = personalDraftEnvs.value.filter((e) => e.slug !== slug)
  if (storage.personalEnvs.some((e) => e.slug === slug)) {
    const nextDeleted = new Set(personalDeletedSlugs.value)
    nextDeleted.add(slug)
    personalDeletedSlugs.value = nextDeleted
  }
  personalDirty.value = true
  return true
}

function setDefaultPersonalDraft(slug: string): void {
  personalDraftEnvs.value = personalDraftEnvs.value.map((e) => ({
    ...cloneEnv(e),
    is_default: e.slug === slug,
  }))
  personalDirty.value = true
}

async function selectEnv(slug: string): Promise<void> {
  clearNotices()
  const seq = ++envSelectSeq
  const opWorkspaceId = workspace.activeWorkspaceId
  const target = activeEnvList.value.find((e) => e.slug === slug) ?? null
  loadEnvIntoEditor(target)
  if (target) {
    await Promise.all([
      workspace.refreshSecretKeys(envSecretScope(target.slug)),
      refreshSlotPresence(target),
    ])
    if (seq !== envSelectSeq || workspace.activeWorkspaceId !== opWorkspaceId) {
      return
    }
  }
}

async function hydrateOnOpen(): Promise<void> {
  clearNotices()
  const seq = ++envSelectSeq
  const opWorkspaceId = workspace.activeWorkspaceId
  if (!isProjectMode.value) {
    await storage.refreshPersonalEnvs()
    if (seq !== envSelectSeq || workspace.activeWorkspaceId !== opWorkspaceId) {
      return
    }
    syncPersonalDraftFromStore()
  }
  const envs = activeEnvList.value
  if (envs.length === 0) {
    loadEnvIntoEditor(null)
    return
  }
  const preferred =
    envs.find((e) => e.slug === selectedSlug.value) ??
    envs.find((e) => e.slug === currentActiveEnvSlug.value) ??
    envs.find((e) => e.is_default) ??
    envs[0]
  loadEnvIntoEditor(preferred)
  await Promise.all([
    workspace.refreshSecretKeys(envSecretScope(preferred.slug)),
    refreshSlotPresence(preferred),
  ])
  if (seq !== envSelectSeq || workspace.activeWorkspaceId !== opWorkspaceId) {
    return
  }
}

function closeModal(): void {
  clearSecretBuffers()
  clearNotices()
  workbench.setEnvManagerModalOpen(false)
}

function buildCurrentEnvSpec(slugToUse: string): EnvironmentSpec {
  return {
    slug: slugToUse,
    name: draftName.value.trim() || slugToUse,
    scope: draftScope.value,
    is_default: draftIsDefault.value,
    variables: draftVariables.value.map((v) => ({
      key: v.key.trim(),
      default_value: v.is_secret ? null : (v.default_value ?? ''),
      is_secret: v.is_secret,
      description: v.description,
    })),
  }
}

function validateDraftSlug(candidateSlug: string): string {
  const trimmed = candidateSlug.trim()
  if (!isValidEnvSlug(trimmed)) {
    return t('envManager.slugInvalid')
  }
  const collision = activeEnvList.value.some(
    (e) => e.slug !== committedSlug.value && e.slug === trimmed,
  )
  if (collision) {
    return t('envManager.slugDuplicate')
  }
  return ''
}

function commitNonSlugEdits(): void {
  if (!committedSlug.value) return
  const spec = buildCurrentEnvSpec(committedSlug.value)
  if (isProjectMode.value) {
    workspace.upsertEnvironment(spec, committedSlug.value)
  } else {
    upsertPersonalDraft(spec, committedSlug.value)
  }
}

function commitSlugRename(): boolean {
  if (!committedSlug.value) return false
  const targetSlug = draftSlug.value.trim()
  const validationErr = validateDraftSlug(targetSlug)
  slugError.value = validationErr
  if (validationErr) {
    return false
  }
  if (targetSlug === committedSlug.value) {
    draftSlug.value = targetSlug
    return true
  }
  if (isPersonalMode.value) {
    return true
  }

  const origSlug = committedSlug.value
  const spec = buildCurrentEnvSpec(targetSlug)
  const updated = isProjectMode.value
    ? workspace.upsertEnvironment(spec, origSlug)
    : upsertPersonalDraft(spec, origSlug)
  if (!updated) {
    slugError.value = t('envManager.slugDuplicate')
    return false
  }

  committedSlug.value = updated.slug
  selectedSlug.value = updated.slug
  draftSlug.value = updated.slug
  void workspace.refreshSecretKeys(envSecretScope(updated.slug))
  return true
}

function handleSlugInput(): void {
  if (isSelectedLocalEnv.value) return
  clearNotices()
  slugError.value = validateDraftSlug(draftSlug.value)
}

function handleSlugCommit(): void {
  if (isSelectedLocalEnv.value) return
  clearNotices()
  commitSlugRename()
}

function handleMetaOrVarsChange(): void {
  clearNotices()
  commitNonSlugEdits()
}

function handleScopeChange(nextScope: EnvironmentScope): void {
  if (draftScope.value === 'local' || nextScope === 'local') return
  if (draftScope.value === nextScope) return
  draftScope.value = nextScope
  handleMetaOrVarsChange()
}

function handleDefaultToggle(): void {
  clearNotices()
  if (!committedSlug.value) return
  if (isPersonalMode.value) return
  if (draftIsDefault.value) {
    if (isProjectMode.value) {
      workspace.setDefaultEnvironment(committedSlug.value)
    } else {
      setDefaultPersonalDraft(committedSlug.value)
    }
  } else {
    commitNonSlugEdits()
  }
}

async function handleCreateEnv(scope: EnvironmentScope): Promise<void> {
  if (scope !== 'server') return
  clearNotices()
  const existingSlugs = activeEnvList.value.map((e) => e.slug)
  const fresh = createDefaultEnvironment(scope, existingSlugs)
  const inserted = isProjectMode.value
    ? workspace.upsertEnvironment(fresh)
    : upsertPersonalDraft(fresh)
  if (inserted) {
    loadEnvIntoEditor(inserted)
    await workspace.refreshSecretKeys(envSecretScope(inserted.slug))
  }
}

async function handleDeleteEnv(env: EnvironmentSpec): Promise<void> {
  if (env.scope === 'local') return
  clearNotices()
  if (
    typeof window !== 'undefined' &&
    !window.confirm(t('envManager.confirmDeleteEnv', { name: env.name, slug: env.slug }))
  ) {
    return
  }
  const deleted = isProjectMode.value
    ? workspace.deleteEnvironment(env.slug)
    : deletePersonalDraft(env.slug)
  if (!deleted) return

  if (selectedSlug.value === env.slug) {
    const nextEnv = activeEnvList.value[0] ?? null
    loadEnvIntoEditor(nextEnv)
    if (nextEnv) {
      await workspace.refreshSecretKeys(envSecretScope(nextEnv.slug))
    }
  }
}

async function persistPersonalDrafts(): Promise<boolean> {
  personalSaving.value = true
  try {
    const ok = await storage.savePersonalEnvBatch(
      personalDraftEnvs.value,
      Array.from(personalDeletedSlugs.value),
      personalRenamedMap.value,
    )
    if (ok) {
      syncPersonalDraftFromStore()
      initialSelectedSlug.value = committedSlug.value
      return true
    }
    if (storage.lastError) {
      errorMessage.value = formatHostError(storage.lastError, workbench.locale)
    }
    return false
  } finally {
    personalSaving.value = false
  }
}

async function handleSetActiveEnv(): Promise<void> {
  clearNotices()
  if (!committedSlug.value) return
  if (slugError.value) {
    errorMessage.value = slugError.value
    return
  }
  if (!canSetSelectedEnvActive.value) {
    errorMessage.value = t('envManager.setActiveSaveFirst')
    return
  }
  if (isPersonalMode.value) {
    storage.setActivePersonalEnvSlug(committedSlug.value)
    statusMessage.value = t('envManager.setActiveSuccess', { slug: committedSlug.value })
    return
  }
  const opSlug = committedSlug.value
  const opWorkspaceId = workspace.activeWorkspaceId
  if (!isProjectMode.value) {
    if (personalDirty.value || hasPendingSlugRename.value) {
      if (committedSlug.value && !commitSlugRename()) {
        errorMessage.value = t('envManager.fixSlugBeforeSave')
        return
      }
      if (workspaceHasInvalidVars.value) {
        errorMessage.value = t('envManager.fixVarsBeforeSave')
        return
      }
      const saved = await persistPersonalDrafts()
      if (!saved) return
    }
    const targetSlug = committedSlug.value || opSlug
    storage.setActivePersonalEnvSlug(targetSlug)
    statusMessage.value = t('envManager.setActiveSuccess', { slug: targetSlug })
    return
  }
  const rec = await workspace.setActiveEnv(opSlug)
  if (workspace.activeWorkspaceId !== opWorkspaceId || committedSlug.value !== opSlug) return
  if (rec) {
    statusMessage.value = t('envManager.setActiveSuccess', { slug: opSlug })
  } else if (workspace.lastError) {
    errorMessage.value = formatHostError(workspace.lastError, workbench.locale)
  }
}

function addVariableRow(): void {
  clearNotices()
  const base = createDefaultEnvVariable(false)
  const existingKeys = new Set(draftVariables.value.map((v) => v.key.trim()))
  let candidate = base.key
  let idx = 2
  while (existingKeys.has(candidate)) {
    candidate = `${base.key}_${idx}`
    idx += 1
  }
  draftVariables.value.push({
    ...base,
    key: candidate,
    _rowId: nextRowId++,
  })
  handleMetaOrVarsChange()
}

function removeVariableRow(rowId: number): void {
  clearNotices()
  secretInputs.value[rowId] = ''
  delete secretInputs.value[rowId]
  draftVariables.value = draftVariables.value.filter((v) => v._rowId !== rowId)
  handleMetaOrVarsChange()
}

function handleVariableSecretToggle(row: EditableEnvVariable): void {
  clearNotices()
  secretInputs.value[row._rowId] = ''
  if (row.is_secret) {
    // Zero-leakage invariant: secret variables MUST always keep default_value === null.
    row.default_value = null
  } else if (row.default_value === null) {
    row.default_value = ''
  }
  handleMetaOrVarsChange()
}

function isValidVarKey(row: EditableEnvVariable): boolean {
  const clean = row.key.trim()
  if (!isValidEntityKey(clean)) return false
  const occurrences = draftVariables.value.filter((item) => item.key.trim() === clean).length
  return occurrences === 1
}

function isSecretStored(row: EditableEnvVariable): boolean {
  if (!isValidVarKey(row)) return false
  const key = row.key.trim()
  return Boolean(slotSecretExists.value[key]) || storedSecretKeys.value.includes(key)
}

async function handleSaveSecretValue(row: EditableEnvVariable): Promise<void> {
  if (
    !committedSlug.value ||
    slugError.value ||
    hasPendingSlugRename.value ||
    !isValidVarKey(row) ||
    secretBusy.value
  ) {
    return
  }
  const opEnvSlug = committedSlug.value
  const opWorkspaceId = workspace.activeWorkspaceId
  const key = row.key.trim()
  const scope = envSecretScope(opEnvSlug)
  const val = secretInputs.value[row._rowId] ?? ''
  if (!val) return

  clearNotices()
  secretBusy.value = true
  try {
    const storedInOs = await hostClient.secretSetSlot(buildCurrentSlot(opEnvSlug, key), val)
    if (committedSlug.value !== opEnvSlug || workspace.activeWorkspaceId !== opWorkspaceId) {
      return
    }
    slotSecretExists.value = { ...slotSecretExists.value, [key]: true }
    if (!storedInOs) {
      secretFallbackWarn.value = t('envManager.secretFallbackWarning')
    }
    statusMessage.value = t('envManager.secretSavedSuccess', { key, scope })
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    if (row._rowId in secretInputs.value) {
      secretInputs.value[row._rowId] = ''
    }
    secretBusy.value = false
  }
}

async function handleDeleteSecretValue(row: EditableEnvVariable): Promise<void> {
  if (
    !committedSlug.value ||
    slugError.value ||
    hasPendingSlugRename.value ||
    !isValidVarKey(row) ||
    secretBusy.value
  ) {
    return
  }
  const opEnvSlug = committedSlug.value
  const opWorkspaceId = workspace.activeWorkspaceId
  const key = row.key.trim()
  const scope = envSecretScope(opEnvSlug)
  clearNotices()
  secretBusy.value = true
  try {
    await hostClient.secretDeleteSlot(buildCurrentSlot(opEnvSlug, key))
    if (committedSlug.value !== opEnvSlug || workspace.activeWorkspaceId !== opWorkspaceId) {
      return
    }
    slotSecretExists.value = { ...slotSecretExists.value, [key]: false }
    statusMessage.value = t('envManager.secretDeletedSuccess', { key, scope })
  } catch (err: unknown) {
    errorMessage.value = formatHostError(err, workbench.locale)
  } finally {
    secretBusy.value = false
  }
}

async function handleRefreshSecrets(): Promise<void> {
  const opEnvSlug = committedSlug.value
  const opWorkspaceId = workspace.activeWorkspaceId
  if (!currentSecretScope.value || secretBusy.value) return
  clearNotices()
  secretBusy.value = true
  try {
    await workspace.refreshSecretKeys(currentSecretScope.value)
    if (committedSlug.value !== opEnvSlug || workspace.activeWorkspaceId !== opWorkspaceId) {
      return
    }
    if (workspace.lastError) {
      errorMessage.value = formatHostError(workspace.lastError, workbench.locale)
    }
  } finally {
    secretBusy.value = false
  }
}

async function handleSaveWorkspace(): Promise<void> {
  clearNotices()
  clearSecretBuffers()
  if (isPersonalMode.value) {
    if (!committedSlug.value) return
    const targetSlug = draftSlug.value.trim()
    const validationErr = validateDraftSlug(targetSlug)
    slugError.value = validationErr
    if (validationErr) {
      errorMessage.value = t('envManager.fixSlugBeforeSave')
      return
    }
    if (workspaceHasInvalidVars.value) {
      errorMessage.value = t('envManager.fixVarsBeforeSave')
      return
    }
    const prevSlug = targetSlug !== committedSlug.value ? committedSlug.value : null
    const saved = await storage.savePersonalEnv(buildCurrentEnvSpec(targetSlug), prevSlug)
    if (saved) {
      loadEnvIntoEditor(saved)
      await refreshSlotPresence(saved)
      statusMessage.value = t('envManager.personalSaved', { slug: saved.slug })
    } else if (storage.lastError) {
      errorMessage.value = formatHostError(storage.lastError, workbench.locale)
    }
    return
  }
  if (committedSlug.value && !commitSlugRename()) {
    errorMessage.value = t('envManager.fixSlugBeforeSave')
    return
  }
  if (slugError.value) {
    errorMessage.value = t('envManager.fixSlugBeforeSave')
    return
  }
  if (workspaceHasInvalidVars.value) {
    errorMessage.value = t('envManager.fixVarsBeforeSave')
    return
  }
  if (isProjectMode.value) {
    const saved = await workspace.saveWorkspace()
    if (saved) {
      statusMessage.value = t('envManager.workspaceSaved')
      initialSelectedSlug.value = committedSlug.value
    } else if (workspace.lastError) {
      errorMessage.value = formatHostError(workspace.lastError, workbench.locale)
    }
    return
  }
  const saved = await persistPersonalDrafts()
  if (saved) {
    statusMessage.value = t('envManager.personalSaved')
  }
}

watch(
  () => workbench.envManagerModalOpen,
  (open) => {
    if (open) {
      void hydrateOnOpen()
    } else {
      clearSecretBuffers()
      clearNotices()
    }
  },
)

watch(
  [() => workspace.activeWorkspaceId, () => workspace.snapshotRevision],
  () => {
    if (workbench.envManagerModalOpen) {
      clearSecretBuffers()
      clearNotices()
      void hydrateOnOpen()
    }
  },
)

function handleKeyDown(event: KeyboardEvent): void {
  if (workbench.envManagerModalOpen && event.key === 'Escape') {
    closeModal()
  }
}

onMounted(() => {
  document.addEventListener('keydown', handleKeyDown)
})

onBeforeUnmount(() => {
  clearSecretBuffers()
  document.removeEventListener('keydown', handleKeyDown)
})
</script>

<template>
  <Teleport to="body">
    <Transition name="sm-modal">
      <div
        v-if="workbench.envManagerModalOpen"
      class="sm-modal-backdrop"
      role="dialog"
      aria-modal="true"
      :aria-label="t('envManager.title')"
      data-testid="env-manager-modal"
      @mousedown.self="closeModal"
    >
      <div class="sm-modal-card env-modal-card">
        <div class="sm-modal-header">
          <h2 class="sm-modal-title">
            <Layers :size="16" class="title-icon" />
            <span>{{ t('envManager.title') }}</span>
          </h2>
          <button
            type="button"
            class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm"
            :aria-label="t('envManager.close')"
            @click="closeModal"
          >
            <X :size="15" />
          </button>
        </div>

        <div class="env-modal-body">
          <!-- Left Rail: Grouped Local vs Server Environments -->
          <aside class="env-rail sm-scroll">
            <div class="env-rail-actions">
              <button
                type="button"
                class="sm-btn sm-btn--sm env-create-btn"
                data-testid="env-add-server"
                @click="handleCreateEnv('server')"
              >
                {{ t('envManager.addServer') }}
              </button>
            </div>

            <div v-if="activeEnvList.length === 0" class="env-rail-empty">
              {{ t('envManager.emptyList') }}
            </div>

            <template v-else>
              <div v-if="localEnvs.length > 0" class="env-group">
                <div class="env-group-title">
                  <span class="sm-env-pill sm-env-pill--local">{{ t('workbench.envScopeLocal') }}</span>
                  <span>{{ t('envManager.localGroup') }}</span>
                </div>
                <div
                  v-for="env in localEnvs"
                  :key="env.slug"
                  class="env-rail-item"
                  :class="{ 'is-selected': selectedSlug === env.slug }"
                  @click="selectEnv(env.slug)"
                >
                  <div class="env-rail-item-top">
                    <span class="env-rail-name truncate">{{ env.name || env.slug }}</span>
                  </div>
                  <div class="env-rail-item-meta">
                    <span
                      class="sm-pill-badge sm-pill-badge--neutral"
                      data-testid="env-local-system-badge"
                    >
                      {{ t('envManager.systemBadge') }}
                    </span>
                    <span
                      v-if="currentActiveEnvSlug === env.slug"
                      class="sm-pill-badge sm-pill-badge--success"
                    >
                      {{ t('envManager.activeBadge') }}
                    </span>
                  </div>
                </div>
              </div>

              <div v-if="serverEnvs.length > 0" class="env-group">
                <div class="env-group-title">
                  <span class="sm-env-pill sm-env-pill--server">{{ t('workbench.envScopeServer') }}</span>
                  <span>{{ t('envManager.serverGroup') }}</span>
                </div>
                <div
                  v-for="env in serverEnvs"
                  :key="env.slug"
                  class="env-rail-item"
                  :class="{ 'is-selected': selectedSlug === env.slug }"
                  @click="selectEnv(env.slug)"
                >
                  <div class="env-rail-item-top">
                    <span class="env-rail-name truncate">{{ env.name || env.slug }}</span>
                    <button
                      type="button"
                      class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm danger-hover"
                      :title="t('envManager.deleteEnv')"
                      :aria-label="t('envManager.deleteEnv')"
                      @click.stop="handleDeleteEnv(env)"
                    >
                      <Trash2 :size="12" />
                    </button>
                  </div>
                  <div class="env-rail-item-meta">
                    <span class="sm-mono env-rail-slug truncate">{{ env.slug }}</span>
                    <span
                      v-if="currentActiveEnvSlug === env.slug"
                      class="sm-pill-badge sm-pill-badge--success"
                    >
                      {{ t('envManager.activeBadge') }}
                    </span>
                    <span v-if="env.is_default" class="sm-pill-badge sm-pill-badge--accent">
                      {{ t('envManager.defaultBadge') }}
                    </span>
                  </div>
                </div>
              </div>
            </template>
          </aside>

          <!-- Right Editor -->
          <section class="env-editor sm-scroll">
            <div v-if="!selectedSlug" class="sm-empty-state env-empty">
              <Layers :size="24" class="title-icon" />
              <span>{{ t('envManager.selectPrompt') }}</span>
            </div>

            <template v-else>
              <!-- Environment Metadata Card -->
              <div class="sm-section-card">
                <div class="sm-section-header">
                  <div class="env-editor-heading">
                    <span
                      class="sm-env-pill"
                      :class="draftScope === 'server' ? 'sm-env-pill--server' : 'sm-env-pill--local'"
                    >
                      {{ draftScope === 'server' ? t('workbench.envScopeServer') : t('workbench.envScopeLocal') }}
                    </span>
                    <span class="sm-section-title">{{ draftName || committedSlug }}</span>
                    <span
                      v-if="isSelectedLocalEnv"
                      class="sm-pill-badge sm-pill-badge--neutral"
                    >
                      {{ t('envManager.systemBadge') }}
                    </span>
                  </div>
                  <button
                    type="button"
                    class="sm-btn sm-btn--sm"
                    :class="selectedEnvIsActive ? 'sm-btn--primary' : ''"
                    :disabled="!canSetSelectedEnvActive"
                    data-testid="env-set-active-btn"
                    @click="handleSetActiveEnv"
                  >
                    <Star :size="12" />
                    <span>
                      {{ selectedEnvIsActive ? t('envManager.isActiveAlready') : t('envManager.setActive') }}
                    </span>
                  </button>
                </div>

                <div class="sm-field-grid" :class="{ 'sm-field-grid--single': isSelectedLocalEnv }">
                  <div class="sm-field">
                    <label class="sm-field-label" for="sm-env-name">{{ t('envManager.nameLabel') }}</label>
                    <input
                      id="sm-env-name"
                      v-model="draftName"
                      type="text"
                      class="sm-input"
                      :placeholder="t('envManager.namePlaceholder')"
                      @input="handleMetaOrVarsChange"
                    />
                  </div>

                  <div v-if="!isSelectedLocalEnv" class="sm-field">
                    <label class="sm-field-label" for="sm-env-slug">{{ t('envManager.slugLabel') }}</label>
                    <input
                      id="sm-env-slug"
                      v-model="draftSlug"
                      type="text"
                      class="sm-input sm-mono"
                      :class="{ 'is-invalid': Boolean(slugError) }"
                      :placeholder="t('envManager.slugPlaceholder')"
                      @input="handleSlugInput"
                      @blur="handleSlugCommit"
                      @change="handleSlugCommit"
                      @keydown.enter.prevent="handleSlugCommit"
                    />
                    <span v-if="slugError" class="field-error-text">{{ slugError }}</span>
                    <span v-else-if="hasPendingSlugRename" class="scope-hint">
                      {{ t('envManager.slugPendingHint') }}
                    </span>
                  </div>
                </div>

                <p
                  v-if="isSelectedLocalEnv"
                  class="scope-hint local-locked-hint"
                  data-testid="env-local-locked-hint"
                >
                  {{ t('envManager.systemLocalLockedHint') }}
                </p>

                <div v-else class="env-scope-row">
                  <div class="sm-field env-scope-field">
                    <span class="sm-field-label">{{ t('envManager.scopeLabel') }}</span>
                    <div class="env-scope-readonly">
                      <span class="sm-env-pill sm-env-pill--server">
                        {{ t('workbench.envScopeServer') }}
                      </span>
                      <span class="scope-hint">{{ t('envManager.scopeServerHint') }}</span>
                    </div>
                  </div>

                  <label class="sm-checkbox-label env-default-check">
                    <input
                      v-model="draftIsDefault"
                      type="checkbox"
                      class="sm-checkbox"
                      @change="handleDefaultToggle"
                    />
                    <span>{{ t('envManager.isDefaultLabel') }}</span>
                  </label>
                </div>

                <div v-if="showSlugRenameSecretWarning" class="sm-alert sm-alert--warning">
                  <AlertTriangle :size="14" class="alert-icon" />
                  <span>
                    {{
                      t('envManager.slugSecretRenameWarn', {
                        n: renameWarningCountValue,
                        scope: renameWarningScopeLabel,
                      })
                    }}
                  </span>
                </div>
              </div>

              <!-- Variables & OS Keychain Slots -->
              <div class="sm-section-card">
                <div class="sm-section-header">
                  <h3 class="sm-section-title">
                    <KeyRound :size="13" class="title-icon" />
                    <span>{{ t('envManager.variablesTitle') }} ({{ draftVariables.length }})</span>
                  </h3>
                  <div class="vars-header-actions">
                    <button
                      type="button"
                      class="sm-btn sm-btn--ghost sm-btn--sm"
                      :disabled="secretBusy"
                      @click="handleRefreshSecrets"
                    >
                      <RefreshCw :size="12" />
                      <span>{{ t('workbench.refreshList') }}</span>
                    </button>
                    <button
                      type="button"
                      class="sm-btn sm-btn--sm"
                      data-testid="env-add-var-btn"
                      @click="addVariableRow"
                    >
                      <Plus :size="12" />
                      <span>{{ t('envManager.addVariable') }}</span>
                    </button>
                  </div>
                </div>

                <div v-if="draftVariables.length === 0" class="vars-empty">
                  {{ t('envManager.variablesEmpty') }}
                </div>

                <div v-else class="var-list">
                  <div v-for="row in draftVariables" :key="row._rowId" class="var-card">
                    <div class="var-top-row">
                      <input
                        v-model="row.key"
                        type="text"
                        class="sm-input sm-mono var-key-input"
                        :class="{ 'is-invalid': !isValidVarKey(row) }"
                        :placeholder="t('envManager.keyPlaceholder')"
                        @input="handleMetaOrVarsChange"
                      />

                      <label class="sm-checkbox-label var-secret-toggle">
                        <input
                          v-model="row.is_secret"
                          type="checkbox"
                          class="sm-checkbox"
                          @change="handleVariableSecretToggle(row)"
                        />
                        <span>{{ t('envManager.colSecret') }}</span>
                      </label>

                      <span
                        v-if="row.is_secret"
                        class="sm-pill-badge"
                        :class="isSecretStored(row) ? 'sm-pill-badge--success' : 'sm-pill-badge--warning'"
                      >
                        {{ isSecretStored(row) ? t('envManager.secretStored') : t('envManager.secretNotSet') }}
                      </span>

                      <button
                        type="button"
                        class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm danger-hover var-del-btn"
                        :title="t('env.delete')"
                        :aria-label="t('env.delete')"
                        @click="removeVariableRow(row._rowId)"
                      >
                        <Trash2 :size="13" />
                      </button>
                    </div>

                    <div v-if="!isValidVarKey(row)" class="field-error-text">
                      {{ t('envManager.varKeyInvalid') }}
                    </div>

                    <div v-if="!row.is_secret" class="var-bottom-grid">
                      <VarInput
                        :model-value="row.default_value ?? ''"
                        input-class="sm-input sm-mono"
                        :placeholder="t('envManager.valuePlaceholder')"
                        scene="bank_var"
                        @update:model-value="
                          (val) => {
                            row.default_value = val
                            handleMetaOrVarsChange()
                          }
                        "
                      />
                      <input
                        v-model="row.description"
                        type="text"
                        class="sm-input"
                        :placeholder="t('envManager.descPlaceholder')"
                        @input="handleMetaOrVarsChange"
                      />
                    </div>

                    <div v-else class="var-secret-panel">
                      <div class="var-secret-row">
                        <input
                          v-model="secretInputs[row._rowId]"
                          type="password"
                          class="sm-input sm-mono var-secret-input"
                          :placeholder="t('envManager.secretInputPlaceholder')"
                          :disabled="
                            !isValidVarKey(row) ||
                            secretBusy ||
                            Boolean(slugError) ||
                            hasPendingSlugRename
                          "
                          autocomplete="new-password"
                          @keydown.enter.prevent="handleSaveSecretValue(row)"
                        />
                        <button
                          type="button"
                          class="sm-btn sm-btn--primary sm-btn--sm"
                          :disabled="
                            !isValidVarKey(row) ||
                            secretBusy ||
                            Boolean(slugError) ||
                            hasPendingSlugRename ||
                            !secretInputs[row._rowId]
                          "
                          @click="handleSaveSecretValue(row)"
                        >
                          <KeyRound :size="12" />
                          <span>{{ t('envManager.secretSaveBtn') }}</span>
                        </button>
                        <button
                          type="button"
                          class="sm-btn sm-btn--danger sm-btn--sm"
                          :disabled="
                            !isValidVarKey(row) ||
                            !isSecretStored(row) ||
                            secretBusy ||
                            Boolean(slugError) ||
                            hasPendingSlugRename
                          "
                          @click="handleDeleteSecretValue(row)"
                        >
                          <Trash2 :size="12" />
                          <span>{{ t('envManager.secretDeleteBtn') }}</span>
                        </button>
                      </div>
                      <input
                        v-model="row.description"
                        type="text"
                        class="sm-input"
                        :placeholder="t('envManager.descPlaceholder')"
                        @input="handleMetaOrVarsChange"
                      />
                    </div>
                  </div>
                </div>
              </div>
            </template>
          </section>
        </div>

        <div class="sm-modal-footer env-modal-footer">
          <div class="footer-status">
            <span
              class="sm-pill-badge"
              :class="isModalDirty ? 'sm-pill-badge--warning' : 'sm-pill-badge--success'"
            >
              {{ isModalDirty ? t('envManager.dirtyIndicator') : t('envManager.cleanIndicator') }}
            </span>
          </div>
          <div class="footer-actions">
            <button type="button" class="sm-btn" @click="closeModal">
              {{ t('envManager.close') }}
            </button>
            <button
              type="button"
              class="sm-btn sm-btn--primary"
              :disabled="isModalSaving"
              data-testid="env-save-workspace-btn"
              @click="handleSaveWorkspace"
            >
              <Save :size="13" />
              <span>
                {{
                  isModalSaving
                    ? t('envManager.savingWorkspace')
                    : isProjectMode
                      ? t('envManager.saveWorkspace')
                      : t('envManager.savePersonal')
                }}
              </span>
            </button>
          </div>
        </div>
      </div>
    </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.env-modal-card {
  max-width: 960px;
  height: 82vh;
}

.title-icon {
  color: var(--sm-wb-accent);
  flex-shrink: 0;
}

.alert-icon {
  flex-shrink: 0;
  margin-top: 2px;
}

.env-modal-body {
  flex: 1 1 auto;
  min-height: 0;
  display: grid;
  grid-template-columns: 260px 1fr;
  overflow: hidden;
}

.env-rail {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px;
  border-right: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  overflow-y: auto;
}

.env-rail-actions {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 6px;
}

.env-create-btn {
  justify-content: center;
}

.env-rail-empty {
  padding: 14px 10px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px dashed var(--sm-wb-border);
  color: var(--sm-wb-text-muted);
  font-size: 12px;
  line-height: 1.5;
  text-align: center;
}

.env-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.env-group-title {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 11px;
  font-weight: 600;
  color: var(--sm-wb-text-muted);
}

.env-rail-item {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding: 8px 9px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel);
  cursor: pointer;
  transition: background var(--sm-wb-ease), border-color var(--sm-wb-ease);
}

.env-rail-item:hover {
  background: var(--sm-wb-hover);
  border-color: var(--sm-wb-border-strong);
}

.env-rail-item.is-selected {
  background: var(--sm-wb-accent-soft);
  border-color: var(--sm-wb-accent-border);
}

.env-rail-item-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.env-rail-name {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--sm-wb-text);
}

.env-rail-item-meta {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 4px;
}

.env-rail-slug {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
  margin-right: auto;
}

.env-editor {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 14px 16px;
  overflow-y: auto;
  background: var(--sm-wb-bg);
}

.env-empty {
  flex: 1 1 auto;
}

.env-editor-heading {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.is-invalid {
  border-color: var(--sm-wb-danger);
}

.field-error-text {
  font-size: 11px;
  color: var(--sm-wb-danger);
}

.env-scope-row {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.env-scope-field {
  flex: 1 1 240px;
}

.sm-field-grid--single {
  grid-template-columns: 1fr;
}

.env-scope-readonly {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.local-locked-hint {
  margin: 0;
  line-height: 1.45;
}

.scope-hint {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
}

.env-default-check {
  padding-bottom: 4px;
}

.vars-header-actions {
  display: flex;
  align-items: center;
  gap: 6px;
}

.vars-empty {
  padding: 14px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px dashed var(--sm-wb-border);
  color: var(--sm-wb-text-muted);
  font-size: 12px;
  text-align: center;
}

.var-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.var-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.var-top-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.var-key-input {
  flex: 1 1 180px;
  min-width: 140px;
  height: 28px;
}

.var-secret-toggle {
  flex-shrink: 0;
}

.var-del-btn {
  margin-left: auto;
}

.var-bottom-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}

.var-secret-panel {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.var-secret-row {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.var-secret-input {
  flex: 1 1 200px;
  height: 28px;
}

.danger-hover:hover:not(:disabled) {
  background: var(--sm-wb-danger-soft);
  color: var(--sm-wb-danger);
}

.env-modal-footer {
  justify-content: space-between;
}

.footer-status {
  display: flex;
  align-items: center;
  gap: 8px;
}

.footer-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.truncate {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

@media (max-width: 780px) {
  .env-modal-body {
    grid-template-columns: 1fr;
    grid-template-rows: 200px 1fr;
  }

  .env-rail {
    border-right: none;
    border-bottom: 1px solid var(--sm-wb-border);
  }

  .var-bottom-grid {
    grid-template-columns: 1fr;
  }
}
</style>
