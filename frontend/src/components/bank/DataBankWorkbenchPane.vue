<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  AlertTriangle,
  ArrowDown,
  ArrowLeft,
  ArrowUp,
  CheckCircle2,
  Database,
  Globe,
  KeyRound,
  Layers,
  Lock,
  Play,
  Plus,
  RefreshCw,
  Save,
  ShieldAlert,
  Terminal,
  Trash2,
  Variable,
} from 'lucide-vue-next'
import PersonalParseErrorsBanner from '../common/PersonalParseErrorsBanner.vue'
import SmSelect from '../common/SmSelect.vue'
import VarInput from '../common/VarInput.vue'
import VarTextArea from '../common/VarTextArea.vue'
import BatchVarModal from './BatchVarModal.vue'
import { useBankStore } from '../../stores/bank.ts'
import { useNotificationsStore } from '../../stores/notifications.ts'
import { useStorageStore } from '../../stores/storage.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import { useWorkspaceStore } from '../../stores/workspace.ts'
import type {
  BankOperationSpec,
  BankOperationType,
  BankVariableSetSpec,
  BankVariableSpec,
  CaptureRuleSpec,
  DataSourceSpec,
  DataSourceType,
  EnvironmentScope,
  JsonValue,
} from '../../types/host.ts'
import { cloneValue } from '../../utils/apiDraft.ts'
import type { RichTooltipMetaItem, RichTooltipPayload } from '../../utils/globalTooltip.ts'
import {
  bankSetSecretScope,
  buildBankSetSecretSlot,
  buildDatasourceSecretSlot,
  createDefaultBankOperation,
  createDefaultBankVariable,
  createDefaultDataSource,
  defaultDatasourceSecretRef,
  defaultPortForDbType,
  findDependentOperationsForDatasource,
  isValidBankVarSymbol,
  isValidEntityKey,
  normalizeBankVariableForSave,
  parseSecretRefCandidates,
  parseSecretRefTarget,
  resolveSecretInputForUpdate,
  validateBankSetSlug,
} from '../../utils/envBankDraft.ts'
import { formatHostError } from '../../utils/hostError.ts'
import type { SmSelectOption } from '../../utils/selectMenu.ts'

const COMMON_REDIS_COMMANDS = [
  'GET',
  'SET',
  'DEL',
  'EXISTS',
  'EXPIRE',
  'TTL',
  'INCR',
  'DECR',
  'HGET',
  'HSET',
  'HDEL',
  'HGETALL',
  'LPUSH',
  'RPUSH',
  'LPOP',
  'RPOP',
  'LRANGE',
  'SADD',
  'SMEMBERS',
  'ZADD',
  'ZRANGE',
  'MGET',
  'MSET',
  'PING',
]

const HTTP_METHOD_OPTIONS: readonly SmSelectOption[] = [
  { value: 'GET', label: 'GET' },
  { value: 'POST', label: 'POST' },
  { value: 'PUT', label: 'PUT' },
  { value: 'PATCH', label: 'PATCH' },
  { value: 'DELETE', label: 'DELETE' },
]

type BankSubTab = 'datasources' | 'sets'

const { t } = useI18n()
const workbench = useWorkbenchStore()
const workspace = useWorkspaceStore()
const storage = useStorageStore()
const bank = useBankStore()
const notifications = useNotificationsStore()

const activeSubTab = ref<BankSubTab>('sets')
const saveNotice = ref('')
const saveActionError = ref('')

watch(saveNotice, (msg) => {
  if (msg) notifications.notify({ level: 'success', source: 'bank', title: msg })
})
watch(saveActionError, (msg) => {
  if (msg) notifications.notify({ level: 'error', source: 'bank', title: msg })
})
watch(
  () => bank.personalError,
  (err) => {
    if (err) {
      notifications.notify({
        level: 'error',
        source: 'bank',
        title: formatHostError(err, workbench.locale),
      })
    }
  },
)

const isPersonalMode = computed<boolean>(() => bank.bankMode === 'personal')

const dsDbTypeOptions: readonly SmSelectOption[] = [
  { value: 'mysql', label: 'MySQL' },
  { value: 'postgres', label: 'PostgreSQL' },
  { value: 'sqlite', label: 'SQLite' },
  { value: 'redis', label: 'Redis' },
]

const dsScopeOptions = computed<SmSelectOption[]>(() => [
  { value: 'local', label: t('bank.dsScopeLocal') },
  { value: 'server', label: t('bank.dsScopeServer') },
])

const opTypeOptions = computed<SmSelectOption[]>(() => [
  { value: 'db_query', label: `db_query (${t('bank.opTypeDbQuery')})` },
  { value: 'redis_cmd', label: `redis_cmd (${t('bank.opTypeRedisCmd')})` },
  { value: 'http_call', label: `http_call (${t('bank.opTypeHttpCall')})` },
])

// =============================================================================
// Active Sets & Datasources
// =============================================================================

const datasources = computed<DataSourceSpec[]>(() =>
  isPersonalMode.value ? bank.personalDatasources : workspace.activeBank.datasources,
)

const activeSets = computed<BankVariableSetSpec[]>(() => {
  const source = isPersonalMode.value ? bank.personalSets : (workspace.activeBank.sets ?? [])
  const sorted = [...source].sort((a, b) => {
    if (a.slug === 'global') return -1
    if (b.slug === 'global') return 1
    return a.slug.localeCompare(b.slug)
  })
  return sorted
})

const totalVarsCount = computed<number>(() =>
  activeSets.value.reduce((acc, s) => acc + (s.variables?.length ?? 0), 0),
)

const totalOpsCount = computed<number>(() =>
  activeSets.value.reduce((acc, s) => acc + (s.operations?.length ?? 0), 0),
)

const targetSetOptions = computed<SmSelectOption[]>(() => {
  const slug = selectedSet.value?.slug ?? 'global'
  const opts: SmSelectOption[] = [
    { value: '', label: t('bank.opCaptureTargetSetDefault', { slug }) },
  ]
  for (const s of activeSets.value) {
    opts.push({
      value: s.slug,
      label: `${s.name || s.slug} (${s.slug})`,
    })
  }
  return opts
})

// =============================================================================
// Sub-Tab 1: Datasources (Active Project)
// =============================================================================

let dsSecretOpSeq = 0

const selectedDsKey = ref<string | null>(null)
const committedDsKey = ref('')
const draftDsKey = ref('')
const dsKeyError = ref('')
const dsPortText = ref('')
const dsPortError = ref('')

// Ephemeral Keychain password buffer (wiped immediately in finally / switch / unmount).
const dsSecretPasswordInput = ref('')
const dsSecretBusy = ref(false)
const dsNotice = ref('')
const dsError = ref('')

const selectedDs = computed<DataSourceSpec | null>(() => {
  if (datasources.value.length === 0) return null
  if (selectedDsKey.value) {
    const match = datasources.value.find((ds) => ds.key === selectedDsKey.value)
    if (match) return match
  }
  return datasources.value[0] ?? null
})

const isReadOnlyDs = computed<boolean>(() => Boolean(selectedDs.value?.managed_by_server))

const selectedDsSecretCandidates = computed(() => {
  const raw = selectedDs.value?.secret_ref?.trim() ?? ''
  if (!raw) return []
  return parseSecretRefCandidates(raw)
})

const dsSecretFallbackWarn = ref('')
const dsSlotSecretExists = ref<Record<string, boolean>>({})

const selectedDsSecretStatus = computed<
  'none' | 'invalid' | 'stored' | 'missing' | 'server_managed'
>(() => {
  const ds = selectedDs.value
  const raw = ds?.secret_ref?.trim() ?? ''
  if (!raw) return 'none'
  if (ds && dsSlotSecretExists.value[ds.key]) return 'stored'
  const candidates = selectedDsSecretCandidates.value
  if (candidates.length === 0) {
    return isReadOnlyDs.value ? 'server_managed' : 'invalid'
  }
  const found = candidates.some((candidate) =>
    (workspace.secretKeyCache[candidate.scope] ?? []).includes(candidate.key),
  )
  return found ? 'stored' : 'missing'
})

function buildCurrentDsSlot(dsKey: string) {
  return buildDatasourceSecretSlot({
    domain: isPersonalMode.value ? 'personal' : 'project',
    projectCode: isPersonalMode.value ? null : workspace.snapshot?.record.project_code ?? null,
    datasourceKey: dsKey,
  })
}

async function refreshDsSlotPresence(ds: DataSourceSpec | null): Promise<void> {
  if (!ds || !ds.secret_ref?.trim()) return
  try {
    const exists = await bank.hasSecretSlot(buildCurrentDsSlot(ds.key))
    dsSlotSecretExists.value = { ...dsSlotSecretExists.value, [ds.key]: exists }
  } catch {
    dsSlotSecretExists.value = { ...dsSlotSecretExists.value, [ds.key]: false }
  }
}

const selectedDsHealth = computed(() => {
  const ds = selectedDs.value
  if (!ds) return null
  return bank.healthByKey[ds.key] ?? null
})

const selectedDsTestError = computed(() => {
  const ds = selectedDs.value
  if (!ds) return null
  return bank.testErrorByKey[ds.key] ?? null
})

const isTestingSelectedDs = computed<boolean>(() => {
  const ds = selectedDs.value
  if (!ds) return false
  return Boolean(bank.testingByKey[ds.key])
})

function wipeDsSecretBuffer(): void {
  dsSecretPasswordInput.value = ''
}

function loadDatasourceIntoEditor(ds: DataSourceSpec | null): void {
  dsSecretOpSeq += 1
  dsSecretBusy.value = false
  wipeDsSecretBuffer()
  dsKeyError.value = ''
  dsPortError.value = ''
  if (!ds) {
    selectedDsKey.value = null
    committedDsKey.value = ''
    draftDsKey.value = ''
    dsPortText.value = ''
    return
  }
  selectedDsKey.value = ds.key
  committedDsKey.value = ds.key
  draftDsKey.value = ds.key
  dsPortText.value = ds.port !== null && ds.port !== undefined ? String(ds.port) : ''
}

function selectDatasource(key: string): void {
  if (selectedDsKey.value === key) return
  dsNotice.value = ''
  dsError.value = ''
  const target = datasources.value.find((item) => item.key === key) ?? null
  loadDatasourceIntoEditor(target)
}

function validateDsKeyCandidate(candidate: string, originalKey: string): string {
  const trimmed = candidate.trim()
  if (!isValidEntityKey(trimmed)) {
    return t('bank.dsKeyInvalid')
  }
  const collision = datasources.value.some(
    (item) => item.key !== originalKey && item.key === trimmed,
  )
  if (collision) {
    return t('bank.dsKeyInvalid')
  }
  return ''
}

function handleDsKeyInput(): void {
  if (isReadOnlyDs.value) return
  dsKeyError.value = validateDsKeyCandidate(draftDsKey.value, committedDsKey.value)
}

function commitDsKeyRename(): boolean {
  const ds = selectedDs.value
  if (!ds || ds.managed_by_server) return true
  const trimmed = draftDsKey.value.trim()
  if (trimmed === committedDsKey.value) {
    dsKeyError.value = ''
    return true
  }
  const err = validateDsKeyCandidate(trimmed, committedDsKey.value)
  if (err) {
    dsKeyError.value = err
    return false
  }
  const nextSpec = cloneValue(ds)
  nextSpec.key = trimmed
  const updated = workspace.upsertDatasource(nextSpec, committedDsKey.value)
  if (!updated) {
    dsKeyError.value = t('bank.dsKeyInvalid')
    return false
  }
  committedDsKey.value = updated.key
  selectedDsKey.value = updated.key
  draftDsKey.value = updated.key
  dsKeyError.value = ''
  return true
}

function updateSelectedDatasource(mutator: (draft: DataSourceSpec) => void): void {
  const ds = selectedDs.value
  if (!ds || ds.managed_by_server) return
  saveNotice.value = ''
  saveActionError.value = ''
  const next = cloneValue(ds)
  mutator(next)
  if (isPersonalMode.value) {
    const idx = bank.personalDatasources.findIndex((item) => item.key === ds.key)
    if (idx >= 0) {
      bank.personalDatasources.splice(idx, 1, next)
    }
    return
  }
  workspace.upsertDatasource(next, ds.key)
}

function handleDsDbTypeChange(nextType: DataSourceType): void {
  const ds = selectedDs.value
  if (!ds || ds.managed_by_server) return
  const nextPort = defaultPortForDbType(nextType)
  dsPortError.value = ''
  dsPortText.value = nextPort !== null ? String(nextPort) : ''
  updateSelectedDatasource((next) => {
    next.db_type = nextType
    next.port = nextPort
    if (nextType === 'sqlite') {
      next.secret_ref = null
      next.host = ''
      next.username = ''
    } else if (!next.secret_ref) {
      next.secret_ref = defaultDatasourceSecretRef(
        next.key,
        isPersonalMode.value ? 'personal' : 'project',
        workspace.snapshot?.record.project_code ?? null,
      )
    }
  })
}

function handleDsPortInput(raw: string): void {
  dsPortText.value = raw
  const ds = selectedDs.value
  if (!ds || ds.managed_by_server) return
  const trimmed = raw.trim()
  if (!trimmed) {
    dsPortError.value = ''
    updateSelectedDatasource((next) => {
      next.port = null
    })
    return
  }
  if (!/^\d+$/.test(trimmed)) {
    dsPortError.value = t('bank.dsPortInvalid')
    return
  }
  const parsed = Number(trimmed)
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    dsPortError.value = t('bank.dsPortInvalid')
    return
  }
  dsPortError.value = ''
  updateSelectedDatasource((next) => {
    next.port = parsed
  })
}

async function handleAddDatasource(): Promise<void> {
  dsNotice.value = ''
  dsError.value = ''
  const created = createDefaultDataSource(
    'mysql',
    'local',
    datasources.value.map((item) => item.key),
  )
  if (isPersonalMode.value) {
    created.secret_ref = defaultDatasourceSecretRef(created.key, 'personal')
    const saved = await bank.savePersonalDatasource(created)
    if (saved) {
      loadDatasourceIntoEditor(saved)
      dsNotice.value = t('bank.dsSavedMsg', { key: saved.key })
    } else if (bank.personalError) {
      dsError.value = formatHostError(bank.personalError, workbench.locale)
    }
    return
  }
  const inserted = workspace.upsertDatasource(created)
  if (inserted) {
    loadDatasourceIntoEditor(inserted)
  }
}

async function handleSavePersonalDatasource(): Promise<void> {
  const ds = selectedDs.value
  if (!ds || ds.managed_by_server || !isPersonalMode.value) return
  dsNotice.value = ''
  dsError.value = ''
  const trimmedKey = draftDsKey.value.trim()
  if (!isValidEntityKey(trimmedKey)) {
    dsKeyError.value = t('bank.dsKeyInvalid')
    return
  }
  const next = cloneValue(ds)
  next.key = trimmedKey
  if (next.db_type !== 'sqlite' && !next.secret_ref) {
    next.secret_ref = defaultDatasourceSecretRef(trimmedKey, 'personal')
  }
  const saved = await bank.savePersonalDatasource(next)
  if (saved) {
    loadDatasourceIntoEditor(saved)
    await refreshDsSlotPresence(saved)
    dsNotice.value = t('bank.dsSavedMsg', { key: saved.key })
  } else if (bank.personalError) {
    dsError.value = formatHostError(bank.personalError, workbench.locale)
  }
}

async function handleDeleteDatasource(ds: DataSourceSpec): Promise<void> {
  if (ds.managed_by_server) return
  const dependentOps = findDependentOperationsForDatasource(
    isPersonalMode.value ? bank.personalSets : (workspace.activeBank.sets ?? []),
    ds.key,
  )
  const detail =
    dependentOps.length > 0
      ? t('bank.dsCascadeWarnDetail', {
          n: dependentOps.length,
          ops: dependentOps.map((r) => `${r.setSlug}.${r.opKey}`).join(', '),
        })
      : undefined
  const confirmed = await workbench.requestConfirm({
    title: t('bank.dsCascadeWarnTitle'),
    message: t('bank.dsCascadeWarnMsg', { name: ds.name || ds.key, key: ds.key }),
    detail,
    tone: 'danger',
  })
  if (!confirmed) return
  dsNotice.value = ''
  dsError.value = ''
  if (isPersonalMode.value) {
    const deleted = await bank.deletePersonalDatasource(ds.key)
    if (deleted) {
      dsNotice.value = t('bank.dsDeletedMsg', { key: ds.key })
      if (selectedDsKey.value === ds.key) {
        loadDatasourceIntoEditor(datasources.value[0] ?? null)
      }
    } else if (bank.personalError) {
      dsError.value = formatHostError(bank.personalError, workbench.locale)
    }
    return
  }
  const deleted = workspace.deleteDatasource(ds.key)
  if (deleted && selectedDsKey.value === ds.key) {
    loadDatasourceIntoEditor(datasources.value[0] ?? null)
  }
}

function handleFillDefaultDsSecretRef(): void {
  const ds = selectedDs.value
  if (!ds || ds.managed_by_server) return
  const keyForRef = committedDsKey.value || ds.key
  updateSelectedDatasource((next) => {
    next.secret_ref = defaultDatasourceSecretRef(
      keyForRef,
      isPersonalMode.value ? 'personal' : 'project',
      workspace.snapshot?.record.project_code ?? null,
    )
  })
}

async function refreshCandidateScopes(
  candidates: Array<{ scope: string; key: string }>,
): Promise<void> {
  const uniqueScopes = new Set(candidates.map((item) => item.scope))
  await Promise.all(Array.from(uniqueScopes).map((scope) => workspace.refreshSecretKeys(scope)))
}

async function handleSaveDsPassword(): Promise<void> {
  const ds = selectedDs.value
  if (!ds || ds.managed_by_server || dsSecretBusy.value) return
  const rawRef = ds.secret_ref?.trim() ?? ''
  const password = dsSecretPasswordInput.value
  if (!password) return

  dsNotice.value = ''
  dsError.value = ''
  dsSecretFallbackWarn.value = ''
  if (rawRef.startsWith('env://')) {
    dsError.value = t('bank.dsSecretReadonlyRefErr')
    wipeDsSecretBuffer()
    return
  }

  const seq = ++dsSecretOpSeq
  const opWsId = workspace.activeWorkspaceId
  const opDsKey = ds.key
  const slot = buildCurrentDsSlot(opDsKey)
  dsSecretBusy.value = true
  try {
    const storedInOs = await bank.setSecretSlot(slot, password)
    if (
      seq !== dsSecretOpSeq ||
      workspace.activeWorkspaceId !== opWsId ||
      selectedDs.value?.key !== opDsKey
    ) {
      return
    }
    dsSlotSecretExists.value = { ...dsSlotSecretExists.value, [opDsKey]: true }
    if (!storedInOs) {
      dsSecretFallbackWarn.value = t('bank.secretFallbackWarning')
    }
    dsNotice.value = t('bank.dsSecretSavedMsg', {
      scope: `${isPersonalMode.value ? 'personal' : 'project'}/ds/${opDsKey}`,
      key: 'password',
    })
  } catch (err: unknown) {
    dsError.value = formatHostError(err, workbench.locale)
  } finally {
    wipeDsSecretBuffer()
    if (seq === dsSecretOpSeq) {
      dsSecretBusy.value = false
    }
  }
}

async function handleDeleteDsPassword(): Promise<void> {
  const ds = selectedDs.value
  if (!ds || ds.managed_by_server || dsSecretBusy.value) return
  const rawRef = ds.secret_ref?.trim() ?? ''

  dsNotice.value = ''
  dsError.value = ''
  dsSecretFallbackWarn.value = ''
  if (rawRef.startsWith('env://')) {
    dsError.value = t('bank.dsSecretReadonlyRefErr')
    return
  }

  const seq = ++dsSecretOpSeq
  const opWsId = workspace.activeWorkspaceId
  const opDsKey = ds.key
  const slot = buildCurrentDsSlot(opDsKey)
  dsSecretBusy.value = true
  try {
    await bank.deleteSecretSlot(slot)
    if (
      seq !== dsSecretOpSeq ||
      workspace.activeWorkspaceId !== opWsId ||
      selectedDs.value?.key !== opDsKey
    ) {
      return
    }
    dsSlotSecretExists.value = { ...dsSlotSecretExists.value, [opDsKey]: false }
    dsNotice.value = t('bank.dsSecretDeletedMsg', {
      scope: `${isPersonalMode.value ? 'personal' : 'project'}/ds/${opDsKey}`,
      key: 'password',
    })
  } catch (err: unknown) {
    dsError.value = formatHostError(err, workbench.locale)
  } finally {
    if (seq === dsSecretOpSeq) {
      dsSecretBusy.value = false
    }
  }
}

async function handleTestDatasource(): Promise<void> {
  const ds = selectedDs.value
  if (!ds) return
  dsNotice.value = ''
  dsError.value = ''
  if (isPersonalMode.value) {
    await handleSavePersonalDatasource()
    if (dsError.value) return
    await bank.testPersonalDatasource(selectedDs.value?.key ?? ds.key)
    return
  }
  if (!ds.managed_by_server && !commitDsKeyRename()) {
    dsError.value = dsKeyError.value || t('bank.validationPendingKeyError')
    return
  }
  if (!ds.managed_by_server && dsPortError.value) {
    dsError.value = dsPortError.value
    return
  }
  const okToRun = await ensureSavedCleanlyForExecution()
  if (!okToRun) {
    dsError.value =
      bankValidationErrors.value[0] ??
      (workspace.lastError
        ? formatHostError(workspace.lastError, workbench.locale)
        : t('bank.validationPendingKeyError'))
    return
  }
  await bank.testDatasource(selectedDs.value?.key ?? ds.key)
}

// =============================================================================
// Sub-Tab 2: Variable Sets (global + custom, fused SQL / Redis / HTTP ops)
// =============================================================================

const selectedSetSlug = ref<string>('global')
const showNewSetForm = ref(false)
const newSetSlug = ref('')
const newSetName = ref('')
const newSetDesc = ref('')
const newSetError = ref('')

const selectedSet = computed<BankVariableSetSpec | null>(() => {
  if (activeSets.value.length === 0) return null
  return (
    activeSets.value.find((s) => s.slug === selectedSetSlug.value) ??
    activeSets.value[0] ??
    null
  )
})

const isBuiltinSelectedSet = computed<boolean>(
  () => selectedSet.value?.slug === 'global' || Boolean(selectedSet.value?.is_builtin),
)

const selectedSetVariables = computed<BankVariableSpec[]>(
  () => selectedSet.value?.variables ?? [],
)

const selectedSetOperations = computed<BankOperationSpec[]>(
  () => selectedSet.value?.operations ?? [],
)

async function persistSetMutation(nextSet: BankVariableSetSpec, originalSlug?: string): Promise<boolean> {
  if (isPersonalMode.value) {
    const saved = await bank.savePersonalSet(nextSet)
    if (saved) {
      saveNotice.value = t('bank.opSavedSetMsg', { slug: saved.slug })
      selectedSetSlug.value = saved.slug
      return true
    }
    if (bank.personalError) {
      saveActionError.value = formatHostError(bank.personalError, workbench.locale)
    }
    return false
  }
  const updated = workspace.upsertBankSet(nextSet, originalSlug)
  if (!updated) return false
  selectedSetSlug.value = updated.slug
  return true
}

function bankSetTooltip(set: BankVariableSetSpec): RichTooltipPayload {
  return {
    badge: set.slug === 'global' || set.is_builtin ? t('bank.setBuiltinBadge') : 'SET',
    badgeTone: set.slug === 'global' || set.is_builtin ? 'neutral' : 'accent',
    prefix: `vars.${set.slug}.*`,
    title: set.name || set.slug,
    subtitle: set.description?.trim() || undefined,
    subtitleMono: false,
    meta: [
      { label: t('notifications.richTip.vars'), value: String(set.variables.length), mono: true },
      { label: t('notifications.richTip.ops'), value: String(set.operations.length), mono: true },
    ],
  }
}

function bankVarTooltip(v: BankVariableSpec): RichTooltipPayload {
  return {
    badge: v.is_secret ? t('notifications.richTip.secret') : t('notifications.richTip.plain'),
    badgeTone: v.is_secret ? 'warning' : 'neutral',
    prefix: v.key,
    title: v.name || v.key,
    subtitle: v.is_secret ? undefined : (v.value ?? undefined),
    subtitleMono: true,
    meta: v.source ? [{ label: t('notifications.richTip.source'), value: v.source }] : undefined,
  }
}

function bankOpTooltip(op: BankOperationSpec): RichTooltipPayload {
  const badge =
    op.op_type === 'http_call' ? 'HTTP' : op.op_type === 'redis_cmd' ? 'REDIS' : 'SQL'
  const subtitle =
    op.op_type === 'http_call'
      ? `${op.http_config?.method ?? 'GET'} ${op.http_config?.url ?? ''}`.trim()
      : op.op_type === 'redis_cmd'
        ? `${op.redis_command ?? ''} ${(op.redis_args ?? []).join(' ')}`.trim()
        : op.sql_text?.trim() || undefined
  const meta: RichTooltipMetaItem[] = [
    {
      label: t('notifications.richTip.type'),
      value: op.is_write ? t('notifications.richTip.write') : t('notifications.richTip.readOnly'),
      tone: op.is_write ? 'warning' : 'default',
    },
    { label: t('notifications.richTip.timeout'), value: `${op.timeout_ms}ms`, mono: true },
  ]
  if (op.datasource_key) {
    meta.push({ label: t('notifications.richTip.target'), value: op.datasource_key, mono: true })
  }
  return {
    badge,
    badgeTone: op.op_type === 'http_call' ? 'get' : op.op_type === 'redis_cmd' ? 'danger' : 'post',
    prefix: op.key,
    title: op.name || op.key,
    subtitle,
    subtitleMono: true,
    meta,
  }
}

function bankDsTooltip(ds: DataSourceSpec): RichTooltipPayload {
  const endpoint = ds.host
    ? `${ds.host}${ds.port ? `:${ds.port}` : ''}${ds.database_name ? `/${ds.database_name}` : ''}`
    : ds.database_name || undefined
  return {
    badge: ds.db_type.toUpperCase(),
    badgeTone: ds.is_enabled ? 'success' : 'neutral',
    prefix: ds.key,
    title: ds.name || ds.key,
    subtitle: endpoint,
    subtitleMono: true,
    meta: [
      {
        label: t('notifications.richTip.status'),
        value: ds.is_enabled ? t('notifications.richTip.enabled') : t('notifications.richTip.disabled'),
        tone: ds.is_enabled ? 'success' : 'default',
      },
      { label: t('notifications.richTip.scope'), value: scopeLabel(ds.scope) },
    ],
  }
}

function selectVariableSet(slug: string): void {
  if (selectedSetSlug.value === slug) return
  wipeVarSecretBuffer()
  selectedSetSlug.value = slug
  const target = activeSets.value.find((s) => s.slug === slug) ?? null
  loadVariableIntoEditor(target?.variables?.[0] ?? null)
  loadOperationIntoEditor(target?.operations?.[0] ?? null)
}

function openNewSetForm(): void {
  showNewSetForm.value = true
  newSetSlug.value = ''
  newSetName.value = ''
  newSetDesc.value = ''
  newSetError.value = ''
}

async function handleCreateSet(): Promise<void> {
  const slug = newSetSlug.value.trim()
  const errKind = validateBankSetSlug(slug)
  if (errKind === 'invalid') {
    newSetError.value = t('bank.setSlugInvalidErr')
    return
  }
  if (errKind === 'reserved') {
    newSetError.value = t('bank.setSlugReservedErr', { slug })
    return
  }
  if (activeSets.value.some((s) => s.slug === slug)) {
    newSetError.value = t('bank.setSlugDuplicateErr', { slug })
    return
  }
  const created: BankVariableSetSpec = {
    slug,
    name: newSetName.value.trim() || slug,
    description: newSetDesc.value.trim(),
    is_builtin: false,
    variables: [],
    operations: [],
  }
  const ok = await persistSetMutation(created)
  if (ok) {
    showNewSetForm.value = false
    selectedSetSlug.value = slug
    loadVariableIntoEditor(null)
    loadOperationIntoEditor(null)
  }
}

async function handleUpdateSelectedSetMeta(field: 'name' | 'description', value: string): Promise<void> {
  const current = selectedSet.value
  if (!current || isBuiltinSelectedSet.value) return
  const next = cloneValue(current)
  next[field] = value
  await persistSetMutation(next, current.slug)
}

async function handleDeleteSelectedSet(): Promise<void> {
  const current = selectedSet.value
  if (!current || isBuiltinSelectedSet.value) return
  const confirmed = await workbench.requestConfirm({
    title: t('bank.setConfirmDeleteTitle'),
    message: t('bank.setConfirmDeleteMsg', {
      name: current.name || current.slug,
      slug: current.slug,
      vars: current.variables.length,
      ops: current.operations.length,
    }),
    tone: 'danger',
  })
  if (!confirmed) return
  if (isPersonalMode.value) {
    const ok = await bank.deletePersonalSet(current.slug)
    if (ok) {
      saveNotice.value = t('bank.opDeletedSetMsg', { slug: current.slug })
      selectedSetSlug.value = activeSets.value[0]?.slug ?? 'global'
    } else if (bank.personalError) {
      saveActionError.value = formatHostError(bank.personalError, workbench.locale)
    }
    return
  }
  const ok = workspace.deleteBankSet(current.slug)
  if (ok) {
    selectedSetSlug.value = activeSets.value[0]?.slug ?? 'global'
  }
}

// =============================================================================
// Variable CRUD (with duplicate overwrite confirm & secret preservation)
// =============================================================================

const selectedVarKey = ref<string | null>(null)
const draftVarKey = ref('')
const draftVarName = ref('')
const draftVarDesc = ref('')
const draftVarValue = ref('')
const draftVarSource = ref('manual')
const draftVarIsSecret = ref(false)
const varSecretInput = ref('')
const varSecretBusy = ref(false)
const varNotice = ref('')
const varError = ref('')
const varSecretFallbackWarn = ref('')
const varSlotSecretExists = ref<Record<string, boolean>>({})
const batchVarModalOpen = ref(false)

const draftVarSymbolError = computed<string>(() => {
  const trimmed = draftVarName.value.trim()
  if (!trimmed) return ''
  return isValidBankVarSymbol(trimmed) ? '' : t('bank.varSymbolInvalid')
})

const selectedVariable = computed<BankVariableSpec | null>(() => {
  const list = selectedSetVariables.value
  if (list.length === 0) return null
  if (selectedVarKey.value) {
    const found = list.find((v) => v.key === selectedVarKey.value)
    if (found) return found
  }
  return list[0] ?? null
})

const activeVarSecretScope = computed<string>(() =>
  bankSetSecretScope(selectedSet.value?.slug ?? 'global'),
)

function buildCurrentVarSlot(varKey: string) {
  return buildBankSetSecretSlot({
    domain: isPersonalMode.value ? 'personal' : 'project',
    projectCode: isPersonalMode.value ? null : workspace.snapshot?.record.project_code ?? null,
    setSlug: selectedSet.value?.slug ?? 'global',
    varKey,
  })
}

const isSelectedVarSecretStored = computed<boolean>(() => {
  const key = selectedVariable.value?.key.trim()
  if (!key) return false
  return Boolean(varSlotSecretExists.value[key]) ||
    (workspace.secretKeyCache[activeVarSecretScope.value] ?? []).includes(key)
})

async function refreshVarSlotPresence(varKey: string | null): Promise<void> {
  const clean = varKey?.trim()
  if (!clean) return
  try {
    const exists = await bank.hasSecretSlot(buildCurrentVarSlot(clean))
    varSlotSecretExists.value = { ...varSlotSecretExists.value, [clean]: exists }
  } catch {
    varSlotSecretExists.value = { ...varSlotSecretExists.value, [clean]: false }
  }
}

function wipeVarSecretBuffer(): void {
  varSecretInput.value = ''
}

function loadVariableIntoEditor(v: BankVariableSpec | null): void {
  wipeVarSecretBuffer()
  varNotice.value = ''
  varError.value = ''
  varSecretFallbackWarn.value = ''
  if (!v) {
    selectedVarKey.value = null
    draftVarKey.value = ''
    draftVarName.value = ''
    draftVarDesc.value = ''
    draftVarValue.value = ''
    draftVarSource.value = 'manual'
    draftVarIsSecret.value = false
    return
  }
  selectedVarKey.value = v.key
  draftVarKey.value = v.key
  draftVarName.value = v.name
  draftVarDesc.value = v.description ?? ''
  draftVarValue.value = v.is_secret ? '' : (v.value ?? '')
  draftVarSource.value = v.source || 'manual'
  draftVarIsSecret.value = Boolean(v.is_secret)
  if (v.is_secret) {
    void refreshVarSlotPresence(v.key)
  }
}

function selectVariable(key: string): void {
  const target = selectedSetVariables.value.find((v) => v.key === key) ?? null
  loadVariableIntoEditor(target)
}

function handleStartNewVariable(): void {
  const currentSet = selectedSet.value
  if (!currentSet) return
  const fresh = createDefaultBankVariable(currentSet.variables.map((v) => v.key))
  selectedVarKey.value = null
  draftVarKey.value = fresh.key
  draftVarName.value = fresh.name
  draftVarValue.value = ''
  draftVarSource.value = 'manual'
  draftVarIsSecret.value = false
  wipeVarSecretBuffer()
  varNotice.value = ''
  varError.value = ''
}

async function handleSaveVariable(): Promise<void> {
  const currentSet = selectedSet.value
  if (!currentSet) return
  varNotice.value = ''
  varError.value = ''
  const cleanKey = draftVarKey.value.trim()
  if (!isValidEntityKey(cleanKey)) {
    varError.value = t('bank.varKeyInvalid')
    wipeVarSecretBuffer()
    return
  }
  const cleanSymbol = draftVarName.value.trim()
  if (cleanSymbol && !isValidBankVarSymbol(cleanSymbol)) {
    varError.value = t('bank.varSymbolInvalid')
    wipeVarSecretBuffer()
    return
  }

  const existingByKey = currentSet.variables.find((v) => v.key === cleanKey) ?? null
  const isRenamingIntoExisting =
    Boolean(existingByKey) && selectedVarKey.value !== cleanKey

  if (isRenamingIntoExisting && existingByKey) {
    const confirmed = await workbench.requestConfirm({
      title: t('bank.varOverwriteTitle'),
      message: t('bank.varOverwriteMsg', { key: cleanKey, set: currentSet.slug }),
      detail: existingByKey.is_secret ? t('bank.varOverwriteSecretNote') : undefined,
      tone: 'warning',
    })
    if (!confirmed) {
      wipeVarSecretBuffer()
      return
    }
  }

  // Strictly normalize secrets: never write value: "" for an existing or newly flagged secret.
  const normalized: BankVariableSpec = {
    ...normalizeBankVariableForSave(existingByKey, {
      key: cleanKey,
      name: draftVarName.value.trim() || cleanKey,
      value: draftVarIsSecret.value ? null : draftVarValue.value,
      is_secret: draftVarIsSecret.value,
      source: draftVarSource.value.trim() || 'manual',
    }),
    description: draftVarDesc.value.trim() || null,
  }

  const secretToWrite = draftVarIsSecret.value
    ? resolveSecretInputForUpdate(varSecretInput.value)
    : null

  const nextSet = cloneValue(currentSet)
  const replaceKey = isRenamingIntoExisting ? cleanKey : selectedVarKey.value
  const existingIdx = replaceKey
    ? nextSet.variables.findIndex((v) => v.key === replaceKey)
    : -1
  if (existingIdx >= 0) {
    nextSet.variables.splice(existingIdx, 1, normalized)
    if (isRenamingIntoExisting && selectedVarKey.value && selectedVarKey.value !== cleanKey) {
      nextSet.variables = nextSet.variables.filter(
        (v, idx) => idx === existingIdx || v.key !== selectedVarKey.value,
      )
    }
  } else {
    nextSet.variables.push(normalized)
  }

  varSecretBusy.value = true
  try {
    const ok = await persistSetMutation(nextSet, currentSet.slug)
    if (!ok) return
    if (secretToWrite !== null) {
      varSecretFallbackWarn.value = ''
      const storedInOs = await bank.setSecretSlot(buildCurrentVarSlot(cleanKey), secretToWrite)
      varSlotSecretExists.value = { ...varSlotSecretExists.value, [cleanKey]: true }
      if (!storedInOs) {
        varSecretFallbackWarn.value = t('bank.secretFallbackWarning')
      }
      varNotice.value = t('bank.varSecretSavedMsg', { key: cleanKey })
    }
    selectedVarKey.value = cleanKey
    draftVarKey.value = cleanKey
    draftVarName.value = normalized.name
    draftVarIsSecret.value = normalized.is_secret
    draftVarValue.value = normalized.is_secret ? '' : (normalized.value ?? '')
  } finally {
    wipeVarSecretBuffer()
    varSecretBusy.value = false
  }
}

async function handleDeleteVariable(v: BankVariableSpec): Promise<void> {
  const currentSet = selectedSet.value
  if (!currentSet) return
  const confirmed = await workbench.requestConfirm({
    title: t('bank.deleteVariableBtn'),
    message: t('bank.confirmDeleteVariable', { name: v.name || v.key, key: v.key }),
    tone: 'danger',
  })
  if (!confirmed) return
  const nextSet = cloneValue(currentSet)
  nextSet.variables = nextSet.variables.filter((item) => item.key !== v.key)
  const ok = await persistSetMutation(nextSet, currentSet.slug)
  if (ok && selectedVarKey.value === v.key) {
    loadVariableIntoEditor(selectedSet.value?.variables?.[0] ?? null)
  }
}

async function handleDeleteVarSecret(): Promise<void> {
  const key = selectedVariable.value?.key.trim()
  if (!key || varSecretBusy.value) return
  varSecretBusy.value = true
  varNotice.value = ''
  varError.value = ''
  varSecretFallbackWarn.value = ''
  try {
    await bank.deleteSecretSlot(buildCurrentVarSlot(key))
    varSlotSecretExists.value = { ...varSlotSecretExists.value, [key]: false }
    varNotice.value = t('bank.varSecretDeletedMsg', { key })
  } catch (err: unknown) {
    varError.value = formatHostError(err, workbench.locale)
  } finally {
    varSecretBusy.value = false
  }
}

async function handleBatchAddVariables(items: BankVariableSpec[]): Promise<void> {
  const currentSet = selectedSet.value
  if (!currentSet || items.length === 0) return
  const nextSet = cloneValue(currentSet)
  for (const item of items) {
    nextSet.variables.push(normalizeBankVariableForSave(null, item))
  }
  const ok = await persistSetMutation(nextSet, currentSet.slug)
  if (ok) {
    saveNotice.value = t('bank.batchVarAddedMsg', { n: items.length })
    loadVariableIntoEditor(items[items.length - 1] ?? null)
  }
}

// =============================================================================
// Fused Operations (SQL / Redis / HTTP)
// =============================================================================

const selectedOpKey = ref<string | null>(null)
const opHttpHeadersText = ref('{}')
const opHttpHeadersError = ref('')
const opTimeoutText = ref('3000')
const opMaxRowsText = ref('100')
const opVarsError = ref('')
const opRunPreError = ref('')

const selectedOp = computed<BankOperationSpec | null>(() => {
  const list = selectedSetOperations.value
  if (list.length === 0) return null
  if (selectedOpKey.value) {
    const found = list.find((o) => o.key === selectedOpKey.value)
    if (found) return found
  }
  return list[0] ?? null
})

const opDatasourceOptions = computed<SmSelectOption[]>(() => {
  const opts: SmSelectOption[] = []
  if (datasources.value.length === 0) {
    opts.push({ value: '', label: t('bank.opNoDatasourcesHint') })
  }
  for (const ds of datasources.value) {
    opts.push({
      value: ds.key,
      label: `${ds.name || ds.key} (${ds.key} · ${ds.db_type})`,
    })
  }
  return opts
})

const selectedOpExecKey = computed<string>(() => {
  const set = selectedSet.value
  const op = selectedOp.value
  if (!set || !op) return ''
  return isPersonalMode.value ? `${set.slug}:${op.key}` : op.key
})

const selectedOpResult = computed(() =>
  selectedOpExecKey.value ? (bank.execResultByKey[selectedOpExecKey.value] ?? null) : null,
)

const selectedOpExecError = computed(() =>
  selectedOpExecKey.value ? (bank.execErrorByKey[selectedOpExecKey.value] ?? null) : null,
)

const isRunningSelectedOp = computed<boolean>(() =>
  selectedOpExecKey.value ? Boolean(bank.executingByKey[selectedOpExecKey.value]) : false,
)

const selectedOpVarsDraft = computed<string>(() => {
  const op = selectedOp.value
  if (!op) return '{}'
  return bank.opVarsDraftByKey[op.key] ?? '{}'
})

function loadOperationIntoEditor(op: BankOperationSpec | null): void {
  opHttpHeadersError.value = ''
  opVarsError.value = ''
  opRunPreError.value = ''
  if (!op) {
    selectedOpKey.value = null
    opHttpHeadersText.value = '{}'
    opTimeoutText.value = '3000'
    opMaxRowsText.value = '100'
    return
  }
  selectedOpKey.value = op.key
  opTimeoutText.value = String(op.timeout_ms ?? 3000)
  opMaxRowsText.value =
    op.max_rows !== null && op.max_rows !== undefined ? String(op.max_rows) : ''
  opHttpHeadersText.value = JSON.stringify(op.http_config?.headers ?? {}, null, 2)
}

function selectOperation(key: string): void {
  const target = selectedSetOperations.value.find((o) => o.key === key) ?? null
  loadOperationIntoEditor(target)
}

async function updateSelectedOperation(mutator: (draft: BankOperationSpec) => void): Promise<void> {
  const set = selectedSet.value
  const op = selectedOp.value
  if (!set || !op) return
  const nextSet = cloneValue(set)
  const idx = nextSet.operations.findIndex((o) => o.key === op.key)
  if (idx < 0) return
  const nextOp = cloneValue(nextSet.operations[idx])
  mutator(nextOp)
  nextSet.operations.splice(idx, 1, nextOp)
  const ok = await persistSetMutation(nextSet, set.slug)
  if (ok) {
    selectedOpKey.value = nextOp.key
  }
}

async function handleAddOperation(opType: BankOperationType): Promise<void> {
  const set = selectedSet.value
  if (!set) return
  const defaultDsKey =
    opType === 'redis_cmd'
      ? (datasources.value.find((ds) => ds.db_type === 'redis')?.key ??
        datasources.value[0]?.key ??
        '')
      : opType === 'db_query'
        ? (datasources.value.find((ds) => ds.db_type !== 'redis')?.key ??
          datasources.value[0]?.key ??
          '')
        : ''
  const created = createDefaultBankOperation(
    opType,
    defaultDsKey,
    set.operations.map((o) => o.key),
  )
  const nextSet = cloneValue(set)
  nextSet.operations.push(created)
  const ok = await persistSetMutation(nextSet, set.slug)
  if (ok) {
    loadOperationIntoEditor(created)
  }
}

async function handleDeleteOperation(op: BankOperationSpec): Promise<void> {
  const set = selectedSet.value
  if (!set) return
  const confirmed = await workbench.requestConfirm({
    title: t('bank.deleteOpBtn'),
    message: t('bank.confirmDeleteOp', { name: op.name || op.key, key: op.key }),
    tone: 'danger',
  })
  if (!confirmed) return
  const nextSet = cloneValue(set)
  nextSet.operations = nextSet.operations.filter((o) => o.key !== op.key)
  const ok = await persistSetMutation(nextSet, set.slug)
  if (ok && selectedOpKey.value === op.key) {
    loadOperationIntoEditor(selectedSet.value?.operations?.[0] ?? null)
  }
}

async function handleOpTypeChange(nextType: BankOperationType): Promise<void> {
  await updateSelectedOperation((next) => {
    next.op_type = nextType
    if (nextType === 'db_query') {
      next.sql_text = next.sql_text ?? 'SELECT 1 AS ok'
      next.max_rows = next.max_rows ?? 100
      next.http_config = null
    } else if (nextType === 'redis_cmd') {
      next.redis_command = next.redis_command ?? 'GET'
      next.redis_args = next.redis_args ?? ['sample:key']
      next.http_config = null
    } else {
      next.datasource_key = ''
      next.http_config = next.http_config ?? {
        method: 'GET',
        url: 'http://127.0.0.1:9000/api/health',
        headers: {},
        body: null,
        timeout_ms: 5000,
        follow_redirects: true,
      }
      opHttpHeadersText.value = JSON.stringify(next.http_config.headers ?? {}, null, 2)
    }
  })
}

async function handleHttpHeadersBlur(): Promise<void> {
  const raw = opHttpHeadersText.value.trim()
  if (!raw) {
    opHttpHeadersError.value = ''
    await updateSelectedOperation((next) => {
      if (next.http_config) next.http_config.headers = {}
    })
    return
  }
  try {
    const parsed: unknown = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      opHttpHeadersError.value = t('bank.opHttpHeadersInvalidErr')
      return
    }
    const map: Record<string, string> = {}
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      map[k] = String(v ?? '')
    }
    opHttpHeadersError.value = ''
    await updateSelectedOperation((next) => {
      if (next.http_config) next.http_config.headers = map
    })
  } catch {
    opHttpHeadersError.value = t('bank.opHttpHeadersInvalidErr')
  }
}

async function handleAddCaptureRule(): Promise<void> {
  await updateSelectedOperation((next) => {
    const rule: CaptureRuleSpec = {
      var: '',
      path: '$.rows[0].id',
      regex: null,
      target_set_slug: null,
    }
    next.capture_rules = [...next.capture_rules, rule]
  })
}

async function handleUpdateCaptureRule(
  idx: number,
  field: 'var' | 'path' | 'regex' | 'target_set_slug',
  value: string,
): Promise<void> {
  await updateSelectedOperation((next) => {
    next.capture_rules = next.capture_rules.map((r, i) => {
      if (i !== idx) return r
      if (field === 'regex' || field === 'target_set_slug') {
        return { ...r, [field]: value.trim() || null }
      }
      return { ...r, [field]: value }
    })
  })
}

async function handleRemoveCaptureRule(idx: number): Promise<void> {
  await updateSelectedOperation((next) => {
    next.capture_rules = next.capture_rules.filter((_, i) => i !== idx)
  })
}

async function handleMoveRedisArg(idx: number, delta: -1 | 1): Promise<void> {
  await updateSelectedOperation((next) => {
    const args = [...(next.redis_args ?? [])]
    const target = idx + delta
    if (target < 0 || target >= args.length) return
    const [moved] = args.splice(idx, 1)
    args.splice(target, 0, moved)
    next.redis_args = args
  })
}

function parseRuntimeVarsJson(
  raw: string,
): { ok: true; vars: Record<string, JsonValue> } | { ok: false; error: string } {
  const trimmed = raw.trim()
  if (!trimmed) return { ok: true, vars: {} }
  try {
    const parsed: unknown = JSON.parse(trimmed)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, error: t('bank.opRuntimeVarsInvalid') }
    }
    return { ok: true, vars: parsed as Record<string, JsonValue> }
  } catch {
    return { ok: false, error: t('bank.opRuntimeVarsInvalid') }
  }
}

async function handleRunOperation(): Promise<void> {
  const set = selectedSet.value
  const op = selectedOp.value
  if (!set || !op) return
  opRunPreError.value = ''
  const parsedVars = parseRuntimeVarsJson(selectedOpVarsDraft.value)
  if (!parsedVars.ok) {
    opVarsError.value = parsedVars.error
    return
  }
  opVarsError.value = ''

  if (isPersonalMode.value) {
    await bank.runPersonalOperation(
      set.slug,
      op.key,
      storage.activePersonalEnvSlug,
      parsedVars.vars,
    )
    return
  }

  const okToRun = await ensureSavedCleanlyForExecution()
  if (!okToRun) {
    opRunPreError.value =
      bankValidationErrors.value[0] ??
      (workspace.lastError
        ? formatHostError(workspace.lastError, workbench.locale)
        : t('bank.opRunNeedSaveHint'))
    return
  }
  await bank.executeOperation(op.key, parsedVars.vars)
}

// =============================================================================
// Validation & Save Gate
// =============================================================================

const bankValidationErrors = computed<string[]>(() => {
  if (isPersonalMode.value) return []
  const errors: string[] = []
  const seenDsKeys = new Set<string>()
  for (const ds of datasources.value) {
    const clean = ds.key.trim()
    if (!isValidEntityKey(clean)) {
      errors.push(
        t('bank.validationInvalidKey', {
          kind: t('bank.kindDatasource'),
          name: ds.name || ds.key || '(empty)',
        }),
      )
    } else if (seenDsKeys.has(clean)) {
      errors.push(
        t('bank.validationDuplicateKey', {
          kind: t('bank.kindDatasource'),
          key: clean,
        }),
      )
    } else {
      seenDsKeys.add(clean)
    }
    if (
      ds.db_type !== 'sqlite' &&
      ds.port !== null &&
      ds.port !== undefined &&
      (!Number.isInteger(ds.port) || ds.port < 1 || ds.port > 65535)
    ) {
      errors.push(t('bank.validationInvalidPort', { key: clean || ds.name }))
    }
  }
  if (dsKeyError.value || dsPortError.value || opHttpHeadersError.value) {
    errors.push(t('bank.validationPendingKeyError'))
  }
  return errors
})

const hasValidationErrors = computed<boolean>(() => bankValidationErrors.value.length > 0)

function commitPendingActiveEdits(): boolean {
  if (!isPersonalMode.value && !commitDsKeyRename()) return false
  if (dsPortError.value || opHttpHeadersError.value) return false
  return !hasValidationErrors.value
}

async function ensureSavedCleanlyForExecution(): Promise<boolean> {
  if (!commitPendingActiveEdits()) return false
  if (!workspace.isDirty) return true
  return Boolean(await workspace.saveWorkspace())
}

async function handleSaveWorkspace(): Promise<void> {
  saveNotice.value = ''
  saveActionError.value = ''
  if (!commitPendingActiveEdits()) {
    saveActionError.value =
      bankValidationErrors.value[0] ?? t('bank.validationPendingKeyError')
    return
  }
  const saved = await workspace.saveWorkspace()
  if (saved) {
    saveNotice.value = t('bank.saveSuccessMsg')
  } else if (workspace.lastError) {
    saveActionError.value = formatHostError(workspace.lastError, workbench.locale)
  }
}

function formatCellValue(val: JsonValue | undefined): string {
  if (val === undefined) return ''
  if (val === null) return 'NULL'
  if (typeof val === 'string') return val
  if (typeof val === 'number' || typeof val === 'boolean') return String(val)
  try {
    return JSON.stringify(val)
  } catch {
    return String(val)
  }
}

function formatJsonPretty(val: JsonValue | undefined): string {
  if (val === undefined) return ''
  if (typeof val === 'string') return val
  try {
    return JSON.stringify(val, null, 2)
  } catch {
    return String(val)
  }
}

function dbPillClass(dbType: DataSourceType): string {
  return `sm-bank-db-pill--${dbType}`
}

function scopeLabel(scope: EnvironmentScope): string {
  return scope === 'server' ? t('workbench.envScopeServer') : t('workbench.envScopeLocal')
}

function clearAllSecretBuffers(): void {
  wipeDsSecretBuffer()
  wipeVarSecretBuffer()
}

function reconcileSelections(): void {
  const dsTarget =
    datasources.value.find((item) => item.key === selectedDsKey.value) ??
    datasources.value[0] ??
    null
  loadDatasourceIntoEditor(dsTarget)

  const setTarget =
    activeSets.value.find((s) => s.slug === selectedSetSlug.value) ??
    activeSets.value[0] ??
    null
  selectedSetSlug.value = setTarget?.slug ?? 'global'
  loadVariableIntoEditor(setTarget?.variables?.[0] ?? null)
  loadOperationIntoEditor(setTarget?.operations?.[0] ?? null)
}

async function handleSwitchBankMode(mode: 'workspace' | 'personal'): Promise<void> {
  clearAllSecretBuffers()
  saveNotice.value = ''
  saveActionError.value = ''
  bank.setBankMode(mode)
  if (mode === 'personal') {
    await Promise.all([bank.refreshPersonalSets(), bank.refreshPersonalDatasources()])
  }
  reconcileSelections()
}

watch(
  [() => workspace.activeWorkspaceId, () => workspace.snapshotRevision],
  ([nextWsId], prevTuple) => {
    if (prevTuple && nextWsId !== prevTuple[0]) {
      bank.resetForWorkspace()
    }
    if (!nextWsId && bank.bankMode === 'workspace') {
      bank.setBankMode('personal')
      void bank.refreshPersonalSets()
      void bank.refreshPersonalDatasources()
    }
    clearAllSecretBuffers()
    saveNotice.value = ''
    saveActionError.value = ''
    reconcileSelections()
    void workspace.refreshSecretKeys(activeVarSecretScope.value)
  },
  { immediate: true },
)

watch(activeVarSecretScope, (scope) => {
  void workspace.refreshSecretKeys(scope)
})

watch(
  () => workbench.activeModule,
  (mod) => {
    if (mod === 'bank') {
      if (isPersonalMode.value) {
        void bank.refreshPersonalSets()
        void bank.refreshPersonalDatasources()
      }
      void workspace.refreshSecretKeys(activeVarSecretScope.value)
    } else {
      clearAllSecretBuffers()
    }
  },
)

watch(dsNotice, (msg) => {
  if (msg) notifications.notify({ level: 'success', source: 'bank', title: msg })
})
watch(dsError, (msg) => {
  if (msg) notifications.notify({ level: 'error', source: 'bank', title: msg })
})
watch(varNotice, (msg) => {
  if (msg) notifications.notify({ level: 'success', source: 'bank', title: msg })
})
watch(varError, (msg) => {
  if (msg) notifications.notify({ level: 'error', source: 'bank', title: msg })
})
watch(selectedDsTestError, (err) => {
  if (err) {
    notifications.notify({
      level: 'error',
      source: 'bank',
      title: formatHostError(err, workbench.locale),
    })
  }
})
watch(selectedOpExecError, (err) => {
  if (err) {
    notifications.notify({
      level: 'error',
      source: 'bank',
      title: formatHostError(err, workbench.locale),
    })
  }
})

onBeforeUnmount(() => {
  clearAllSecretBuffers()
})
</script>

<template>
  <section class="sm-bank-pane" data-testid="bank-workbench-pane">
    <header class="sm-bank-header">
      <div class="bank-header-top">
        <div class="bank-title-block">
          <h2 class="bank-title">
            <Database :size="16" class="bank-accent-icon" />
            <span>{{ t('bank.title') }}</span>
          </h2>
          <p class="bank-subtitle">{{ t('bank.subtitle') }}</p>
        </div>

        <div class="bank-header-actions">
          <div class="bank-mode-switch" role="tablist">
            <button
              type="button"
              role="tab"
              class="mode-btn"
              :class="{ 'is-active': !isPersonalMode }"
              :disabled="!workspace.activeWorkspaceId"
              data-testid="bank-mode-workspace"
              @click="handleSwitchBankMode('workspace')"
            >
              {{ t('bank.modeWorkspace') }}
            </button>
            <button
              type="button"
              role="tab"
              class="mode-btn"
              :class="{ 'is-active': isPersonalMode }"
              data-testid="bank-mode-personal"
              @click="handleSwitchBankMode('personal')"
            >
              {{ t('bank.modePersonal') }}
            </button>
          </div>

          <template v-if="!isPersonalMode && workspace.activeWorkspaceId">
            <span
              class="sm-pill-badge"
              :class="workspace.isDirty ? 'sm-pill-badge--warning' : 'sm-pill-badge--success'"
            >
              {{ workspace.isDirty ? t('envManager.dirtyIndicator') : t('envManager.cleanIndicator') }}
            </span>
            <button
              type="button"
              class="sm-btn sm-btn--primary"
              :disabled="workspace.saving || hasValidationErrors"
              data-testid="bank-save-workspace-btn"
              @click="handleSaveWorkspace"
            >
              <Save :size="13" />
              <span>{{ workspace.saving ? t('bank.savingBtn') : t('bank.saveWorkspaceBtn') }}</span>
            </button>
          </template>
          <button
            v-else
            type="button"
            class="sm-btn sm-btn--sm"
            :disabled="bank.personalLoading"
            @click="bank.refreshPersonalSets()"
          >
            <RefreshCw :size="12" />
            <span>{{ t('workbench.refreshList') }}</span>
          </button>
        </div>
      </div>

      <div v-if="isPersonalMode" class="sm-alert sm-alert--info" data-testid="bank-personal-note">
        <ShieldAlert :size="14" class="banner-icon" />
        <span>{{ t('bank.personalDatasourceNote') }}</span>
      </div>

      <PersonalParseErrorsBanner
        v-if="isPersonalMode"
        :errors="bank.personalBankParseErrors"
        :locale="workbench.locale"
      />

      <div
        v-if="hasValidationErrors"
        class="sm-alert sm-alert--danger"
        role="alert"
        data-testid="bank-validation-banner"
      >
        <AlertTriangle :size="15" class="banner-icon" />
        <div class="banner-copy">
          <strong>{{ t('bank.validationBannerTitle') }}</strong>
          <ul class="validation-list">
            <li v-for="(err, idx) in bankValidationErrors" :key="idx">{{ err }}</li>
          </ul>
        </div>
      </div>

      <div class="sm-subtabs sm-bank-subtabs" role="tablist">
        <button
          type="button"
          role="tab"
          class="sm-subtab"
          :class="{ 'is-active': activeSubTab === 'sets' }"
          :aria-selected="activeSubTab === 'sets'"
          data-testid="bank-tab-sets"
          @click="activeSubTab = 'sets'"
        >
          <Layers :size="13" />
          <span>{{ t('bank.tabSets') }}</span>
          <span class="sm-subtab-count">{{ activeSets.length }}</span>
          <span class="sm-subtab-count">{{ totalVarsCount }}/{{ totalOpsCount }}</span>
        </button>

        <button
          type="button"
          role="tab"
          class="sm-subtab"
          :class="{ 'is-active': activeSubTab === 'datasources' }"
          :aria-selected="activeSubTab === 'datasources'"
          data-testid="bank-tab-datasources"
          @click="activeSubTab = 'datasources'"
        >
          <Database :size="13" />
          <span>{{ t('bank.tabDatasources') }}</span>
          <span class="sm-subtab-count">{{ datasources.length }}</span>
        </button>
      </div>
    </header>

    <!-- No workspace prompt when explicitly in workspace mode -->
    <div v-if="!isPersonalMode && !workspace.activeWorkspaceId" class="bank-empty-wrap">
      <div class="sm-empty-state bank-empty-card">
        <Database :size="26" class="bank-accent-icon" />
        <h2 class="bank-empty-title">{{ t('bank.noWorkspaceTitle') }}</h2>
        <p class="bank-empty-desc">{{ t('bank.noWorkspaceDesc') }}</p>
        <button
          type="button"
          class="sm-btn sm-btn--primary"
          @click="workbench.setActiveModule('api_caller')"
        >
          <ArrowLeft :size="14" />
          <span>{{ t('bank.backToCollections') }}</span>
        </button>
      </div>
    </div>

    <!-- ===================================================================== -->
    <!-- Sub-Tab 1: Variable Sets + Fused Operations                           -->
    <!-- ===================================================================== -->
    <div
      v-else-if="activeSubTab === 'sets'"
      class="sm-bank-split"
      data-testid="bank-sets-panel"
    >
      <aside class="sm-bank-sidebar">
        <div class="sm-bank-sidebar-toolbar">
          <button
            type="button"
            class="sm-btn sm-btn--sm sm-btn--primary"
            data-testid="bank-new-set-btn"
            @click="openNewSetForm"
          >
            <Plus :size="12" />
            <span>{{ t('bank.newSetBtn') }}</span>
          </button>
        </div>

        <form v-if="showNewSetForm" class="new-set-form" @submit.prevent="handleCreateSet">
          <div class="sm-field">
            <label class="sm-field-label" for="sm-new-set-slug">{{ t('bank.setSlugLabel') }}</label>
            <input
              id="sm-new-set-slug"
              v-model="newSetSlug"
              type="text"
              class="sm-input sm-mono"
              :placeholder="t('bank.setSlugPlaceholder')"
              data-testid="bank-new-set-slug-input"
            />
          </div>
          <div class="sm-field">
            <label class="sm-field-label" for="sm-new-set-name">{{ t('bank.setNameLabel') }}</label>
            <input
              id="sm-new-set-name"
              v-model="newSetName"
              type="text"
              class="sm-input"
              :placeholder="t('bank.setNamePlaceholder')"
            />
          </div>
          <p class="field-hint-text">{{ t('bank.setSlugHint') }}</p>
          <p v-if="newSetError" class="field-error-text" data-testid="bank-new-set-error">
            {{ newSetError }}
          </p>
          <div class="inline-control-row">
            <button type="submit" class="sm-btn sm-btn--primary sm-btn--sm" data-testid="bank-create-set-confirm">
              {{ t('bank.setCreateConfirmBtn') }}
            </button>
            <button type="button" class="sm-btn sm-btn--sm" @click="showNewSetForm = false">
              {{ t('modals.cancel') }}
            </button>
          </div>
        </form>

        <div class="sm-bank-list sm-scroll">
          <button
            v-for="set in activeSets"
            :key="set.slug"
            v-rich-tooltip="bankSetTooltip(set)"
            type="button"
            class="sm-bank-list-item"
            :class="{ 'is-selected': selectedSet?.slug === set.slug }"
            :data-testid="`bank-set-item-${set.slug}`"
            @click="selectVariableSet(set.slug)"
          >
            <div class="item-top-row">
              <Layers :size="12" />
              <span class="item-title truncate">{{ set.name || set.slug }}</span>
              <span v-if="set.slug === 'global' || set.is_builtin" class="sm-bank-lock-badge">
                <Lock :size="9" />
                <span>{{ t('bank.setBuiltinBadge') }}</span>
              </span>
            </div>
            <div class="item-meta-row">
              <span class="item-key sm-mono truncate">vars.{{ set.slug }}.*</span>
              <span class="sm-subtab-count">{{ set.variables.length }}v · {{ set.operations.length }}o</span>
            </div>
          </button>
        </div>
      </aside>

      <div class="sm-bank-detail sm-scroll">
        <div v-if="!selectedSet" class="sm-empty-state bank-detail-empty">
          <Layers :size="24" class="bank-accent-icon" />
          <span>{{ t('bank.setEmptyHint') }}</span>
        </div>

        <template v-else>
          <!-- Set Header Card -->
          <div class="sm-section-card">
            <div class="sm-section-header">
              <div class="detail-title-group">
                <h3 class="sm-section-title">{{ selectedSet.name || selectedSet.slug }}</h3>
                <code class="sm-pill-badge sm-mono">vars.{{ selectedSet.slug }}.*</code>
                <span v-if="isBuiltinSelectedSet" class="sm-bank-lock-badge">
                  <Lock :size="10" />
                  <span>{{ t('bank.setBuiltinBadge') }}</span>
                </span>
              </div>
              <button
                v-if="!isBuiltinSelectedSet"
                type="button"
                class="sm-btn sm-btn--danger sm-btn--sm"
                data-testid="bank-delete-set-btn"
                @click="handleDeleteSelectedSet"
              >
                <Trash2 :size="12" />
                <span>{{ t('bank.setDeleteBtn') }}</span>
              </button>
            </div>

            <div class="sm-field-grid">
              <div class="sm-field">
                <label class="sm-field-label">{{ t('bank.setNameLabel') }}</label>
                <input
                  type="text"
                  class="sm-input"
                  :value="selectedSet.name"
                  :disabled="isBuiltinSelectedSet"
                  @change="handleUpdateSelectedSetMeta('name', ($event.target as HTMLInputElement).value)"
                />
              </div>
              <div class="sm-field">
                <label class="sm-field-label">{{ t('bank.setDescLabel') }}</label>
                <input
                  type="text"
                  class="sm-input"
                  :value="selectedSet.description"
                  :disabled="isBuiltinSelectedSet"
                  @change="handleUpdateSelectedSetMeta('description', ($event.target as HTMLInputElement).value)"
                />
              </div>
            </div>
          </div>

          <!-- Variables Section -->
          <div class="sm-section-card">
            <div class="sm-section-header">
              <h3 class="sm-section-title">
                <Variable :size="14" />
                <span>{{ t('bank.varSectionTitle') }}</span>
                <span class="sm-subtab-count">{{ selectedSetVariables.length }}</span>
              </h3>
              <div class="detail-header-actions">
                <button
                  type="button"
                  class="sm-btn sm-btn--sm sm-btn--primary"
                  data-testid="bank-add-variable"
                  @click="handleStartNewVariable"
                >
                  <Plus :size="12" />
                  <span>{{ t('bank.addVariableBtn') }}</span>
                </button>
                <button
                  type="button"
                  class="sm-btn sm-btn--sm"
                  data-testid="bank-batch-add-variable"
                  @click="batchVarModalOpen = true"
                >
                  <span>{{ t('bank.batchAddVariableBtn') }}</span>
                </button>
              </div>
            </div>

            <div v-if="varSecretFallbackWarn" class="sm-alert sm-alert--warning" role="alert" data-testid="bank-var-secret-fallback-warn">
              <AlertTriangle :size="14" class="banner-icon" />
              <span>{{ varSecretFallbackWarn }}</span>
            </div>
            <div v-if="varNotice" class="sm-alert sm-alert--success">
              <CheckCircle2 :size="14" class="banner-icon" />
              <span>{{ varNotice }}</span>
            </div>
            <div v-if="varError" class="sm-alert sm-alert--danger" role="alert">
              <AlertTriangle :size="14" class="banner-icon" />
              <span>{{ varError }}</span>
            </div>

            <div class="bank-inline-grid">
              <div class="inline-list sm-scroll">
                <div v-if="selectedSetVariables.length === 0" class="bank-list-empty">
                  {{ t('bank.variablesEmpty') }}
                </div>
                <button
                  v-for="v in selectedSetVariables"
                  :key="v.key"
                  v-rich-tooltip="bankVarTooltip(v)"
                  type="button"
                  class="sm-bank-list-item"
                  :class="{ 'is-selected': selectedVarKey === v.key }"
                  :data-testid="`bank-var-item-${v.key}`"
                  @click="selectVariable(v.key)"
                >
                  <div class="item-top-row">
                    <span class="item-title sm-mono truncate">{{ v.key }}</span>
                    <span
                      class="sm-pill-badge"
                      :class="v.is_secret ? 'sm-pill-badge--warning' : ''"
                    >
                      {{ v.is_secret ? t('bank.varSecretKeepBadge') : t('bank.varPlainBadge') }}
                    </span>
                  </div>
                  <div class="item-meta-row">
                    <span class="truncate">{{ v.name || v.key }}</span>
                    <span class="sm-mono">{{ v.is_secret ? '••••' : (v.value ?? '') }}</span>
                  </div>
                </button>
              </div>

              <form class="inline-editor" @submit.prevent="handleSaveVariable">
                <div class="sm-field-grid">
                  <div class="sm-field">
                    <label class="sm-field-label" for="sm-bank-var-key">{{ t('bank.varKeyLabel') }}</label>
                    <input
                      id="sm-bank-var-key"
                      v-model="draftVarKey"
                      type="text"
                      class="sm-input sm-mono"
                      :placeholder="t('bank.varKeyPlaceholder')"
                      data-testid="bank-var-key-input"
                    />
                  </div>
                  <div class="sm-field">
                    <label class="sm-field-label" for="sm-bank-var-name">{{ t('bank.varSymbolLabel') }}</label>
                    <input
                      id="sm-bank-var-name"
                      v-model="draftVarName"
                      type="text"
                      class="sm-input sm-mono"
                      placeholder="default_tenant"
                      data-testid="bank-var-symbol-input"
                    />
                    <span v-if="draftVarSymbolError" class="field-error-text">{{ draftVarSymbolError }}</span>
                  </div>
                  <div class="sm-field">
                    <label class="sm-field-label" for="sm-bank-var-desc">{{ t('bank.varDescLabel') }}</label>
                    <input
                      id="sm-bank-var-desc"
                      v-model="draftVarDesc"
                      type="text"
                      class="sm-input"
                      :placeholder="t('bank.varDescPlaceholder')"
                      data-testid="bank-var-desc-input"
                    />
                  </div>
                  <div class="sm-field">
                    <label class="sm-field-label" for="sm-bank-var-source">{{ t('bank.varSourceLabel') }}</label>
                    <input
                      id="sm-bank-var-source"
                      v-model="draftVarSource"
                      type="text"
                      class="sm-input sm-mono"
                      :placeholder="t('bank.varSourcePlaceholder')"
                    />
                  </div>
                </div>

                <label class="sm-checkbox-label">
                  <input
                    v-model="draftVarIsSecret"
                    type="checkbox"
                    class="sm-checkbox"
                    data-testid="bank-var-secret-toggle"
                  />
                  <span>{{ t('bank.varIsSecretLabel') }}</span>
                </label>

                <div v-if="!draftVarIsSecret" class="sm-field">
                  <label class="sm-field-label">{{ t('bank.varValueLabel') }}</label>
                  <VarInput
                    v-model="draftVarValue"
                    input-class="sm-input sm-mono"
                    :placeholder="t('bank.varValuePlaceholder')"
                    scene="bank_var"
                  />
                </div>

                <div v-else class="var-secret-box" data-testid="bank-var-secret-box">
                  <div class="sm-section-header">
                    <span class="sm-field-label">{{ t('bank.varSecretSlotTitle') }}</span>
                    <span
                      class="sm-pill-badge"
                      :class="isSelectedVarSecretStored ? 'sm-pill-badge--success' : 'sm-pill-badge--warning'"
                    >
                      {{
                        isSelectedVarSecretStored
                          ? t('bank.varSecretStatusStored')
                          : t('bank.varSecretStatusMissing')
                      }}
                    </span>
                  </div>
                  <p class="field-hint-text">{{ t('bank.varSecretPreserveHint') }}</p>
                  <div class="inline-control-row">
                    <input
                      v-model="varSecretInput"
                      type="password"
                      autocomplete="new-password"
                      class="sm-input sm-mono flex-1"
                      :placeholder="t('bank.varSecretInputPlaceholder')"
                      :disabled="varSecretBusy"
                      data-testid="bank-var-secret-input"
                    />
                    <button
                      v-if="selectedVariable && isSelectedVarSecretStored"
                      type="button"
                      class="sm-btn sm-btn--danger sm-btn--sm"
                      :disabled="varSecretBusy"
                      data-testid="bank-var-secret-delete-btn"
                      @click="handleDeleteVarSecret"
                    >
                      <Trash2 :size="12" />
                      <span>{{ t('bank.varSecretDeleteBtn') }}</span>
                    </button>
                  </div>
                </div>

                <div class="inline-control-row">
                  <button
                    type="submit"
                    class="sm-btn sm-btn--primary sm-btn--sm"
                    :disabled="varSecretBusy"
                    data-testid="bank-var-save-btn"
                  >
                    <Save :size="12" />
                    <span>{{ t('bank.saveWorkspaceBtn') }}</span>
                  </button>
                  <button
                    v-if="selectedVariable"
                    type="button"
                    class="sm-btn sm-btn--danger sm-btn--sm"
                    @click="handleDeleteVariable(selectedVariable)"
                  >
                    <Trash2 :size="12" />
                    <span>{{ t('bank.deleteVariableBtn') }}</span>
                  </button>
                </div>
              </form>
            </div>
          </div>

          <!-- Fused Operations Section (SQL / Redis / HTTP) -->
          <div class="sm-section-card">
            <div class="sm-section-header">
              <h3 class="sm-section-title">
                <Terminal :size="14" />
                <span>{{ t('bank.opsSectionTitle') }}</span>
                <span class="sm-subtab-count">{{ selectedSetOperations.length }}</span>
              </h3>
              <div class="detail-header-actions">
                <button
                  type="button"
                  class="sm-btn sm-btn--sm"
                  data-testid="bank-add-sql-op"
                  @click="handleAddOperation('db_query')"
                >
                  <Plus :size="12" />
                  <span>{{ t('bank.addSqlOpBtn') }}</span>
                </button>
                <button
                  type="button"
                  class="sm-btn sm-btn--sm"
                  data-testid="bank-add-redis-op"
                  @click="handleAddOperation('redis_cmd')"
                >
                  <Plus :size="12" />
                  <span>{{ t('bank.addRedisOpBtn') }}</span>
                </button>
                <button
                  type="button"
                  class="sm-btn sm-btn--sm sm-btn--primary"
                  data-testid="bank-add-http-op"
                  @click="handleAddOperation('http_call')"
                >
                  <Globe :size="12" />
                  <span>{{ t('bank.addHttpOpBtn') }}</span>
                </button>
              </div>
            </div>

            <div class="bank-inline-grid">
              <div class="inline-list sm-scroll">
                <div v-if="selectedSetOperations.length === 0" class="bank-list-empty">
                  {{ t('bank.operationsEmpty') }}
                </div>
                <button
                  v-for="op in selectedSetOperations"
                  :key="op.key"
                  v-rich-tooltip="bankOpTooltip(op)"
                  type="button"
                  class="sm-bank-list-item"
                  :class="{ 'is-selected': selectedOp?.key === op.key }"
                  :data-testid="`bank-op-item-${op.key}`"
                  @click="selectOperation(op.key)"
                >
                  <div class="item-top-row">
                    <span class="item-title truncate">{{ op.name || op.key }}</span>
                    <span class="sm-pill-badge sm-mono">
                      {{
                        op.op_type === 'http_call'
                          ? t('bank.opTypeHttpCall')
                          : op.op_type === 'redis_cmd'
                            ? t('bank.opTypeRedisCmd')
                            : t('bank.opTypeDbQuery')
                      }}
                    </span>
                  </div>
                  <div class="item-meta-row">
                    <span class="item-key sm-mono truncate">{{ op.key }}</span>
                    <span class="sm-mono truncate">
                      {{ op.op_type === 'http_call' ? (op.http_config?.method ?? 'GET') : (op.datasource_key || '—') }}
                    </span>
                  </div>
                </button>
              </div>

              <div v-if="!selectedOp" class="sm-empty-state">
                <span>{{ t('bank.selectOpPrompt') }}</span>
              </div>

              <div v-else class="inline-editor">
                <div class="sm-section-header">
                  <span class="sm-pill-badge" :class="selectedOp.is_write ? 'sm-pill-badge--warning' : 'sm-pill-badge--success'">
                    {{ selectedOp.is_write ? t('bank.opBadgeWrite') : t('bank.opBadgeReadonly') }}
                  </span>
                  <div class="detail-header-actions">
                    <button
                      type="button"
                      class="sm-btn sm-btn--primary sm-btn--sm"
                      :disabled="isRunningSelectedOp"
                      data-testid="bank-op-run-btn"
                      @click="handleRunOperation"
                    >
                      <Play :size="12" />
                      <span>{{ isRunningSelectedOp ? t('bank.opRunningBtn') : t('bank.opRunBtn') }}</span>
                    </button>
                    <button
                      type="button"
                      class="sm-btn sm-btn--danger sm-btn--sm"
                      @click="handleDeleteOperation(selectedOp)"
                    >
                      <Trash2 :size="12" />
                      <span>{{ t('bank.deleteOpBtn') }}</span>
                    </button>
                  </div>
                </div>

                <div class="sm-field-grid">
                  <div class="sm-field">
                    <label class="sm-field-label">{{ t('bank.opKeyLabel') }}</label>
                    <input
                      type="text"
                      class="sm-input sm-mono"
                      :value="selectedOp.key"
                      @change="updateSelectedOperation((n) => { const v = ($event.target as HTMLInputElement).value.trim(); if (isValidEntityKey(v)) n.key = v })"
                    />
                  </div>
                  <div class="sm-field">
                    <label class="sm-field-label">{{ t('bank.opNameLabel') }}</label>
                    <input
                      type="text"
                      class="sm-input"
                      :value="selectedOp.name"
                      @change="updateSelectedOperation((n) => { n.name = ($event.target as HTMLInputElement).value })"
                    />
                  </div>
                  <div class="sm-field">
                    <label class="sm-field-label">{{ t('bank.opTypeLabel') }}</label>
                    <SmSelect
                      :model-value="selectedOp.op_type"
                      :options="opTypeOptions"
                      @change="handleOpTypeChange($event as BankOperationType)"
                    />
                  </div>
                  <div v-if="selectedOp.op_type !== 'http_call'" class="sm-field">
                    <label class="sm-field-label">{{ t('bank.opDatasourceLabel') }}</label>
                    <SmSelect
                      :model-value="selectedOp.datasource_key"
                      :options="opDatasourceOptions"
                      @change="updateSelectedOperation((n) => { n.datasource_key = $event })"
                    />
                  </div>
                </div>

                <!-- SQL Operation Fields -->
                <div v-if="selectedOp.op_type === 'db_query'" class="sm-field">
                  <label class="sm-field-label">{{ t('bank.opSqlLabel') }}</label>
                  <VarTextArea
                    :model-value="selectedOp.sql_text ?? ''"
                    :rows="4"
                    textarea-class="sm-textarea sm-mono"
                    :placeholder="t('bank.opSqlPlaceholder')"
                    scene="bank_var"
                    @update:model-value="updateSelectedOperation((n) => { n.sql_text = $event })"
                  />
                </div>

                <!-- Redis Operation Fields -->
                <template v-else-if="selectedOp.op_type === 'redis_cmd'">
                  <div class="sm-field">
                    <label class="sm-field-label">{{ t('bank.opRedisCommandLabel') }}</label>
                    <VarInput
                      :model-value="selectedOp.redis_command ?? 'GET'"
                      input-class="sm-input sm-mono"
                      :static-suggestions="COMMON_REDIS_COMMANDS"
                      scene="bank_var"
                      @update:model-value="updateSelectedOperation((n) => { n.redis_command = $event })"
                    />
                  </div>
                  <div class="stack-rows">
                    <div
                      v-for="(arg, idx) in selectedOp.redis_args ?? []"
                      :key="idx"
                      class="inline-control-row"
                    >
                      <span class="arg-index sm-mono">[{{ idx }}]</span>
                      <VarInput
                        :model-value="arg"
                        input-class="sm-input sm-mono flex-1"
                        scene="bank_var"
                        @update:model-value="updateSelectedOperation((n) => { const a = [...(n.redis_args ?? [])]; a[idx] = $event; n.redis_args = a })"
                      />
                      <button type="button" class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm" @click="handleMoveRedisArg(idx, -1)"><ArrowUp :size="12" /></button>
                      <button type="button" class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm" @click="handleMoveRedisArg(idx, 1)"><ArrowDown :size="12" /></button>
                      <button type="button" class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm" @click="updateSelectedOperation((n) => { n.redis_args = (n.redis_args ?? []).filter((_, i) => i !== idx) })"><Trash2 :size="12" /></button>
                    </div>
                    <button
                      type="button"
                      class="sm-btn sm-btn--sm"
                      @click="updateSelectedOperation((n) => { n.redis_args = [...(n.redis_args ?? []), ''] })"
                    >
                      <Plus :size="12" />
                      <span>{{ t('bank.opAddRedisArgBtn') }}</span>
                    </button>
                  </div>
                </template>

                <!-- HTTP Call Operation Fields -->
                <template v-else-if="selectedOp.op_type === 'http_call' && selectedOp.http_config">
                  <div class="sm-field-grid">
                    <div class="sm-field">
                      <label class="sm-field-label">{{ t('bank.opHttpMethodLabel') }}</label>
                      <SmSelect
                        :model-value="selectedOp.http_config.method"
                        :options="HTTP_METHOD_OPTIONS"
                        @change="updateSelectedOperation((n) => { if (n.http_config) n.http_config.method = $event })"
                      />
                    </div>
                    <div class="sm-field">
                      <label class="sm-field-label">{{ t('bank.opHttpUrlLabel') }}</label>
                      <VarInput
                        :model-value="selectedOp.http_config.url"
                        input-class="sm-input sm-mono"
                        scene="bank_var"
                        @update:model-value="updateSelectedOperation((n) => { if (n.http_config) n.http_config.url = $event })"
                      />
                    </div>
                  </div>
                  <div class="sm-field">
                    <label class="sm-field-label">{{ t('bank.opHttpHeadersLabel') }}</label>
                    <textarea
                      v-model="opHttpHeadersText"
                      rows="2"
                      class="sm-textarea sm-mono"
                      @blur="handleHttpHeadersBlur"
                    />
                    <span v-if="opHttpHeadersError" class="field-error-text">{{ opHttpHeadersError }}</span>
                  </div>
                  <div class="sm-field">
                    <label class="sm-field-label">{{ t('bank.opHttpBodyLabel') }}</label>
                    <VarTextArea
                      :model-value="selectedOp.http_config.body ?? ''"
                      :rows="3"
                      textarea-class="sm-textarea sm-mono"
                      scene="bank_var"
                      @update:model-value="updateSelectedOperation((n) => { if (n.http_config) n.http_config.body = $event || null })"
                    />
                  </div>
                  <label class="sm-checkbox-label">
                    <input
                      type="checkbox"
                      class="sm-checkbox"
                      :checked="selectedOp.http_config.follow_redirects"
                      @change="updateSelectedOperation((n) => { if (n.http_config) n.http_config.follow_redirects = ($event.target as HTMLInputElement).checked })"
                    />
                    <span>{{ t('bank.opHttpFollowRedirectsLabel') }}</span>
                  </label>
                </template>

                <!-- Capture Rules -->
                <div class="stack-rows">
                  <div class="sm-section-header">
                    <span class="sm-field-label">{{ t('bank.opCaptureRulesTitle') }}</span>
                    <button type="button" class="sm-btn sm-btn--sm" @click="handleAddCaptureRule">
                      <Plus :size="12" />
                      <span>{{ t('bank.opAddCaptureRuleBtn') }}</span>
                    </button>
                  </div>
                  <table v-if="selectedOp.capture_rules.length > 0" class="sm-table">
                    <thead>
                      <tr>
                        <th>{{ t('bank.opCaptureVarCol') }}</th>
                        <th>{{ t('bank.opCapturePathCol') }}</th>
                        <th>{{ t('bank.opCaptureRegexCol') }}</th>
                        <th>{{ t('bank.opCaptureTargetSetCol') }}</th>
                        <th class="col-action" />
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="(rule, idx) in selectedOp.capture_rules" :key="idx">
                        <td>
                          <input
                            type="text"
                            class="sm-input sm-mono table-input"
                            :value="rule.var"
                            @change="handleUpdateCaptureRule(idx, 'var', ($event.target as HTMLInputElement).value)"
                          />
                        </td>
                        <td>
                          <input
                            type="text"
                            class="sm-input sm-mono table-input"
                            :value="rule.path"
                            @change="handleUpdateCaptureRule(idx, 'path', ($event.target as HTMLInputElement).value)"
                          />
                        </td>
                        <td>
                          <input
                            type="text"
                            class="sm-input sm-mono table-input"
                            :value="rule.regex ?? ''"
                            @change="handleUpdateCaptureRule(idx, 'regex', ($event.target as HTMLInputElement).value)"
                          />
                        </td>
                        <td>
                          <SmSelect
                            :model-value="rule.target_set_slug ?? ''"
                            :options="targetSetOptions"
                            @change="handleUpdateCaptureRule(idx, 'target_set_slug', $event)"
                          />
                        </td>
                        <td class="col-action">
                          <button type="button" class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm" @click="handleRemoveCaptureRule(idx)">
                            <Trash2 :size="12" />
                          </button>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>

                <!-- Runtime Extra Vars & Run Feedback -->
                <div class="sm-field">
                  <label class="sm-field-label">{{ t('bank.opRuntimeVarsLabel') }}</label>
                  <textarea
                    :value="selectedOpVarsDraft"
                    rows="2"
                    class="sm-textarea sm-mono"
                    :placeholder="t('bank.opRuntimeVarsPlaceholder')"
                    @input="bank.setOpVarsDraft(selectedOp.key, ($event.target as HTMLTextAreaElement).value)"
                  />
                  <span v-if="opVarsError" class="field-error-text">{{ opVarsError }}</span>
                  <span v-if="opRunPreError" class="field-error-text">{{ opRunPreError }}</span>
                  <span v-else-if="!isPersonalMode && workspace.isDirty" class="field-hint-text">
                    {{ t('bank.opRunNeedSaveHint') }}
                  </span>
                </div>

                <div v-if="selectedOpExecError" class="sm-alert sm-alert--danger" role="alert">
                  <AlertTriangle :size="14" class="banner-icon" />
                  <span>{{ formatHostError(selectedOpExecError, workbench.locale) }}</span>
                </div>

                <div v-if="selectedOpResult" class="result-panel" data-testid="bank-op-result">
                  <div class="result-meta-bar">
                    <span class="sm-pill-badge sm-pill-badge--success sm-mono">
                      {{ selectedOpResult.duration_ms.toFixed(1) }} ms
                    </span>
                    <span v-if="Object.keys(selectedOpResult.captured_vars).length > 0" class="sm-pill-badge sm-pill-badge--accent">
                      {{ t('bank.opCapturedVarsTitle') }}: {{ Object.keys(selectedOpResult.captured_vars).length }}
                    </span>
                  </div>
                  <div v-if="selectedOpResult.sql && selectedOpResult.sql.rows.length > 0" class="sm-scroll">
                    <table class="sm-table">
                      <thead>
                        <tr>
                          <th v-for="col in selectedOpResult.sql.columns" :key="col" class="sm-mono">{{ col }}</th>
                        </tr>
                      </thead>
                      <tbody>
                        <tr v-for="(row, rIdx) in selectedOpResult.sql.rows" :key="rIdx">
                          <td v-for="col in selectedOpResult.sql.columns" :key="col" class="sm-mono">
                            {{ formatCellValue(row[col]) }}
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                  <pre class="result-json sm-mono">{{ formatJsonPretty(selectedOpResult.result_json) }}</pre>
                </div>
              </div>
            </div>
          </div>
        </template>
      </div>
    </div>

    <!-- ===================================================================== -->
    <!-- Sub-Tab 2: Datasources (Active Project Only)                          -->
    <!-- ===================================================================== -->
    <div
      v-else
      class="sm-bank-split"
      data-testid="bank-datasources-panel"
    >
      <aside class="sm-bank-sidebar">
        <div class="sm-bank-sidebar-toolbar">
          <button
            type="button"
            class="sm-btn sm-btn--sm sm-btn--primary"
            data-testid="bank-add-datasource"
            @click="handleAddDatasource"
          >
            <Plus :size="12" />
            <span>{{ t('bank.addDatasourceBtn') }}</span>
          </button>
        </div>

        <div class="sm-bank-list sm-scroll">
          <div v-if="datasources.length === 0" class="bank-list-empty">
            {{ t('bank.datasourcesEmpty') }}
          </div>
          <button
            v-for="ds in datasources"
            :key="ds.key"
            v-rich-tooltip="bankDsTooltip(ds)"
            type="button"
            class="sm-bank-list-item"
            :class="{ 'is-selected': selectedDs?.key === ds.key }"
            :data-testid="`bank-ds-item-${ds.key}`"
            @click="selectDatasource(ds.key)"
          >
            <div class="item-top-row">
              <span
                class="sm-status-dot"
                :class="{ 'sm-status-dot--running': ds.is_enabled }"
              />
              <span class="item-title truncate">{{ ds.name || ds.key }}</span>
              <span class="sm-bank-db-pill" :class="dbPillClass(ds.db_type)">
                {{ ds.db_type }}
              </span>
            </div>
            <div class="item-meta-row">
              <span class="item-key sm-mono truncate">{{ ds.key }}</span>
              <span
                class="sm-env-pill"
                :class="ds.scope === 'server' ? 'sm-env-pill--server' : 'sm-env-pill--local'"
              >
                {{ scopeLabel(ds.scope) }}
              </span>
            </div>
          </button>
        </div>
      </aside>

      <div class="sm-bank-detail sm-scroll">
        <div v-if="!selectedDs" class="sm-empty-state bank-detail-empty">
          <Database :size="24" class="bank-accent-icon" />
          <span>{{ t('bank.selectDatasourcePrompt') }}</span>
        </div>

        <template v-else>
          <div v-if="isReadOnlyDs" class="sm-alert sm-alert--info" data-testid="bank-ds-server-preset-banner">
            <Lock :size="15" class="banner-icon" />
            <div class="banner-copy">
              <strong>{{ t('bank.serverPresetTitle') }}</strong>
              <span>{{ t('bank.serverPresetDesc') }}</span>
            </div>
          </div>

          <div class="sm-section-card">
            <div class="sm-section-header">
              <div class="detail-title-group">
                <h3 class="sm-section-title">{{ selectedDs.name || selectedDs.key }}</h3>
                <span class="sm-bank-db-pill" :class="dbPillClass(selectedDs.db_type)">
                  {{ selectedDs.db_type }}
                </span>
              </div>
              <div class="detail-header-actions">
                <button
                  v-if="isPersonalMode"
                  type="button"
                  class="sm-btn sm-btn--sm"
                  :disabled="isReadOnlyDs || bank.personalSaving"
                  data-testid="bank-ds-save-btn"
                  @click="handleSavePersonalDatasource"
                >
                  <Save :size="12" />
                  <span>{{ t('bank.saveWorkspaceBtn') }}</span>
                </button>
                <button
                  type="button"
                  class="sm-btn sm-btn--primary sm-btn--sm"
                  :disabled="isTestingSelectedDs"
                  data-testid="bank-ds-test-btn"
                  @click="handleTestDatasource"
                >
                  <RefreshCw :size="12" />
                  <span>{{ isTestingSelectedDs ? t('bank.dsTestingBtn') : t('bank.dsTestConnBtn') }}</span>
                </button>
                <button
                  type="button"
                  class="sm-btn sm-btn--danger sm-btn--sm"
                  :disabled="isReadOnlyDs"
                  data-testid="bank-ds-delete-btn"
                  @click="handleDeleteDatasource(selectedDs)"
                >
                  <Trash2 :size="12" />
                  <span>{{ t('bank.deleteDatasourceBtn') }}</span>
                </button>
              </div>
            </div>

            <div
              v-if="selectedDsHealth"
              class="sm-alert"
              :class="selectedDsHealth.ok ? 'sm-alert--success' : 'sm-alert--danger'"
            >
              <CheckCircle2 v-if="selectedDsHealth.ok" :size="14" class="banner-icon" />
              <AlertTriangle v-else :size="14" class="banner-icon" />
              <span>
                {{
                  selectedDsHealth.ok
                    ? t('bank.dsHealthOk', { latency: selectedDsHealth.latency_ms.toFixed(1), db: selectedDsHealth.db_type })
                    : t('bank.dsHealthFail', { latency: selectedDsHealth.latency_ms.toFixed(1), db: selectedDsHealth.db_type })
                }}
              </span>
            </div>
            <div class="sm-field-grid">
              <div class="sm-field">
                <label class="sm-field-label" for="sm-bank-ds-key">{{ t('bank.dsKeyLabel') }}</label>
                <input
                  id="sm-bank-ds-key"
                  v-model="draftDsKey"
                  type="text"
                  class="sm-input sm-mono"
                  :disabled="isReadOnlyDs"
                  @input="handleDsKeyInput"
                  @blur="commitDsKeyRename"
                  @keydown.enter.prevent="commitDsKeyRename"
                />
                <span v-if="dsKeyError" class="field-error-text">{{ dsKeyError }}</span>
              </div>
              <div class="sm-field">
                <label class="sm-field-label" for="sm-bank-ds-name">{{ t('bank.dsNameLabel') }}</label>
                <input
                  id="sm-bank-ds-name"
                  :value="selectedDs.name"
                  type="text"
                  class="sm-input"
                  :disabled="isReadOnlyDs"
                  @input="updateSelectedDatasource((n) => { n.name = ($event.target as HTMLInputElement).value })"
                />
              </div>
              <div class="sm-field">
                <label class="sm-field-label">{{ t('bank.dsDbTypeLabel') }}</label>
                <SmSelect
                  :model-value="selectedDs.db_type"
                  :options="dsDbTypeOptions"
                  :disabled="isReadOnlyDs"
                  @change="handleDsDbTypeChange($event as DataSourceType)"
                />
              </div>
              <div class="sm-field">
                <label class="sm-field-label">{{ t('bank.dsScopeLabel') }}</label>
                <SmSelect
                  :model-value="selectedDs.scope"
                  :options="dsScopeOptions"
                  :disabled="isReadOnlyDs"
                  @change="updateSelectedDatasource((n) => { n.scope = $event as EnvironmentScope })"
                />
              </div>
              <div class="sm-field">
                <label class="sm-field-label">{{ t('bank.dsHostLabel') }}</label>
                <input
                  :value="selectedDs.host"
                  type="text"
                  class="sm-input sm-mono"
                  :disabled="isReadOnlyDs"
                  @input="updateSelectedDatasource((n) => { n.host = ($event.target as HTMLInputElement).value })"
                />
              </div>
              <div class="sm-field">
                <label class="sm-field-label">{{ t('bank.dsPortLabel') }}</label>
                <input
                  :value="selectedDs.db_type === 'sqlite' ? '' : dsPortText"
                  type="text"
                  class="sm-input sm-mono"
                  :disabled="isReadOnlyDs || selectedDs.db_type === 'sqlite'"
                  @input="handleDsPortInput(($event.target as HTMLInputElement).value)"
                />
                <span v-if="dsPortError" class="field-error-text">{{ dsPortError }}</span>
              </div>
              <div class="sm-field">
                <label class="sm-field-label">{{ t('bank.dsDatabaseLabel') }}</label>
                <input
                  :value="selectedDs.database_name"
                  type="text"
                  class="sm-input sm-mono"
                  :disabled="isReadOnlyDs"
                  @input="updateSelectedDatasource((n) => { n.database_name = ($event.target as HTMLInputElement).value })"
                />
              </div>
              <div class="sm-field">
                <label class="sm-field-label">{{ t('bank.dsUsernameLabel') }}</label>
                <input
                  :value="selectedDs.username"
                  type="text"
                  class="sm-input sm-mono"
                  :disabled="isReadOnlyDs"
                  @input="updateSelectedDatasource((n) => { n.username = ($event.target as HTMLInputElement).value })"
                />
              </div>
            </div>
          </div>

          <div class="sm-section-card">
            <div class="sm-section-header">
              <h3 class="sm-section-title">
                <KeyRound :size="14" />
                <span>{{ t('bank.dsSecretSectionTitle') }}</span>
              </h3>
              <span class="sm-pill-badge">
                {{
                  selectedDsSecretStatus === 'stored'
                    ? t('bank.dsSecretStatusStored')
                    : selectedDsSecretStatus === 'invalid'
                      ? t('bank.dsSecretStatusInvalid')
                      : selectedDsSecretStatus === 'server_managed'
                        ? t('bank.dsSecretStatusServerManaged')
                        : selectedDsSecretStatus === 'none'
                          ? t('bank.dsSecretStatusNone')
                          : t('bank.dsSecretStatusMissing')
                }}
              </span>
            </div>
            <div class="inline-control-row">
              <input
                :value="selectedDs.secret_ref ?? ''"
                type="text"
                class="sm-input sm-mono flex-1"
                :disabled="isReadOnlyDs"
                @input="updateSelectedDatasource((n) => { const v = ($event.target as HTMLInputElement).value.trim(); n.secret_ref = v || null })"
              />
              <button type="button" class="sm-btn sm-btn--sm" :disabled="isReadOnlyDs" @click="handleFillDefaultDsSecretRef">
                {{ t('bank.dsFillDefaultRefBtn') }}
              </button>
            </div>
            <div class="inline-control-row">
              <input
                v-model="dsSecretPasswordInput"
                type="password"
                autocomplete="new-password"
                class="sm-input sm-mono flex-1"
                :disabled="isReadOnlyDs || dsSecretBusy"
                :placeholder="t('bank.dsSecretInputPlaceholder')"
              />
              <button
                type="button"
                class="sm-btn sm-btn--primary sm-btn--sm"
                :disabled="isReadOnlyDs || dsSecretBusy || !dsSecretPasswordInput"
                @click="handleSaveDsPassword"
              >
                <KeyRound :size="12" />
                <span>{{ t('bank.dsSecretSaveBtn') }}</span>
              </button>
              <button
                type="button"
                class="sm-btn sm-btn--danger sm-btn--sm"
                :disabled="isReadOnlyDs || dsSecretBusy || selectedDsSecretStatus !== 'stored'"
                @click="handleDeleteDsPassword"
              >
                <Trash2 :size="12" />
                <span>{{ t('bank.dsSecretDeleteBtn') }}</span>
              </button>
            </div>
          </div>
        </template>
      </div>
    </div>

    <BatchVarModal
      :open="batchVarModalOpen"
      :set-slug="selectedSet?.slug ?? 'global'"
      :existing-keys="selectedSetVariables.map((v) => v.key)"
      @close="batchVarModalOpen = false"
      @save="handleBatchAddVariables"
    />
  </section>
</template>

<style scoped>
.bank-empty-wrap {
  flex: 1 1 auto;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 28px;
}

.bank-empty-card {
  max-width: 480px;
  border: 1px solid var(--sm-wb-border);
  border-radius: var(--sm-wb-radius-lg);
  background: var(--sm-wb-panel);
}

.bank-empty-title {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
}

.bank-empty-desc {
  margin: 0;
  font-size: 12.5px;
  color: var(--sm-wb-text-secondary);
}

.bank-header-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.bank-title-block {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.bank-title {
  margin: 0;
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: 14.5px;
  font-weight: 600;
}

.bank-subtitle {
  margin: 0;
  font-size: 12px;
  color: var(--sm-wb-text-secondary);
}

.bank-header-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.bank-mode-switch {
  display: inline-flex;
  padding: 2px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.mode-btn {
  height: 24px;
  padding: 0 10px;
  border: none;
  border-radius: 4px;
  background: transparent;
  color: var(--sm-wb-text-secondary);
  font-size: 12px;
  cursor: pointer;
}

.mode-btn.is-active {
  background: var(--sm-wb-bg);
  color: var(--sm-wb-accent);
  font-weight: 600;
}

.mode-btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.bank-accent-icon {
  color: var(--sm-wb-accent);
}

.banner-icon {
  flex-shrink: 0;
  margin-top: 2px;
}

.banner-copy {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.validation-list {
  margin: 0;
  padding-left: 16px;
  font-size: 12px;
}

.new-set-form {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px;
  border-bottom: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.bank-inline-grid {
  display: grid;
  grid-template-columns: 240px minmax(0, 1fr);
  gap: 12px;
  min-height: 0;
}

.inline-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-height: 360px;
  overflow-y: auto;
  padding-right: 4px;
}

.inline-editor {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}

.item-top-row,
.item-meta-row,
.detail-title-group,
.detail-header-actions,
.inline-control-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.item-meta-row {
  justify-content: space-between;
  font-size: 11px;
  color: var(--sm-wb-text-muted);
}

.item-title {
  flex: 1 1 auto;
  min-width: 0;
  font-weight: 500;
}

.flex-1 {
  flex: 1 1 auto;
  min-width: 0;
}

.field-error-text {
  font-size: 11.5px;
  color: var(--sm-wb-danger);
}

.field-hint-text {
  margin: 0;
  font-size: 11.5px;
  color: var(--sm-wb-text-muted);
}

.var-secret-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.stack-rows {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.arg-index {
  min-width: 24px;
  font-size: 11px;
  color: var(--sm-wb-text-muted);
}

.table-input {
  width: 100%;
  height: 26px;
}

.col-action {
  width: 36px;
  text-align: right;
}

.result-panel {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.result-meta-bar {
  display: flex;
  align-items: center;
  gap: 6px;
}

.result-json {
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  font-size: 11.5px;
  overflow-x: auto;
  max-height: 220px;
}

.bank-list-empty {
  padding: 14px 8px;
  text-align: center;
  font-size: 12px;
  color: var(--sm-wb-text-muted);
}

.bank-detail-empty {
  min-height: 240px;
}

.truncate {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
