import type {
  BankOperationSpec,
  BankOperationType,
  BankVariableSetSpec,
  BankVariableSpec,
  DataSourceSpec,
  DataSourceType,
  EnvVariableSpec,
  EnvironmentScope,
  EnvironmentSpec,
} from '../types/contracts.ts'

const ENV_SLUG_RE = /^[a-z0-9][a-z0-9_-]*$/
const ENTITY_KEY_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/
const BANK_SET_SLUG_RE = /^[a-z_][a-z0-9_]*$/
const BANK_VAR_SYMBOL_RE = /^[a-zA-Z_][a-zA-Z0-9_]*$/
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/

/** Validates a Data Bank variable symbol usable in `${vars.<set>.<symbol>}`. */
export function isValidBankVarSymbol(symbol: string): boolean {
  const trimmed = symbol.trim()
  return trimmed.length > 0 && trimmed.length <= 128 && BANK_VAR_SYMBOL_RE.test(trimmed)
}

/** Reserved variable set slugs mirroring `BANK_SET_RESERVED_SLUGS` in `simmock-protocol`. */
export const BANK_SET_RESERVED_SLUGS: readonly string[] = [
  'env',
  'scenario',
  'interface',
  'api',
  'mock',
  'auth',
  'request',
  'req',
]

export type BankSetSlugValidationError = 'invalid' | 'reserved' | null

export function validateBankSetSlug(slug: string): BankSetSlugValidationError {
  const trimmed = slug.trim()
  if (!trimmed || trimmed.length > 64 || !BANK_SET_SLUG_RE.test(trimmed)) {
    return 'invalid'
  }
  if (BANK_SET_RESERVED_SLUGS.includes(trimmed)) {
    return 'reserved'
  }
  return null
}

export function isValidBankSetSlug(slug: string): boolean {
  return validateBankSetSlug(slug) === null
}

function pickUniqueIdentifier(
  base: string,
  existing: Iterable<string>,
  separator: '-' | '_',
): string {
  const taken = new Set(existing)
  if (!taken.has(base)) return base
  for (let idx = 2; idx <= 9999; idx += 1) {
    const candidate = `${base}${separator}${idx}`
    if (!taken.has(candidate)) return candidate
  }
  return `${base}${separator}${Date.now()}`
}

export function isValidEnvSlug(slug: string): boolean {
  if (typeof slug !== 'string') return false
  if (slug.length === 0 || slug.length > 64) return false
  return ENV_SLUG_RE.test(slug)
}

export function sanitizeEnvSlug(raw: string): string {
  const lowered = raw.trim().toLowerCase()
  if (!lowered) return ''
  const replaced = lowered
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[-_]+/, '')
    .replace(/[-_]+$/, '')
  return replaced.slice(0, 64)
}

export function isValidEntityKey(key: string): boolean {
  if (typeof key !== 'string') return false
  if (key.length === 0 || key.length > 128) return false
  if (key.includes('..') || CONTROL_CHAR_RE.test(key)) return false
  return ENTITY_KEY_RE.test(key)
}

export function defaultPortForDbType(dbType: DataSourceType): number | null {
  switch (dbType) {
    case 'mysql':
      return 3306
    case 'postgres':
      return 5432
    case 'sqlite':
      return null
    case 'redis':
      return 6379
  }
}

export function createDefaultEnvironment(
  scope: EnvironmentScope,
  existingSlugs: Iterable<string> = [],
): EnvironmentSpec {
  const baseSlug = scope === 'local' ? 'local-env' : 'server-env'
  const slug = pickUniqueIdentifier(baseSlug, existingSlugs, '-')
  const suffix = slug === baseSlug ? '' : ` ${slug.slice(baseSlug.length + 1)}`
  return {
    slug,
    name: `${scope === 'local' ? 'Local' : 'Server'} Environment${suffix}`,
    scope,
    is_default: false,
    variables: [],
  }
}

export function createDefaultEnvVariable(isSecret = false): EnvVariableSpec {
  return {
    key: 'NEW_VAR',
    default_value: isSecret ? null : '',
    is_secret: isSecret,
    description: '',
  }
}

export function envSecretScope(slug: string): string {
  return `env/${slug}`
}

export function buildEnvSecretSlot(params: {
  domain: 'personal' | 'project'
  projectCode?: string | null
  envSlug: string
  varKey: string
}): import('../types/host.ts').SecretSlotDescriptor {
  return {
    kind: 'env',
    domain: params.domain,
    ...(params.domain === 'project' ? { project_code: params.projectCode ?? null } : {}),
    env_slug: params.envSlug.trim(),
    var_key: params.varKey.trim(),
  }
}

export function buildBankSetSecretSlot(params: {
  domain: 'personal' | 'project'
  projectCode?: string | null
  setSlug: string
  varKey: string
}): import('../types/host.ts').SecretSlotDescriptor {
  return {
    kind: 'bank_set',
    domain: params.domain,
    ...(params.domain === 'project' ? { project_code: params.projectCode ?? null } : {}),
    set_slug: params.setSlug.trim() || 'global',
    var_key: params.varKey.trim(),
  }
}

export function buildDatasourceSecretSlot(params: {
  domain: 'personal' | 'project'
  projectCode?: string | null
  datasourceKey: string
}): import('../types/host.ts').SecretSlotDescriptor {
  return {
    kind: 'datasource',
    domain: params.domain,
    ...(params.domain === 'project' ? { project_code: params.projectCode ?? null } : {}),
    datasource_key: params.datasourceKey.trim(),
  }
}

/** @deprecated Legacy flat `bank` slot — use `buildBankSetSecretSlot` + `secret_set_slot`. */
export function bankVarSecretScope(): string {
  return 'bank'
}

/** Matches `keyring::bank_set_slot` (`bank-set/<slug>`) on the Rust host. */
export function bankSetSecretScope(setSlug: string): string {
  const clean = setSlug.trim() || 'global'
  return `bank-set/${clean}`
}

export function defaultDatasourceSecretRef(
  dsKey: string,
  domain: 'personal' | 'project' = 'project',
  projectCode?: string | null,
): string {
  const cleanKey = dsKey.trim() || 'default'
  if (domain === 'personal') {
    return `keychain://simmock/personal/ds/${cleanKey}/password`
  }
  const cleanCode = projectCode?.trim()
  return cleanCode
    ? `keychain://simmock/project/${cleanCode}/ds/${cleanKey}/password`
    : `keychain://simmock/bank/${cleanKey}/password`
}

export function defaultSyncTokenSecretRef(projectCode?: string | null): string {
  const cleanCode = projectCode?.trim() || 'default'
  return `keychain://simmock/server-sync/${cleanCode}`
}

function validateSegments(segments: string[]): boolean {
  return segments.every((seg) => {
    const trimmed = seg.trim()
    return trimmed.length > 0 && seg !== '.' && seg !== '..'
  })
}

export interface SecretRefTarget {
  scope: string
  key: string
}

function pushUniqueSecretCandidate(
  candidates: SecretRefTarget[],
  scope: string,
  key: string,
): void {
  if (!scope.trim() || !key.trim()) return
  if (!candidates.some((item) => item.scope === scope && item.key === key)) {
    candidates.push({ scope, key })
  }
}

export function parseSecretRefCandidates(secretRef: string): SecretRefTarget[] {
  if (typeof secretRef !== 'string') return []
  const trimmed = secretRef.trim()
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) {
    return []
  }

  const candidates: SecretRefTarget[] = []

  if (trimmed.startsWith('keychain://')) {
    const prefix = 'keychain://simmock/'
    if (!trimmed.startsWith(prefix)) {
      return []
    }
    const rest = trimmed.slice(prefix.length)
    if (!rest) return []
    const parts = rest.split('/')
    if (parts.length < 2 || !validateSegments(parts)) {
      return []
    }
    const key = parts[parts.length - 1]
    const scope = parts.slice(0, -1).join('/')
    pushUniqueSecretCandidate(candidates, scope, key)
    pushUniqueSecretCandidate(candidates, 'refs', trimmed)
    return candidates
  }

  if (trimmed.startsWith('env://')) {
    const rest = trimmed.slice('env://'.length)
    if (!rest) return []
    const parts = rest.split('/')
    if (parts.length < 3 || !validateSegments(parts)) {
      return []
    }
    const key = parts[parts.length - 1]
    const env = parts[parts.length - 2]
    const project = parts.slice(0, -2).join('/')
    pushUniqueSecretCandidate(candidates, `env:${project}:${env}`, key)
    pushUniqueSecretCandidate(candidates, `simmock:${project}:${env}`, key)
    pushUniqueSecretCandidate(candidates, `${project}/${env}`, key)
    pushUniqueSecretCandidate(candidates, 'refs', trimmed)
    return candidates
  }

  if (trimmed.includes('://')) {
    return []
  }

  if (trimmed.includes('/')) {
    const parts = trimmed.split('/')
    if (parts.length < 2 || !validateSegments(parts)) {
      return []
    }
    const key = parts[parts.length - 1]
    const scope = parts.slice(0, -1).join('/')
    pushUniqueSecretCandidate(candidates, scope, key)
    pushUniqueSecretCandidate(candidates, 'refs', trimmed)
    return candidates
  }

  if (trimmed.includes(':')) {
    const parts = trimmed.split(':')
    if (parts.length < 2 || !validateSegments(parts)) {
      return []
    }
    const key = parts[parts.length - 1]
    const scope = parts.slice(0, -1).join(':')
    pushUniqueSecretCandidate(candidates, scope, key)
    pushUniqueSecretCandidate(candidates, 'refs', trimmed)
    return candidates
  }

  if (trimmed === '.' || trimmed === '..') {
    return []
  }
  pushUniqueSecretCandidate(candidates, 'refs', trimmed)
  return candidates
}

export function parseSecretRefTarget(secretRef: string): SecretRefTarget | null {
  return parseSecretRefCandidates(secretRef)[0] ?? null
}

export function createDefaultDataSource(
  dbType: DataSourceType,
  scope: EnvironmentScope,
  existingKeys: Iterable<string> = [],
): DataSourceSpec {
  const baseKey = `${scope}_${dbType}`
  const key = pickUniqueIdentifier(baseKey, existingKeys, '_')
  const suffix = key === baseKey ? '' : ` ${key.slice(baseKey.length + 1)}`
  const labelMap: Record<DataSourceType, string> = {
    mysql: 'MySQL',
    postgres: 'PostgreSQL',
    sqlite: 'SQLite',
    redis: 'Redis',
  }
  return {
    key,
    name: `${scope === 'local' ? 'Local' : 'Server'} ${labelMap[dbType]}${suffix}`,
    scope,
    managed_by_server: false,
    db_type: dbType,
    host: dbType === 'sqlite' ? '' : '127.0.0.1',
    port: defaultPortForDbType(dbType),
    database_name: dbType === 'sqlite' ? 'datasets/local.sqlite' : dbType === 'redis' ? '0' : 'simmock',
    username: dbType === 'sqlite' || dbType === 'redis' ? '' : 'root',
    secret_ref: dbType === 'sqlite' ? null : defaultDatasourceSecretRef(key),
    is_enabled: true,
  }
}

export function createDefaultBankSet(
  existingSlugs: Iterable<string> = [],
): BankVariableSetSpec {
  const slug = pickUniqueIdentifier('custom_set', existingSlugs, '_')
  return {
    slug,
    name: slug,
    description: '',
    is_builtin: false,
    variables: [],
    operations: [],
  }
}

export function createDefaultBankVariable(
  existingKeys: Iterable<string> = [],
): BankVariableSpec {
  const key = pickUniqueIdentifier('bank_var', existingKeys, '_')
  return {
    key,
    name: key,
    value: '',
    is_secret: false,
    source: 'manual',
  }
}

/**
 * Ensures editing or overwriting an existing secret variable never passes an empty string `""`
 * into `value` (Rust requires `value === null` when `is_secret === true` and callers only update
 * OS Keychain when the user explicitly supplies a non-empty secret).
 */
export function normalizeBankVariableForSave(
  existing: BankVariableSpec | null | undefined,
  incoming: BankVariableSpec,
): BankVariableSpec {
  const cleanKey = incoming.key.trim()
  const isSecret = Boolean(incoming.is_secret || (existing?.is_secret && incoming.is_secret !== false))
  return {
    key: cleanKey,
    name: incoming.name.trim() || cleanKey,
    value: isSecret ? null : (incoming.value ?? ''),
    is_secret: isSecret,
    source: incoming.source?.trim() || 'manual',
  }
}

/**
 * Determines whether saving a variable secret input should touch OS Keychain.
 * Returns `null` when untouched/blank so existing secrets are strictly preserved.
 */
export function resolveSecretInputForUpdate(rawInput: string | null | undefined): string | null {
  if (typeof rawInput !== 'string') return null
  return rawInput.length > 0 ? rawInput : null
}

export interface DependentBankOperationRef {
  setSlug: string
  setName: string
  opKey: string
  opName: string
}

export function findDependentOperationsForDatasource(
  sets: readonly BankVariableSetSpec[],
  datasourceKey: string,
): DependentBankOperationRef[] {
  const target = datasourceKey.trim()
  if (!target) return []
  const refs: DependentBankOperationRef[] = []
  for (const set of sets) {
    for (const op of set.operations ?? []) {
      if (op.op_type !== 'http_call' && op.datasource_key === target) {
        refs.push({
          setSlug: set.slug,
          setName: set.name || set.slug,
          opKey: op.key,
          opName: op.name || op.key,
        })
      }
    }
  }
  return refs
}

export function createDefaultBankOperation(
  opType: BankOperationType,
  datasourceKey: string,
  existingKeys: Iterable<string> = [],
): BankOperationSpec {
  const baseKey =
    opType === 'db_query'
      ? 'new_query'
      : opType === 'redis_cmd'
        ? 'new_redis_cmd'
        : 'new_http_call'
  const key = pickUniqueIdentifier(baseKey, existingKeys, '_')
  const suffix = key === baseKey ? '' : ` ${key.slice(baseKey.length + 1)}`
  const label =
    opType === 'db_query'
      ? 'SQL Query'
      : opType === 'redis_cmd'
        ? 'Redis Command'
        : 'HTTP Call'
  return {
    key,
    name: `${label}${suffix}`,
    op_type: opType,
    datasource_key: opType === 'http_call' ? '' : datasourceKey,
    sql_text: opType === 'db_query' ? 'SELECT 1 AS ok' : null,
    redis_command: opType === 'redis_cmd' ? 'GET' : null,
    redis_args: opType === 'redis_cmd' ? ['sample:key'] : null,
    http_config:
      opType === 'http_call'
        ? {
            method: 'GET',
            url: 'http://127.0.0.1:9000/api/health',
            headers: {},
            body: null,
            timeout_ms: 5000,
            follow_redirects: true,
          }
        : null,
    timeout_ms: 3000,
    max_rows: opType === 'db_query' ? 100 : null,
    is_write: false,
    capture_rules: [],
  }
}
