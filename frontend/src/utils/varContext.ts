import type {
  BankVariableSetSpec,
  EnvironmentScope,
  EnvironmentSpec,
  SimMockProjectEnvelope,
} from '../types/host.ts'
import type {
  VarSuggestBankEntry,
  VarSuggestEnvEntry,
  VarSuggestSetEntry,
} from './varSuggest.ts'

export interface WorkspaceVarCatalog {
  activeEnvSlug: string | null
  activeEnvName: string | null
  activeEnvScope: EnvironmentScope | null
  envVars: VarSuggestEnvEntry[]
  globalVars: VarSuggestBankEntry[]
  varSets: VarSuggestSetEntry[]
}

/**
 * Selects the active environment using the same precedence as Rust `select_environment`:
 * explicit active slug -> default environment -> first environment.
 */
export function resolveActiveEnvironment(
  project: SimMockProjectEnvelope | null | undefined,
  activeEnvSlug: string | null | undefined,
): EnvironmentSpec | null {
  if (!project || !project.environments.length) {
    return null
  }
  const slug = activeEnvSlug?.trim()
  if (slug) {
    const matched = project.environments.find((env) => env.slug === slug)
    if (matched) return matched
  }
  return project.environments.find((env) => env.is_default) ?? project.environments[0] ?? null
}

function formatEnvLabelWithScope(env: EnvironmentSpec): string {
  const base = (env.name || env.slug).trim()
  return `${base} [${env.scope}]`
}

function buildEnvVarsFromSpec(
  activeEnv: EnvironmentSpec | null,
  secretKeyCache: Record<string, string[]>,
): VarSuggestEnvEntry[] {
  if (!activeEnv) return []
  const envLabel = formatEnvLabelWithScope(activeEnv)
  const envMap = new Map<string, VarSuggestEnvEntry>()

  for (const variable of activeEnv.variables) {
    const key = variable.key.trim()
    if (!key) continue
    envMap.set(key, {
      key,
      envName: envLabel,
      description: variable.description?.trim() ? variable.description.trim() : null,
      valuePreview: variable.is_secret ? null : (variable.default_value ?? null),
      isSecret: Boolean(variable.is_secret),
    })
  }
  const cachedEnvSecrets = [
    ...(secretKeyCache[`env/${activeEnv.slug}`] ?? []),
    ...(secretKeyCache[`personal/env/${activeEnv.slug}`] ?? []),
  ]
  for (const secretKey of cachedEnvSecrets) {
    const key = secretKey.trim()
    if (!key) continue
    envMap.set(key, {
      key,
      envName: envLabel,
      description: envMap.get(key)?.description ?? null,
      valuePreview: null,
      isSecret: true,
    })
  }
  return Array.from(envMap.values())
}

function toSuggestSetEntry(
  set: BankVariableSetSpec,
  secretKeyCache: Record<string, string[]>,
): VarSuggestSetEntry {
  const varMap = new Map<string, VarSuggestBankEntry>()
  for (const bankVar of set.variables ?? []) {
    const symbol = (bankVar.name?.trim() || bankVar.key?.trim() || '').trim()
    if (!symbol) continue
    varMap.set(symbol, {
      name: symbol,
      description: bankVar.source?.trim() ? bankVar.source.trim() : null,
      source: bankVar.source?.trim() ? bankVar.source.trim() : null,
      valuePreview: bankVar.is_secret ? null : (bankVar.value ?? null),
      isSecret: Boolean(bankVar.is_secret),
    })
  }
  const canonicalSecrets = [
    ...(secretKeyCache[`personal/bank-set/${set.slug}`] ?? []),
    ...(secretKeyCache[`bank-set/${set.slug}`] ?? []),
    ...(set.slug === 'global' ? (secretKeyCache.bank ?? []) : []),
  ]
  for (const secretKey of canonicalSecrets) {
    const name = secretKey.trim()
    if (!name) continue
    varMap.set(name, {
      name,
      description: varMap.get(name)?.description ?? null,
      source: varMap.get(name)?.source ?? null,
      valuePreview: null,
      isSecret: true,
    })
  }
  return {
    slug: set.slug,
    name: set.name || set.slug,
    isBuiltin: Boolean(set.is_builtin || set.slug === 'global'),
    description: set.description?.trim() ? set.description.trim() : null,
    variables: Array.from(varMap.values()),
  }
}

/**
 * Collects orthogonal `env.*` (with `local`/`server` scope tag in `envName`) and
 * 3-level `vars.<set_slug>.<var>` metadata for autocomplete and hover preview.
 * SECURITY: Secret variables ONLY expose their key name and `isSecret: true`; plaintext values are never included.
 */
export function collectWorkspaceVarCatalog(
  project: SimMockProjectEnvelope | null | undefined,
  activeEnvSlug: string | null | undefined,
  secretKeyCache: Record<string, string[]> = {},
  extraSets: VarSuggestSetEntry[] = [],
  personalEnvs: EnvironmentSpec[] = [],
  personalSets: BankVariableSetSpec[] = [],
): WorkspaceVarCatalog {
  const cachedBankSecrets = secretKeyCache.bank ?? []

  if (!project) {
    const activeEnv = personalEnvs.length > 0
      ? (activeEnvSlug
          ? personalEnvs.find((e) => e.slug === activeEnvSlug) ?? personalEnvs.find((e) => e.is_default) ?? personalEnvs[0]
          : personalEnvs.find((e) => e.is_default) ?? personalEnvs[0])
      : null
    const envVars = buildEnvVarsFromSpec(activeEnv ?? null, secretKeyCache)
    const setMap = new Map<string, VarSuggestSetEntry>()
    for (const pSet of personalSets) {
      setMap.set(pSet.slug, toSuggestSetEntry(pSet, secretKeyCache))
    }
    for (const extra of extraSets) {
      if (!setMap.has(extra.slug)) {
        setMap.set(extra.slug, extra)
      }
    }
    const varSets = Array.from(setMap.values())
    const globalSet = varSets.find((s) => s.slug === 'global')
    return {
      activeEnvSlug: activeEnv?.slug ?? null,
      activeEnvName: activeEnv ? (activeEnv.name || activeEnv.slug) : null,
      activeEnvScope: activeEnv?.scope ?? null,
      envVars,
      globalVars: globalSet?.variables ?? [],
      varSets,
    }
  }

  const activeEnv = resolveActiveEnvironment(project, activeEnvSlug)
  const envVars = buildEnvVarsFromSpec(activeEnv, secretKeyCache)

  const setMap = new Map<string, VarSuggestSetEntry>()
  const projectSets = project.bank?.sets ?? []
  for (const bankSet of projectSets) {
    const slug = bankSet.slug.trim()
    if (!slug) continue
    setMap.set(slug, toSuggestSetEntry(bankSet, secretKeyCache))
  }
  if (!setMap.has('global')) {
    const globalEntries: VarSuggestBankEntry[] = cachedBankSecrets
      .map((s) => s.trim())
      .filter(Boolean)
      .map((name) => ({
        name,
        description: null,
        source: null,
        valuePreview: null,
        isSecret: true,
      }))
    setMap.set('global', {
      slug: 'global',
      name: 'global',
      isBuiltin: true,
      description: null,
      variables: globalEntries,
    })
  }
  for (const extra of extraSets) {
    const slug = extra.slug.trim()
    if (!slug) continue
    const existing = setMap.get(slug)
    if (!existing) {
      setMap.set(slug, extra)
      continue
    }
    const mergedVars = new Map(existing.variables.map((v) => [v.name, v]))
    for (const v of extra.variables) {
      if (!mergedVars.has(v.name)) mergedVars.set(v.name, v)
    }
    setMap.set(slug, { ...existing, variables: Array.from(mergedVars.values()) })
  }

  const varSets = Array.from(setMap.values()).sort((a, b) => {
    if (a.slug === 'global') return -1
    if (b.slug === 'global') return 1
    return a.slug.localeCompare(b.slug)
  })
  const globalSet = varSets.find((s) => s.slug === 'global')

  return {
    activeEnvSlug: activeEnv?.slug ?? null,
    activeEnvName: activeEnv ? (activeEnv.name || activeEnv.slug) : null,
    activeEnvScope: activeEnv?.scope ?? null,
    envVars,
    globalVars: globalSet?.variables ?? [],
    varSets,
  }
}
