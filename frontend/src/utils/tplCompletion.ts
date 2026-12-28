import { i18n } from '../i18n/index.ts'

const tr = (key: string, named?: Record<string, unknown>): string =>
  i18n.global.t(key, named ?? {}) as string

export interface BankVarMeta {
  name: string
  description?: string | null
  source?: string | null
  isSecret?: boolean
}

export interface BankVarSetMeta {
  slug: string
  name: string
  description?: string | null
  isBuiltin?: boolean
  variables: BankVarMeta[]
}

export interface EnvVarMeta {
  key: string
  envName?: string
  scope?: 'local' | 'server'
  description?: string | null
  isSecret?: boolean
}

export interface PlainRange {
  startLineNumber: number
  startColumn: number
  endLineNumber: number
  endColumn: number
}

export type SeedKind = 'Function' | 'Field' | 'Variable'

export interface CompletionSeed {
  label: string
  kind: SeedKind
  insertText: string
  detail?: string
  documentation?: string
  filterText?: string
  sortText?: string
}

export const GLOBAL_VAR_PREFIX = 'vars.global.'
export const ENV_VAR_PREFIX = 'env.'

export type VarsMatch =
  | { level: 'namespace'; typed: string }
  | { level: 'members'; setSlug: string; typed: string }

function trailingTokenAt(inner: string): { token: string; start: number } {
  const m = /([a-zA-Z_][a-zA-Z0-9_.]*)$/.exec(inner)
  return m ? { token: m[1], start: m.index } : { token: '', start: -1 }
}

function isIdentFragment(s: string): boolean {
  return s === '' || /^[a-zA-Z0-9_]*$/.test(s)
}

export function matchVarsPrefix(inner: string): VarsMatch | null {
  const { token, start } = trailingTokenAt(inner)
  if (!/^vars(\.|$)/.test(token)) return null
  if (start > 0 && inner[start - 1] === '.') return null

  const rest = token.slice(4)
  if (rest === '' || rest === '.') {
    return { level: 'namespace', typed: '' }
  }
  if (!rest.startsWith('.')) return null

  const afterVars = rest.slice(1)
  const dotIdx = afterVars.indexOf('.')
  if (dotIdx < 0) {
    if (!isIdentFragment(afterVars)) return null
    return { level: 'namespace', typed: afterVars }
  }

  const setSlug = afterVars.slice(0, dotIdx)
  const typed = afterVars.slice(dotIdx + 1)
  if (!setSlug || !isIdentFragment(typed)) return null
  return { level: 'members', setSlug, typed }
}

export function buildVarsNamespaceSeeds(
  token: string,
  varSets: BankVarSetMeta[] = [{ slug: 'global', name: 'global', isBuiltin: true, variables: [] }],
): CompletionSeed[] {
  const sets = varSets.length > 0
    ? varSets
    : [{ slug: 'global', name: 'global', isBuiltin: true, variables: [] }]
  const needsDot = token === 'vars'
  return sets.map((set, idx) => ({
    label: set.slug,
    kind: 'Field' as const,
    insertText: needsDot ? `.${set.slug}` : set.slug,
    detail: set.slug === 'global'
      ? tr('tplCompletion.nsGlobalDetail')
      : tr('tplCompletion.nsVarSetDetail'),
    documentation: set.slug === 'global'
      ? tr('tplCompletion.nsGlobalDoc')
      : tr('tplCompletion.nsVarSetDoc'),
    filterText: set.slug,
    sortText: `${set.slug === 'global' ? '0' : String(idx + 1).padStart(2, '0')}_${set.slug}`,
  }))
}

export function buildEnvVarSeeds(
  vars: EnvVarMeta[],
  typed: string,
  token = 'env.',
): CompletionSeed[] {
  const out: CompletionSeed[] = []
  const typedLower = typed.toLowerCase()
  const needsDot = token === 'env'
  for (const v of vars) {
    if (typedLower && !v.key.toLowerCase().startsWith(typedLower)) continue
    const scopeTag = v.scope ? `[${v.scope}]` : ''
    const baseDetail = v.isSecret
      ? tr('varSuggest.secretMasked')
      : (v.description?.trim() || (v.envName ? tr('varSuggest.envSource', { name: v.envName }) : tr('varSuggest.badgeEnv')))
    out.push({
      label: v.key,
      kind: 'Variable',
      insertText: needsDot ? `.${v.key}` : v.key,
      detail: scopeTag && !baseDetail.includes(scopeTag) ? `${baseDetail} ${scopeTag}` : baseDetail,
      filterText: v.key,
      sortText: `0_env_${v.key}`,
    })
  }
  return out
}

export function buildDirectGlobalVarSeeds(
  vars: BankVarMeta[],
  typed: string,
  token = 'vars.',
  excludeKeys?: Set<string>,
): CompletionSeed[] {
  const out: CompletionSeed[] = []
  const typedLower = typed.toLowerCase()
  const needsDot = token === 'vars'
  for (const v of vars) {
    if (excludeKeys?.has(v.name)) continue
    if (typedLower && !v.name.toLowerCase().startsWith(typedLower)) continue
    const desc = v.isSecret ? tr('varSuggest.secretMasked') : v.description?.trim()
    out.push({
      label: v.name,
      kind: 'Variable',
      insertText: needsDot ? `.${v.name}` : v.name,
      detail:
        desc ||
        (v.source === 'auto'
          ? tr('tplCompletion.globalFromWriteback')
          : tr('tplCompletion.globalPlain')),
      documentation: v.isSecret ? undefined : (desc || undefined),
      filterText: v.name,
      sortText: `1_global_${v.name}`,
    })
  }
  return out
}

export function buildVarSetMemberSeeds(
  vars: BankVarMeta[],
  typed: string,
): CompletionSeed[] {
  const out: CompletionSeed[] = []
  for (const v of vars) {
    if (typed && !v.name.startsWith(typed)) continue
    out.push({
      label: v.name,
      kind: 'Variable',
      insertText: v.name,
      detail: v.isSecret
        ? tr('varSuggest.secretMasked')
        : (v.description?.trim() || tr('tplCompletion.varSetVarDetail')),
      filterText: v.name,
      sortText: `0_${v.name}`,
    })
  }
  return out
}

/**
 * Builds root-level `${...}` variable suggestions exposing orthogonal `env.*`
 * (with `local`/`server` scope tags) and 3-level `vars.<set_slug>.<var>` entries.
 */
export function buildRootTemplateVarSeeds(
  envVars: EnvVarMeta[],
  globalVars: BankVarMeta[],
  varSets: BankVarSetMeta[],
  typed: string,
): CompletionSeed[] {
  const out: CompletionSeed[] = []
  const seen = new Set<string>()
  const needle = (typed || '').toLowerCase()

  const matches = (candidate: string): boolean =>
    !needle || candidate.toLowerCase().includes(needle)

  for (const v of envVars) {
    const expr = `env.${v.key}`
    if (seen.has(expr) || !matches(expr)) continue
    seen.add(expr)
    const scopeTag = v.scope ? `[${v.scope}]` : ''
    const baseDetail = v.isSecret
      ? tr('varSuggest.secretMasked')
      : (v.description?.trim() || (v.envName ? tr('varSuggest.envSource', { name: v.envName }) : tr('varSuggest.badgeEnv')))
    out.push({
      label: expr,
      kind: 'Variable',
      insertText: expr,
      detail: scopeTag && !baseDetail.includes(scopeTag) ? `${baseDetail} ${scopeTag}` : baseDetail,
      filterText: expr,
      sortText: `00_${v.key}`,
    })
  }

  for (const set of varSets) {
    for (const v of set.variables) {
      const expr = `vars.${set.slug}.${v.name}`
      if (seen.has(expr) || !matches(expr)) continue
      seen.add(expr)
      const desc = v.isSecret
        ? tr('varSuggest.secretMasked')
        : (v.description?.trim() || (set.slug === 'global' ? tr('tplCompletion.globalPlain') : tr('tplCompletion.varSetVarDetail')))
      out.push({
        label: expr,
        kind: 'Variable',
        insertText: expr,
        detail: desc,
        filterText: expr,
        sortText: `${set.slug === 'global' ? '01' : '02'}_${set.slug}_${v.name}`,
      })
    }
  }

  for (const v of globalVars) {
    const desc = v.isSecret
      ? tr('varSuggest.secretMasked')
      : (v.description?.trim() || tr('tplCompletion.globalPlain'))
    const nsExpr = `vars.global.${v.name}`
    if (!seen.has(nsExpr) && matches(nsExpr)) {
      seen.add(nsExpr)
      out.push({
        label: nsExpr,
        kind: 'Variable',
        insertText: nsExpr,
        detail: desc,
        filterText: nsExpr,
        sortText: `01_global_${v.name}`,
      })
    }
  }

  return out
}

export function buildGlobalVarSeeds(vars: BankVarMeta[], typed: string): CompletionSeed[] {
  const out: CompletionSeed[] = []
  for (const v of vars) {
    if (typed && !v.name.startsWith(typed)) continue
    const desc = v.description?.trim()
    out.push({
      label: v.name,
      kind: 'Variable',
      insertText: v.name,
      detail:
        desc ||
        (v.source === 'auto'
          ? tr('tplCompletion.globalFromWriteback')
          : tr('tplCompletion.globalPlain')),
      documentation: desc || undefined,
      filterText: v.name,
      sortText: `${v.source === 'auto' ? '1' : '0'}_${v.name}`,
    })
  }
  out.sort((a, b) => {
    const x = a.sortText ?? ''
    const y = b.sortText ?? ''
    return x < y ? -1 : x > y ? 1 : 0
  })
  return out
}

export function memberExprAt(inner: string): string {
  const m = /([a-zA-Z_$][\w$]*(?:\.[\w$]*)*)$/.exec(inner)
  return m ? m[1] : ''
}

export function typedReplaceRange(lineNumber: number, column: number, typed: string): PlainRange {
  const startColumn = Math.max(1, column - typed.length)
  return {
    startLineNumber: lineNumber,
    startColumn,
    endLineNumber: lineNumber,
    endColumn: column,
  }
}
