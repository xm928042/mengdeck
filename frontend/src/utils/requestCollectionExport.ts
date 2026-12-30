import type {
  ImportDiagnostic,
  MultipartFieldSpec,
  PersonalRequestImportReport,
  ProtocolKind,
  RequestAuthSpec,
  RequestKvItem,
  RequestSettingsSpec,
  SavedRequestSpec,
} from '../types/host.ts'
import type { DesktopHostError } from '../types/host.ts'
import { cloneValue, createKvRow, defaultMethodForProtocol, type KvRow } from './apiDraft.ts'
import {
  generateCodeSnippet,
  getDefaultTargetIdForProtocol,
  type SnippetRequestState,
} from './codeSnippetGen.ts'
import { detectSuspectedPlaintextSecret, normalizeBodyMode } from './httpDebugHelpers.ts'
import {
  isSameOrDescendantDir,
  leafDirectoryName,
  normalizeDirectoryPath,
} from './requestTree.ts'

export type RequestExportFormat = 'postman' | 'mengdeck_requests' | 'curl'

export type RequestExportScope =
  | { kind: 'mock_project' }
  | { kind: 'all_requests' }
  | { kind: 'root_requests' }
  | { kind: 'directory'; dirPath: string }
  | { kind: 'single_request'; requestId: string }

export interface SelectedRequestExportSlice {
  collectionName: string
  baseDir: string
  requests: SavedRequestSpec[]
  relativeDirectories: string[]
}

export interface RequestExportResult {
  content: string
  filenameBase: string
  ext: string
  requestCount: number
  directoryCount: number
  scrubbedSecretCount: number
}

const POSTMAN_SCHEMA_URL =
  'https://schema.getpostman.com/json/collection/latest/collection.json'

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'cookie',
])

const SECRET_NAME_RE =
  /(secret|password|passwd|token|api[-_]?key|private[-_]?key|credential|auth|cookie|session)/i

const PLAINTEXT_SECRET_TOKEN_RE =
  /\b(smp_[A-Za-z0-9_-]{4,}|sk-[A-Za-z0-9_-]{6,}|gh[po]_[A-Za-z0-9]{6,}|glpat-[A-Za-z0-9_-]{6,}|xoxb-[A-Za-z0-9_-]{6,}|AIza[A-Za-z0-9_-]{12,}|AKIA[A-Z0-9]{12,}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)/g

const SUPPORTED_PROTOCOLS = new Set<ProtocolKind>([
  'http',
  'graphql',
  'sse',
  'websocket',
  'grpc',
])

function makeError(code: string, messageZh: string, messageEn: string): DesktopHostError {
  return { code, message_zh: messageZh, message_en: messageEn }
}

function defaultSettings(): RequestSettingsSpec {
  return {
    timeout_ms: null,
    follow_redirects: true,
    max_redirects: null,
    max_response_bytes: null,
    insecure_tls: false,
    auto_decompress: true,
  }
}

function defaultAuth(): RequestAuthSpec {
  return {
    kind: 'none',
    token: '',
    username: '',
    password: '',
    api_key_name: '',
    api_key_value: '',
    api_key_in: 'header',
  }
}

function isPureTemplateRef(value: string): boolean {
  const trimmed = value.trim()
  if (!trimmed) return false
  if (trimmed.startsWith('${') && trimmed.endsWith('}') && !trimmed.slice(2, -1).includes('${')) {
    return true
  }
  if (trimmed.startsWith('{{') && trimmed.endsWith('}}') && !trimmed.slice(2, -2).includes('{{')) {
    return true
  }
  return false
}

function toUpperSnakeVar(raw: string, fallback: string): string {
  const cleaned = raw
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
  return cleaned || fallback
}

function varsToPostmanTemplate(raw: string): string {
  return raw.replace(/\$\{\s*vars\.([A-Za-z0-9_.-]+)\s*\}/g, '{{$1}}')
}

function sanitizeFilenameBase(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/[^\p{L}\p{N}_-]+/gu, '-')
    .replace(/^-+|-+$/g, '')
  return cleaned || 'mengdeck-requests'
}

function scrubTextTokens(raw: string): { text: string; count: number } {
  if (!raw) return { text: raw, count: 0 }
  let count = 0
  const text = raw.replace(PLAINTEXT_SECRET_TOKEN_RE, (match, _grp, offset: number, src: string) => {
    const after = src.slice(offset + match.length)
    if (match.startsWith('smp_') && after.startsWith('${')) return match
    count += 1
    return '${vars.REDACTED_SECRET}'
  })
  return { text, count }
}

function stripBaseDir(rawDir: string, normBase: string): string {
  const clean = normalizeDirectoryPath(rawDir)
  if (!normBase) return clean
  if (clean === normBase) return ''
  return clean.startsWith(`${normBase}/`) ? clean.slice(normBase.length + 1) : clean
}

export function selectRequestsForExportScope(
  allRequests: SavedRequestSpec[],
  allDirectories: string[],
  scope: RequestExportScope,
  labels?: { allName?: string; rootName?: string },
): SelectedRequestExportSlice {
  const allName = labels?.allName?.trim() || 'mengdeck-requests'
  const rootName = labels?.rootName?.trim() || 'root-requests'

  if (scope.kind === 'mock_project' || scope.kind === 'all_requests') {
    const dirSet = new Set<string>()
    for (const d of allDirectories) {
      const clean = normalizeDirectoryPath(d)
      if (clean) dirSet.add(clean)
    }
    for (const r of allRequests) {
      const clean = normalizeDirectoryPath(r.directory_path)
      if (clean) dirSet.add(clean)
    }
    return {
      collectionName: allName,
      baseDir: '',
      requests: allRequests.map((r) => ({
        ...cloneValue(r),
        directory_path: normalizeDirectoryPath(r.directory_path),
      })),
      relativeDirectories: Array.from(dirSet),
    }
  }

  if (scope.kind === 'root_requests') {
    return {
      collectionName: rootName,
      baseDir: '',
      requests: allRequests
        .filter((r) => normalizeDirectoryPath(r.directory_path) === '')
        .map((r) => ({ ...cloneValue(r), directory_path: '' })),
      relativeDirectories: [],
    }
  }

  if (scope.kind === 'single_request') {
    const found = allRequests.find((r) => r.id === scope.requestId)
    if (!found) {
      return {
        collectionName: 'request',
        baseDir: '',
        requests: [],
        relativeDirectories: [],
      }
    }
    return {
      collectionName: found.name.trim() || 'request',
      baseDir: '',
      requests: [{ ...cloneValue(found), directory_path: '' }],
      relativeDirectories: [],
    }
  }

  // scope.kind === 'directory'
  const normBase = normalizeDirectoryPath(scope.dirPath)
  if (!normBase) {
    return selectRequestsForExportScope(allRequests, allDirectories, { kind: 'root_requests' }, labels)
  }

  const relDirSet = new Set<string>()
  for (const d of allDirectories) {
    const clean = normalizeDirectoryPath(d)
    if (clean && clean !== normBase && isSameOrDescendantDir(clean, normBase)) {
      const rel = stripBaseDir(clean, normBase)
      if (rel) relDirSet.add(rel)
    }
  }

  const matchedRequests: SavedRequestSpec[] = []
  for (const r of allRequests) {
    const rDir = normalizeDirectoryPath(r.directory_path)
    if (isSameOrDescendantDir(rDir, normBase)) {
      const rel = stripBaseDir(rDir, normBase)
      if (rel) relDirSet.add(rel)
      matchedRequests.push({
        ...cloneValue(r),
        directory_path: rel,
      })
    }
  }

  return {
    collectionName: leafDirectoryName(normBase) || allName,
    baseDir: normBase,
    requests: matchedRequests,
    relativeDirectories: Array.from(relDirSet),
  }
}

export function scrubRequestForExport(req: SavedRequestSpec): {
  request: SavedRequestSpec
  scrubbedCount: number
} {
  const cloned = cloneValue(req)
  let scrubbedCount = 0

  const scrubSensitiveHeaderItem = (item: RequestKvItem): RequestKvItem => {
    const key = item.key.trim()
    const lower = key.toLowerCase()
    const val = item.value ?? ''
    if (!val.trim() || isPureTemplateRef(val)) return item

    const isSensitive =
      SENSITIVE_HEADER_NAMES.has(lower) ||
      SECRET_NAME_RE.test(lower) ||
      detectSuspectedPlaintextSecret(val)
    if (!isSensitive) return item

    if (lower === 'authorization') {
      const bearer = val.trim().match(/^bearer\s+(.+)$/i)
      if (bearer) {
        if (isPureTemplateRef(bearer[1])) return item
        scrubbedCount += 1
        return { ...item, value: 'Bearer ${vars.AUTH_TOKEN}' }
      }
      const basic = val.trim().match(/^basic\s+(.+)$/i)
      if (basic) {
        if (isPureTemplateRef(basic[1])) return item
        scrubbedCount += 1
        return { ...item, value: 'Basic ${vars.BASIC_AUTH_CREDENTIALS}' }
      }
      scrubbedCount += 1
      return { ...item, value: '${vars.AUTHORIZATION}' }
    }

    scrubbedCount += 1
    return { ...item, value: `\${vars.${toUpperSnakeVar(key, 'SECRET_VALUE')}}` }
  }

  const scrubKvItem = (item: RequestKvItem): RequestKvItem => {
    const key = item.key.trim()
    const val = item.value ?? ''
    if (!val.trim() || isPureTemplateRef(val)) return item
    if (SECRET_NAME_RE.test(key) || detectSuspectedPlaintextSecret(val)) {
      scrubbedCount += 1
      return { ...item, value: `\${vars.${toUpperSnakeVar(key, 'SECRET_VALUE')}}` }
    }
    return item
  }

  if (cloned.auth) {
    const auth: RequestAuthSpec = { ...cloned.auth }
    if (auth.kind === 'bearer' && auth.token.trim() && !isPureTemplateRef(auth.token)) {
      auth.token = '${vars.AUTH_TOKEN}'
      scrubbedCount += 1
    } else if (auth.kind === 'basic' && auth.password.trim() && !isPureTemplateRef(auth.password)) {
      auth.password = '${vars.BASIC_PASSWORD}'
      scrubbedCount += 1
    } else if (
      auth.kind === 'api_key' &&
      auth.api_key_value.trim() &&
      !isPureTemplateRef(auth.api_key_value)
    ) {
      auth.api_key_value = `\${vars.${toUpperSnakeVar(auth.api_key_name, 'API_KEY')}}`
      scrubbedCount += 1
    }
    cloned.auth = auth
  }

  cloned.headers = (cloned.headers ?? []).map(scrubSensitiveHeaderItem)
  cloned.grpc_metadata = (cloned.grpc_metadata ?? []).map(scrubSensitiveHeaderItem)
  cloned.params = (cloned.params ?? []).map(scrubKvItem)
  if (cloned.path_params) {
    cloned.path_params = cloned.path_params.map(scrubKvItem)
  }
  if (cloned.multipart_fields) {
    cloned.multipart_fields = cloned.multipart_fields.map((field) => {
      if (field.field_type !== 'text') return field
      const val = field.value ?? ''
      if (!val.trim() || isPureTemplateRef(val)) return field
      if (SECRET_NAME_RE.test(field.key) || detectSuspectedPlaintextSecret(val)) {
        scrubbedCount += 1
        return {
          ...field,
          value: `\${vars.${toUpperSnakeVar(field.key, 'SECRET_VALUE')}}`,
        }
      }
      return field
    })
  }

  const bodyScrub = scrubTextTokens(cloned.body_text ?? '')
  cloned.body_text = bodyScrub.text
  scrubbedCount += bodyScrub.count

  const gqlVarsScrub = scrubTextTokens(cloned.graphql_variables ?? '')
  cloned.graphql_variables = gqlVarsScrub.text
  scrubbedCount += gqlVarsScrub.count

  const grpcMsgScrub = scrubTextTokens(cloned.grpc_message_json ?? '')
  cloned.grpc_message_json = grpcMsgScrub.text
  scrubbedCount += grpcMsgScrub.count

  const wsScrub = scrubTextTokens(cloned.ws_send_text ?? '')
  cloned.ws_send_text = wsScrub.text
  scrubbedCount += wsScrub.count

  return { request: cloned, scrubbedCount }
}

function buildPostmanAuth(auth?: RequestAuthSpec): Record<string, unknown> | undefined {
  if (!auth || auth.kind === 'none') return undefined
  if (auth.kind === 'bearer') {
    return {
      type: 'bearer',
      bearer: [{ key: 'token', value: varsToPostmanTemplate(auth.token), type: 'string' }],
    }
  }
  if (auth.kind === 'basic') {
    return {
      type: 'basic',
      basic: [
        { key: 'username', value: varsToPostmanTemplate(auth.username), type: 'string' },
        { key: 'password', value: varsToPostmanTemplate(auth.password), type: 'string' },
      ],
    }
  }
  if (auth.kind === 'api_key') {
    return {
      type: 'apikey',
      apikey: [
        { key: 'key', value: varsToPostmanTemplate(auth.api_key_name), type: 'string' },
        { key: 'value', value: varsToPostmanTemplate(auth.api_key_value), type: 'string' },
        { key: 'in', value: auth.api_key_in === 'query' ? 'query' : 'header', type: 'string' },
      ],
    }
  }
  return undefined
}

function buildPostmanBody(req: SavedRequestSpec): Record<string, unknown> | undefined {
  if (req.protocol === 'graphql') {
    return {
      mode: 'graphql',
      graphql: {
        query: varsToPostmanTemplate(req.graphql_query ?? ''),
        variables: varsToPostmanTemplate(req.graphql_variables || '{}'),
      },
    }
  }

  const mode = normalizeBodyMode(req.body_mode)
  if (mode === 'none') return undefined

  if (mode === 'urlencoded') {
    const fields = req.multipart_fields ?? []
    const urlencoded =
      fields.length > 0
        ? fields.map((f) => ({
            key: varsToPostmanTemplate(f.key),
            value: varsToPostmanTemplate(f.value),
            type: 'text',
            disabled: !f.enabled,
            ...(f.description ? { description: varsToPostmanTemplate(f.description) } : {}),
          }))
        : (req.body_text ?? '')
            .split('&')
            .filter(Boolean)
            .map((part) => {
              const eqIdx = part.indexOf('=')
              const k = eqIdx >= 0 ? part.slice(0, eqIdx) : part
              const v = eqIdx >= 0 ? part.slice(eqIdx + 1) : ''
              return {
                key: varsToPostmanTemplate(k),
                value: varsToPostmanTemplate(v),
                type: 'text',
              }
            })
    return { mode: 'urlencoded', urlencoded }
  }

  if (mode === 'multipart') {
    return {
      mode: 'formdata',
      formdata: (req.multipart_fields ?? []).map((f) =>
        f.field_type === 'file'
          ? {
              key: varsToPostmanTemplate(f.key),
              src: f.file_path,
              type: 'file',
              disabled: !f.enabled,
              ...(f.content_type ? { contentType: f.content_type } : {}),
              ...(f.description ? { description: varsToPostmanTemplate(f.description) } : {}),
            }
          : {
              key: varsToPostmanTemplate(f.key),
              value: varsToPostmanTemplate(f.value),
              type: 'text',
              disabled: !f.enabled,
              ...(f.content_type ? { contentType: f.content_type } : {}),
              ...(f.description ? { description: varsToPostmanTemplate(f.description) } : {}),
            },
      ),
    }
  }

  if (mode === 'binary') {
    return {
      mode: 'file',
      file: { src: req.binary_file_path ?? '' },
    }
  }

  const language =
    mode === 'json' || mode === 'xml' || mode === 'html' || mode === 'javascript' ? mode : 'text'
  return {
    mode: 'raw',
    raw: varsToPostmanTemplate(req.body_text ?? ''),
    options: { raw: { language } },
  }
}

function buildPostmanRequestItem(req: SavedRequestSpec): Record<string, unknown> {
  const baseUrl = varsToPostmanTemplate((req.url ?? '').trim())
  const query = (req.params ?? []).map((p) => ({
    key: varsToPostmanTemplate(p.key),
    value: varsToPostmanTemplate(p.value),
    disabled: !p.enabled,
    ...(p.description ? { description: varsToPostmanTemplate(p.description) } : {}),
  }))
  const variable = (req.path_params ?? []).map((p) => ({
    key: varsToPostmanTemplate(p.key),
    value: varsToPostmanTemplate(p.value),
    ...(p.description ? { description: varsToPostmanTemplate(p.description) } : {}),
  }))

  let rawUrl = baseUrl
  const enabledQuery = query.filter((q) => !q.disabled && q.key.trim())
  if (!rawUrl.includes('?') && enabledQuery.length > 0) {
    rawUrl = `${rawUrl}?${enabledQuery.map((q) => `${q.key}=${q.value}`).join('&')}`
  }

  const urlObj: Record<string, unknown> = { raw: rawUrl }
  if (query.length > 0) urlObj.query = query
  if (variable.length > 0) urlObj.variable = variable

  const header = (req.headers ?? []).map((h) => ({
    key: varsToPostmanTemplate(h.key),
    value: varsToPostmanTemplate(h.value),
    disabled: !h.enabled,
    ...(h.description ? { description: varsToPostmanTemplate(h.description) } : {}),
  }))

  const requestObj: Record<string, unknown> = {
    method: (req.method || defaultMethodForProtocol(req.protocol)).toUpperCase(),
    header,
    url: urlObj,
  }
  const authObj = buildPostmanAuth(req.auth)
  if (authObj) requestObj.auth = authObj
  const bodyObj = buildPostmanBody(req)
  if (bodyObj) requestObj.body = bodyObj
  if (req.description?.trim()) {
    requestObj.description = varsToPostmanTemplate(req.description.trim())
  }

  return {
    name: req.name.trim() || `${requestObj.method} ${req.url || '/'}`,
    request: requestObj,
  }
}

interface FolderNode {
  name: string
  children: Map<string, FolderNode>
  requests: Record<string, unknown>[]
}

function buildPostmanItemsTree(
  requests: SavedRequestSpec[],
  directories: string[],
): Record<string, unknown>[] {
  const root: FolderNode = { name: '', children: new Map(), requests: [] }

  const ensureFolder = (relPath: string): FolderNode => {
    const clean = normalizeDirectoryPath(relPath)
    if (!clean) return root
    let cursor = root
    for (const seg of clean.split('/')) {
      let next = cursor.children.get(seg)
      if (!next) {
        next = { name: seg, children: new Map(), requests: [] }
        cursor.children.set(seg, next)
      }
      cursor = next
    }
    return cursor
  }

  for (const dir of directories) {
    ensureFolder(dir)
  }
  for (const req of requests) {
    const folder = ensureFolder(req.directory_path)
    folder.requests.push(buildPostmanRequestItem(req))
  }

  const serialize = (node: FolderNode): Record<string, unknown>[] => {
    const out: Record<string, unknown>[] = []
    for (const child of node.children.values()) {
      out.push({ name: child.name, item: serialize(child) })
    }
    out.push(...node.requests)
    return out
  }

  return serialize(root)
}

function toKvRows(items?: RequestKvItem[]): KvRow[] {
  return (items ?? []).map((item) =>
    createKvRow(item.key, item.value, item.enabled, item.description || undefined),
  )
}

function buildSnippetState(req: SavedRequestSpec): SnippetRequestState {
  return {
    url: req.url,
    method: (req.method || defaultMethodForProtocol(req.protocol)).toUpperCase(),
    protocol: req.protocol,
    params: toKvRows(req.params),
    pathParams: toKvRows(req.path_params),
    headers: toKvRows(req.headers),
    disabledAutoHeaders: [...(req.disabled_auto_headers ?? [])],
    bodyMode: normalizeBodyMode(req.body_mode),
    bodyText: req.body_text ?? '',
    multipartFields: cloneValue(req.multipart_fields ?? []),
    binaryFilePath: req.binary_file_path ?? '',
    auth: cloneValue(req.auth ?? defaultAuth()),
    settings: cloneValue(req.settings ?? defaultSettings()),
    graphqlQuery: req.graphql_query ?? '',
    graphqlVariables: req.graphql_variables ?? '{}',
    graphqlOperationName: req.graphql_operation_name ?? '',
    grpcService: req.grpc_service ?? '',
    grpcMethod: req.grpc_method ?? '',
    grpcCallType: req.grpc_call_type ?? 'unary',
    grpcMessageJson: req.grpc_message_json ?? '{}',
    grpcMetadata: toKvRows(req.grpc_metadata),
    wsSendText: req.ws_send_text ?? '',
    wsFrameType: req.ws_frame_type ?? 'text',
  }
}

export function exportRequestsCollection(
  allRequests: SavedRequestSpec[],
  allDirectories: string[],
  scope: RequestExportScope,
  format: RequestExportFormat,
  labels?: { allName?: string; rootName?: string },
): RequestExportResult {
  const slice = selectRequestsForExportScope(allRequests, allDirectories, scope, labels)
  const scrubbedRequests: SavedRequestSpec[] = []
  let scrubbedSecretCount = 0

  for (const req of slice.requests) {
    const res = scrubRequestForExport(req)
    scrubbedRequests.push(res.request)
    scrubbedSecretCount += res.scrubbedCount
  }

  const filenameBase = sanitizeFilenameBase(slice.collectionName)

  if (format === 'postman') {
    const collection = {
      info: {
        name: slice.collectionName,
        schema: POSTMAN_SCHEMA_URL,
      },
      item: buildPostmanItemsTree(scrubbedRequests, slice.relativeDirectories),
    }
    return {
      content: JSON.stringify(collection, null, 2),
      filenameBase,
      ext: 'postman_collection.json',
      requestCount: scrubbedRequests.length,
      directoryCount: slice.relativeDirectories.length,
      scrubbedSecretCount,
    }
  }

  if (format === 'mengdeck_requests') {
    const bundle = {
      format: 'mengdeck-requests',
      name: slice.collectionName,
      exported_at: new Date().toISOString(),
      directories: slice.relativeDirectories,
      requests: scrubbedRequests,
    }
    return {
      content: JSON.stringify(bundle, null, 2),
      filenameBase,
      ext: 'mengdeck-requests.json',
      requestCount: scrubbedRequests.length,
      directoryCount: slice.relativeDirectories.length,
      scrubbedSecretCount,
    }
  }

  // format === 'curl'
  const blocks = scrubbedRequests.map((req) => {
    const label = req.directory_path ? `${req.directory_path}/${req.name}` : req.name
    const snippet = generateCodeSnippet(
      buildSnippetState(req),
      getDefaultTargetIdForProtocol(req.protocol),
      { resolveVariables: false },
    )
    return scrubbedRequests.length > 1 ? `# ${label}\n${snippet.code}` : snippet.code
  })
  return {
    content: blocks.join('\n\n'),
    filenameBase,
    ext: 'curl.sh',
    requestCount: scrubbedRequests.length,
    directoryCount: slice.relativeDirectories.length,
    scrubbedSecretCount,
  }
}

export function looksLikeMengdeckRequestsBundle(raw: string): boolean {
  const trimmed = raw.replace(/^\uFEFF/, '').trim()
  if (!trimmed.startsWith('{')) return false
  try {
    const parsed = JSON.parse(trimmed) as unknown
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return false
    const obj = parsed as Record<string, unknown>
    return obj.format === 'mengdeck-requests' && Array.isArray(obj.requests)
  } catch {
    return false
  }
}

function normalizeKvArray(raw: unknown): RequestKvItem[] {
  if (!Array.isArray(raw)) return []
  const out: RequestKvItem[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue
    const rec = item as Record<string, unknown>
    out.push({
      key: typeof rec.key === 'string' ? rec.key : '',
      value: typeof rec.value === 'string' ? rec.value : '',
      enabled: rec.enabled !== false,
      description: typeof rec.description === 'string' ? rec.description : '',
    })
  }
  return out
}

function normalizeMultipartArray(raw: unknown): MultipartFieldSpec[] {
  if (!Array.isArray(raw)) return []
  const out: MultipartFieldSpec[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue
    const rec = item as Record<string, unknown>
    out.push({
      key: typeof rec.key === 'string' ? rec.key : '',
      field_type: rec.field_type === 'file' ? 'file' : 'text',
      value: typeof rec.value === 'string' ? rec.value : '',
      file_path: typeof rec.file_path === 'string' ? rec.file_path : '',
      content_type: typeof rec.content_type === 'string' ? rec.content_type : '',
      enabled: rec.enabled !== false,
      description: typeof rec.description === 'string' ? rec.description : '',
    })
  }
  return out
}

export function parseMengdeckRequestsBundle(raw: string): PersonalRequestImportReport {
  const trimmed = raw.replace(/^\uFEFF/, '').trim()
  if (!trimmed) {
    throw makeError(
      'protocol.empty_input',
      '导入内容为空，请提供有效的 MengDeck 请求集合 JSON 数据',
      'Import input is empty; provide a valid MengDeck requests bundle JSON payload',
    )
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch (err) {
    throw makeError(
      'protocol.invalid_json',
      `无效的 JSON 内容：${String(err)}`,
      `Invalid JSON payload: ${String(err)}`,
    )
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw makeError(
      'protocol.invalid_mengdeck_requests_bundle',
      '无法识别为 MengDeck 请求集合 JSON（缺少 format 或 requests 数组）',
      'Invalid MengDeck requests bundle JSON (missing format or requests array)',
    )
  }

  const root = parsed as Record<string, unknown>
  if (root.format !== 'mengdeck-requests' || !Array.isArray(root.requests)) {
    throw makeError(
      'protocol.invalid_mengdeck_requests_bundle',
      '无法识别为 MengDeck 请求集合 JSON（format 须为 mengdeck-requests 且包含 requests 数组）',
      'Invalid MengDeck requests bundle JSON (format must be mengdeck-requests with a requests array)',
    )
  }

  const collectionName =
    typeof root.name === 'string' && root.name.trim() ? root.name.trim() : 'MengDeck Requests'

  const dirSet = new Set<string>()
  if (Array.isArray(root.directories)) {
    for (const d of root.directories) {
      if (typeof d === 'string') {
        const clean = normalizeDirectoryPath(d)
        if (clean) dirSet.add(clean)
      }
    }
  }

  const requests: SavedRequestSpec[] = []
  const diagnostics: ImportDiagnostic[] = []
  let skippedItems = 0

  for (let idx = 0; idx < root.requests.length; idx += 1) {
    const rawItem = root.requests[idx]
    if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
      skippedItems += 1
      continue
    }
    const rec = rawItem as Record<string, unknown>
    const protoCandidate =
      typeof rec.protocol === 'string' ? (rec.protocol.trim().toLowerCase() as ProtocolKind) : 'http'
    const protocol: ProtocolKind = SUPPORTED_PROTOCOLS.has(protoCandidate) ? protoCandidate : 'http'
    const method =
      typeof rec.method === 'string' && rec.method.trim()
        ? rec.method.trim().toUpperCase()
        : defaultMethodForProtocol(protocol)
    const dir = typeof rec.directory_path === 'string' ? normalizeDirectoryPath(rec.directory_path) : ''
    if (dir) dirSet.add(dir)

    const rawAuth = rec.auth && typeof rec.auth === 'object' ? (rec.auth as Record<string, unknown>) : null
    const authKind =
      rawAuth?.kind === 'bearer' || rawAuth?.kind === 'basic' || rawAuth?.kind === 'api_key'
        ? rawAuth.kind
        : 'none'

    const spec: SavedRequestSpec = {
      id:
        typeof rec.id === 'string' && rec.id.trim()
          ? rec.id.trim()
          : `req-bundle-${Date.now()}-${idx}`,
      name:
        typeof rec.name === 'string' && rec.name.trim()
          ? rec.name.trim()
          : `${method} ${typeof rec.url === 'string' ? rec.url : '/'}`,
      directory_path: dir,
      sort_order: typeof rec.sort_order === 'number' ? rec.sort_order : requests.length,
      protocol,
      method,
      url: typeof rec.url === 'string' ? rec.url : '',
      params: normalizeKvArray(rec.params),
      path_params: normalizeKvArray(rec.path_params),
      headers: normalizeKvArray(rec.headers),
      disabled_auto_headers: Array.isArray(rec.disabled_auto_headers)
        ? rec.disabled_auto_headers.filter((h): h is string => typeof h === 'string')
        : [],
      body_mode: normalizeBodyMode(typeof rec.body_mode === 'string' ? rec.body_mode : 'none'),
      body_text: typeof rec.body_text === 'string' ? rec.body_text : '',
      multipart_fields: normalizeMultipartArray(rec.multipart_fields),
      binary_file_path: typeof rec.binary_file_path === 'string' ? rec.binary_file_path : '',
      auth: {
        kind: authKind,
        token: typeof rawAuth?.token === 'string' ? rawAuth.token : '',
        username: typeof rawAuth?.username === 'string' ? rawAuth.username : '',
        password: typeof rawAuth?.password === 'string' ? rawAuth.password : '',
        api_key_name: typeof rawAuth?.api_key_name === 'string' ? rawAuth.api_key_name : '',
        api_key_value: typeof rawAuth?.api_key_value === 'string' ? rawAuth.api_key_value : '',
        api_key_in: rawAuth?.api_key_in === 'query' ? 'query' : 'header',
      },
      graphql_query: typeof rec.graphql_query === 'string' ? rec.graphql_query : '',
      graphql_variables: typeof rec.graphql_variables === 'string' ? rec.graphql_variables : '{}',
      graphql_operation_name:
        typeof rec.graphql_operation_name === 'string' ? rec.graphql_operation_name : '',
      grpc_service: typeof rec.grpc_service === 'string' ? rec.grpc_service : '',
      grpc_method: typeof rec.grpc_method === 'string' ? rec.grpc_method : '',
      grpc_call_type:
        rec.grpc_call_type === 'server_streaming' ||
        rec.grpc_call_type === 'client_streaming' ||
        rec.grpc_call_type === 'bidi_streaming'
          ? rec.grpc_call_type
          : 'unary',
      grpc_message_json: typeof rec.grpc_message_json === 'string' ? rec.grpc_message_json : '{}',
      grpc_metadata: normalizeKvArray(rec.grpc_metadata),
      ws_send_text: typeof rec.ws_send_text === 'string' ? rec.ws_send_text : '',
      ws_frame_type: rec.ws_frame_type === 'binary' ? 'binary' : 'text',
      assertions: Array.isArray(rec.assertions)
        ? cloneValue(rec.assertions as SavedRequestSpec['assertions'])
        : [],
      extract_rules: Array.isArray(rec.extract_rules)
        ? cloneValue(rec.extract_rules as NonNullable<SavedRequestSpec['extract_rules']>)
        : [],
      pre_steps: Array.isArray(rec.pre_steps)
        ? cloneValue(rec.pre_steps as NonNullable<SavedRequestSpec['pre_steps']>)
        : [],
      post_steps: Array.isArray(rec.post_steps)
        ? cloneValue(rec.post_steps as NonNullable<SavedRequestSpec['post_steps']>)
        : [],
      settings:
        rec.settings && typeof rec.settings === 'object'
          ? {
              ...defaultSettings(),
              ...(rec.settings as Partial<RequestSettingsSpec>),
            }
          : defaultSettings(),
      description: typeof rec.description === 'string' ? rec.description : '',
    }

    const scrubbed = scrubRequestForExport(spec)
    if (scrubbed.scrubbedCount > 0) {
      diagnostics.push({
        severity: 'warning',
        code: 'import.secret_scrubbed',
        message_zh: `检测到「${spec.name}」包含 ${scrubbed.scrubbedCount} 处明文敏感凭据，已自动脱敏为变量占位`,
        message_en: `Scrubbed ${scrubbed.scrubbedCount} plaintext secret(s) in "${spec.name}" to variable placeholders`,
        location: spec.name,
      })
    }
    requests.push(scrubbed.request)
  }

  return {
    collection_name: collectionName,
    requests,
    directories: Array.from(dirSet),
    diagnostics,
    skipped_scripts: [],
    skipped_items: skippedItems,
  }
}
