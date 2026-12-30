import type {
  ImportDiagnostic,
  MultipartFieldSpec,
  PersonalRequestImportReport,
  ProtocolKind,
  RequestAuthSpec,
  RequestBodyMode,
  RequestKvItem,
  SavedRequestSpec,
  SkippedScriptReport,
} from '../types/host.ts'
import type { DesktopHostError } from '../types/host.ts'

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

function makeError(code: string, messageZh: string, messageEn: string): DesktopHostError {
  return { code, message_zh: messageZh, message_en: messageEn }
}

function isPureTemplateRef(value: string): boolean {
  const trimmed = value.trim()
  return (
    trimmed.startsWith('${') &&
    trimmed.endsWith('}') &&
    !trimmed.slice(2, -1).includes('${')
  )
}

function toUpperSnakeVar(raw: string, fallback: string): string {
  const cleaned = raw
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
  return cleaned || fallback
}

function extractDescription(value: unknown): string {
  if (typeof value === 'string') return value.trim()
  if (value && typeof value === 'object' && 'content' in value) {
    const content = (value as { content?: unknown }).content
    return typeof content === 'string' ? content.trim() : ''
  }
  return ''
}

function authKvValue(arr: unknown, key: string): string {
  if (!Array.isArray(arr)) return ''
  for (const entry of arr) {
    if (!entry || typeof entry !== 'object') continue
    const rec = entry as { key?: unknown; value?: unknown }
    if (typeof rec.key === 'string' && rec.key.toLowerCase() === key.toLowerCase()) {
      return typeof rec.value === 'string' ? rec.value : ''
    }
  }
  return ''
}

function isSensitiveHeader(name: string): boolean {
  const lower = name.trim().toLowerCase()
  return SENSITIVE_HEADER_NAMES.has(lower) || SECRET_NAME_RE.test(lower)
}

function defaultSettings() {
  return {
    timeout_ms: null,
    follow_redirects: true,
    max_redirects: null,
    max_response_bytes: null,
    insecure_tls: false,
    auto_decompress: true,
  }
}

export function looksLikePostmanCollection(raw: string): boolean {
  const trimmed = raw.replace(/^\uFEFF/, '').trim()
  if (!trimmed.startsWith('{')) return false
  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>
    return Boolean(
      parsed &&
        typeof parsed === 'object' &&
        parsed.info &&
        typeof parsed.info === 'object' &&
        Array.isArray(parsed.item),
    )
  } catch {
    return false
  }
}

export function parseDemoPostmanCollectionToRequests(
  raw: string,
): PersonalRequestImportReport {
  const trimmed = raw.replace(/^\uFEFF/, '').trim()
  if (!trimmed) {
    throw makeError(
      'protocol.empty_input',
      '导入内容为空，请提供有效的 Postman Collection JSON 数据',
      'Import input is empty; provide a valid Postman Collection JSON payload',
    )
  }
  if (trimmed.startsWith('<') && trimmed.includes('<jmeterTestPlan')) {
    throw makeError(
      'protocol.unsupported_jmx',
      '暂不支持直接导入 JMeter .jmx 文件',
      'Direct import of JMeter .jmx files is not supported',
    )
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err)
    throw makeError(
      'protocol.invalid_json',
      `无效的 JSON 内容：${msg}`,
      `Invalid JSON payload: ${msg}`,
    )
  }

  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    !('info' in parsed) ||
    !('item' in parsed) ||
    !Array.isArray((parsed as { item?: unknown }).item)
  ) {
    throw makeError(
      'protocol.invalid_postman_collection',
      '无效的 Postman Collection JSON：缺少 `info` 对象或 `item` 数组',
      'Invalid Postman Collection JSON: missing `info` object or `item` array',
    )
  }

  const root = parsed as Record<string, unknown>
  const info = root.info && typeof root.info === 'object' ? (root.info as Record<string, unknown>) : {}
  const collectionName =
    typeof info.name === 'string' && info.name.trim() ? info.name.trim() : 'Postman Collection'

  const directories: string[] = []
  const requests: SavedRequestSpec[] = []
  const diagnostics: ImportDiagnostic[] = []
  const skippedScripts: SkippedScriptReport[] = []
  let skippedItems = 0
  let seq = 1

  const emitScrubbed = (location: string) => {
    diagnostics.push({
      severity: 'warning',
      code: 'import.secret_scrubbed',
      message_zh: '检测到明文凭据或令牌，已自动脱敏为 `${vars.*}` 变量占位，请在环境变量或系统钥匙串中配置真实值',
      message_en: 'Plaintext credential or token detected and scrubbed to `${vars.*}`; configure real value in environments or OS Keychain',
      location,
    })
  }

  const convertAndScrub = (input: string, location: string): string => {
    let warnedDynamic = false
    let out = input.replace(/\{\{([^}]+)\}\}/g, (match, rawToken: string) => {
      const token = rawToken.trim()
      if (token.startsWith('$')) {
        if (!warnedDynamic) {
          warnedDynamic = true
          diagnostics.push({
            severity: 'info',
            code: 'import.dynamic_postman_var',
            message_zh: `检测到 Postman 动态变量 \`{{${token}}}\`，已保留占位，请按需改为 SimMock Faker 表达式`,
            message_en: `Detected Postman dynamic variable \`{{${token}}}\`; preserved placeholder for manual mapping to SimMock Faker`,
            location,
          })
        }
        return `{{${token}}}`
      }
      if (/^[A-Za-z0-9_.-]+$/.test(token)) {
        return `\${vars.${token}}`
      }
      return match
    })
    if (out.includes('smp_')) {
      const scrubbed = out.replace(/smp_[A-Za-z0-9_-]*/g, '${vars.SIMMOCK_TOKEN}')
      if (scrubbed !== out) {
        out = scrubbed
        emitScrubbed(location)
      }
    }
    return out
  }

  const maybeScrubKv = (key: string, value: string, location: string): string => {
    if (!value.trim() || isPureTemplateRef(value)) return value
    if (SECRET_NAME_RE.test(key)) {
      emitScrubbed(location)
      return `\${vars.${toUpperSnakeVar(key, 'SECRET_VALUE')}}`
    }
    return value
  }

  const pushDir = (dir: string) => {
    const clean = dir.trim().replace(/^\/+|\/+$/g, '')
    if (clean && !directories.includes(clean)) {
      directories.push(clean)
    }
  }

  const parseAuth = (authVal: unknown, location: string): RequestAuthSpec | null => {
    if (!authVal || typeof authVal !== 'object') return null
    const authObj = authVal as Record<string, unknown>
    const kind = typeof authObj.type === 'string' ? authObj.type.trim().toLowerCase() : ''
    if (!kind) return null
    if (kind === 'noauth') {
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
    if (kind === 'bearer') {
      const rawToken = convertAndScrub(authKvValue(authObj.bearer, 'token'), `${location}.auth.bearer`)
      const token =
        !rawToken.trim() || isPureTemplateRef(rawToken)
          ? rawToken
          : (emitScrubbed(`${location}.auth.bearer.token`), '${vars.BEARER_TOKEN}')
      return {
        kind: 'bearer',
        token,
        username: '',
        password: '',
        api_key_name: '',
        api_key_value: '',
        api_key_in: 'header',
      }
    }
    if (kind === 'basic') {
      const username = convertAndScrub(authKvValue(authObj.basic, 'username'), `${location}.auth.basic.username`)
      const rawPw = convertAndScrub(authKvValue(authObj.basic, 'password'), `${location}.auth.basic.password`)
      const password =
        !rawPw.trim() || isPureTemplateRef(rawPw)
          ? rawPw
          : (emitScrubbed(`${location}.auth.basic.password`), '${vars.BASIC_PASSWORD}')
      return {
        kind: 'basic',
        token: '',
        username,
        password,
        api_key_name: '',
        api_key_value: '',
        api_key_in: 'header',
      }
    }
    if (kind === 'apikey') {
      const apiKeyName = convertAndScrub(authKvValue(authObj.apikey, 'key'), `${location}.auth.apikey.key`)
      const rawVal = convertAndScrub(authKvValue(authObj.apikey, 'value'), `${location}.auth.apikey.value`)
      const apiKeyValue =
        !rawVal.trim() || isPureTemplateRef(rawVal)
          ? rawVal
          : (emitScrubbed(`${location}.auth.apikey.value`),
            `\${vars.${toUpperSnakeVar(apiKeyName, 'API_KEY')}}`)
      const loc = authKvValue(authObj.apikey, 'in').toLowerCase() === 'query' ? 'query' : 'header'
      return {
        kind: 'api_key',
        token: '',
        username: '',
        password: '',
        api_key_name: apiKeyName,
        api_key_value: apiKeyValue,
        api_key_in: loc,
      }
    }
    diagnostics.push({
      severity: 'warning',
      code: 'import.unsupported_auth_type',
      message_zh: `暂不支持的鉴权类型 \`${kind}\`，已忽略并需在请求头或鉴权面板中手动配置`,
      message_en: `Unsupported auth type \`${kind}\`; skipped for manual configuration`,
      location,
    })
    return null
  }

  const extractEvents = (eventVal: unknown, owner: string) => {
    if (!Array.isArray(eventVal)) return
    for (const ev of eventVal) {
      if (!ev || typeof ev !== 'object') continue
      const obj = ev as Record<string, unknown>
      const listen = typeof obj.listen === 'string' && obj.listen.trim() ? obj.listen.trim() : 'script'
      const scriptObj = obj.script && typeof obj.script === 'object' ? (obj.script as Record<string, unknown>) : null
      const exec = scriptObj?.exec
      const script = Array.isArray(exec)
        ? exec.filter((line): line is string => typeof line === 'string').join('\n')
        : typeof exec === 'string'
          ? exec
          : ''
      if (!script.trim()) continue
      const isPre = listen.toLowerCase() === 'prerequest'
      skippedScripts.push({
        api_name: owner,
        event: listen,
        script,
        suggestion_zh: isPre
          ? 'MengDeck 不执行 JS 脚本，请在「前后置步骤」中使用原生前置步骤或 `${vars.*}` 模板表达式替代。'
          : 'MengDeck 不执行 JS 脚本，请使用「断言」面板与「变量提取」规则替代原 Postman 测试与变量脚本。',
        suggestion_en: isPre
          ? 'MengDeck does not execute JS scripts; replace with native pre-steps or `${vars.*}` template expressions.'
          : 'MengDeck does not execute JS scripts; replace Postman test and variable scripts with native Assertions and Extractors.',
      })
    }
  }

  const splitUrl = (rawUrl: string, loc: string): { base: string; params: RequestKvItem[] } => {
    const noHash = rawUrl.trim().split('#')[0] ?? ''
    const qIdx = noHash.indexOf('?')
    const baseRaw = qIdx >= 0 ? noHash.slice(0, qIdx) : noHash
    const queryRaw = qIdx >= 0 ? noHash.slice(qIdx + 1) : ''
    const base = convertAndScrub(baseRaw, `${loc}.url`)
    const params: RequestKvItem[] = []
    if (queryRaw) {
      for (const part of queryRaw.split('&')) {
        if (!part) continue
        const eqIdx = part.indexOf('=')
        const rawK = eqIdx >= 0 ? part.slice(0, eqIdx) : part
        const rawV = eqIdx >= 0 ? part.slice(eqIdx + 1) : ''
        const key = convertAndScrub(rawK, `${loc}.query`)
        const val = maybeScrubKv(key, convertAndScrub(rawV, `${loc}.query.${key}`), `${loc}.query.${key}`)
        params.push({ key, value: val, enabled: true, description: '' })
      }
    }
    return { base, params }
  }

  const extractKv = (arr: unknown, loc: string, scrub: boolean): RequestKvItem[] => {
    if (!Array.isArray(arr)) return []
    const out: RequestKvItem[] = []
    for (const entry of arr) {
      if (!entry || typeof entry !== 'object') continue
      const obj = entry as Record<string, unknown>
      const rawKey = typeof obj.key === 'string' ? obj.key.trim() : ''
      if (!rawKey) continue
      const key = convertAndScrub(rawKey, loc)
      const rawVal = typeof obj.value === 'string' ? obj.value : ''
      let value = convertAndScrub(rawVal, `${loc}.${key}`)
      if (scrub) value = maybeScrubKv(key, value, `${loc}.${key}`)
      const desc = convertAndScrub(extractDescription(obj.description), `${loc}.${key}.desc`)
      out.push({ key, value, enabled: obj.disabled !== true, description: desc })
    }
    return out
  }

  const extractHeaders = (arr: unknown, loc: string): RequestKvItem[] => {
    if (!Array.isArray(arr)) return []
    const out: RequestKvItem[] = []
    for (const entry of arr) {
      if (!entry || typeof entry !== 'object') continue
      const obj = entry as Record<string, unknown>
      const rawKey = typeof obj.key === 'string' ? obj.key.trim() : ''
      if (!rawKey) continue
      const key = convertAndScrub(rawKey, `${loc}.headers`)
      let value = convertAndScrub(typeof obj.value === 'string' ? obj.value : '', `${loc}.headers.${key}`)
      if (isSensitiveHeader(key) && value.trim()) {
        if (key.toLowerCase() === 'authorization') {
          const bearerMatch = value.trim().match(/^bearer\s+(.+)$/i)
          if (bearerMatch) {
            if (!isPureTemplateRef(bearerMatch[1])) {
              value = 'Bearer ${vars.BEARER_TOKEN}'
              emitScrubbed(`${loc}.headers.${key}`)
            }
          } else if (!isPureTemplateRef(value)) {
            value = '${vars.AUTHORIZATION}'
            emitScrubbed(`${loc}.headers.${key}`)
          }
        } else if (!isPureTemplateRef(value)) {
          value = `\${vars.${toUpperSnakeVar(key, 'SECRET_VALUE')}}`
          emitScrubbed(`${loc}.headers.${key}`)
        }
      }
      const desc = convertAndScrub(extractDescription(obj.description), `${loc}.headers.${key}.desc`)
      out.push({ key, value, enabled: obj.disabled !== true, description: desc })
    }
    return out
  }

  const walk = (items: unknown[], currentDir: string, inheritedAuth: RequestAuthSpec | null) => {
    for (const itemVal of items) {
      if (!itemVal || typeof itemVal !== 'object') {
        skippedItems += 1
        continue
      }
      const itemObj = itemVal as Record<string, unknown>
      const hasRequest = itemObj.request !== undefined && itemObj.request !== null
      if (hasRequest) {
        const nameHint = typeof itemObj.name === 'string' && itemObj.name.trim() ? itemObj.name.trim() : ''
        const loc = nameHint || 'request'
        let protocol: ProtocolKind = 'http'
        let method = 'GET'
        let url = ''
        let params: RequestKvItem[] = []
        let pathParams: RequestKvItem[] = []
        let headers: RequestKvItem[] = []
        let bodyMode: RequestBodyMode = 'none'
        let bodyText = ''
        let multipartFields: MultipartFieldSpec[] = []
        let binaryFilePath = ''
        let graphqlQuery = ''
        let graphqlVariables = '{}'
        let auth: RequestAuthSpec = inheritedAuth
          ? { ...inheritedAuth }
          : {
              kind: 'none',
              token: '',
              username: '',
              password: '',
              api_key_name: '',
              api_key_value: '',
              api_key_in: 'header',
            }
        let reqDesc = ''

        if (typeof itemObj.request === 'string') {
          const split = splitUrl(itemObj.request, loc)
          url = split.base
          params = split.params
        } else if (typeof itemObj.request === 'object') {
          const reqObj = itemObj.request as Record<string, unknown>
          if (typeof reqObj.method === 'string' && reqObj.method.trim()) {
            method = reqObj.method.trim().toUpperCase()
          }
          if (typeof reqObj.url === 'string') {
            const split = splitUrl(reqObj.url, loc)
            url = split.base
            params = split.params
          } else if (reqObj.url && typeof reqObj.url === 'object') {
            const urlObj = reqObj.url as Record<string, unknown>
            params = extractKv(urlObj.query, `${loc}.query`, true)
            pathParams = extractKv(urlObj.variable, `${loc}.path`, false)
            if (typeof urlObj.raw === 'string' && urlObj.raw.trim()) {
              const split = splitUrl(urlObj.raw, loc)
              url = split.base
              if (params.length === 0 && split.params.length > 0) params = split.params
            } else {
              const proto = typeof urlObj.protocol === 'string' && urlObj.protocol.trim() ? urlObj.protocol.trim() : ''
              const host = Array.isArray(urlObj.host)
                ? urlObj.host.filter((s): s is string => typeof s === 'string').join('.')
                : typeof urlObj.host === 'string'
                  ? urlObj.host.trim()
                  : ''
              const port = typeof urlObj.port === 'string' && urlObj.port.trim() ? `:${urlObj.port.trim()}` : ''
              const p = Array.isArray(urlObj.path)
                ? urlObj.path.filter((s): s is string => typeof s === 'string').join('/')
                : typeof urlObj.path === 'string'
                  ? urlObj.path.replace(/^\/+/, '')
                  : ''
              const built = `${host ? `${proto ? `${proto}://` : 'https://'}${host}${port}` : ''}${p ? `/${p}` : ''}`
              url = convertAndScrub(built, `${loc}.url`)
            }
          }
          headers = extractHeaders(reqObj.header, loc)
          if (reqObj.auth !== undefined && reqObj.auth !== null) {
            const parsedAuth = parseAuth(reqObj.auth, loc)
            if (parsedAuth) auth = parsedAuth
          }
          reqDesc = extractDescription(reqObj.description)

          if (reqObj.body && typeof reqObj.body === 'object') {
            const bodyObj = reqObj.body as Record<string, unknown>
            const rawMode = typeof bodyObj.mode === 'string' ? bodyObj.mode.trim().toLowerCase() : ''
            if (rawMode === 'graphql' || (bodyObj.graphql && typeof bodyObj.graphql === 'object')) {
              protocol = 'graphql'
              if (!reqObj.method) method = 'POST'
              bodyMode = 'json'
              const gql = (bodyObj.graphql ?? {}) as Record<string, unknown>
              graphqlQuery = convertAndScrub(typeof gql.query === 'string' ? gql.query : '', `${loc}.graphql.query`)
              const rawVars = typeof gql.variables === 'string' && gql.variables.trim() ? gql.variables : '{}'
              graphqlVariables = convertAndScrub(rawVars, `${loc}.graphql.variables`)
            } else if (rawMode === 'raw') {
              const rawBody = typeof bodyObj.raw === 'string' ? bodyObj.raw : ''
              const opts = bodyObj.options as { raw?: { language?: string } } | undefined
              const lang = opts?.raw?.language?.toLowerCase() ?? ''
              if (lang === 'json' || lang === 'xml' || lang === 'html' || lang === 'javascript' || lang === 'text') {
                bodyMode = lang
              } else {
                const trimmedBody = rawBody.trim()
                bodyMode = !trimmedBody
                  ? 'none'
                  : (trimmedBody.startsWith('{') && trimmedBody.endsWith('}')) ||
                      (trimmedBody.startsWith('[') && trimmedBody.endsWith(']'))
                    ? 'json'
                    : 'text'
              }
              bodyText = convertAndScrub(rawBody, `${loc}.body`)
            } else if (rawMode === 'urlencoded' && Array.isArray(bodyObj.urlencoded)) {
              bodyMode = 'urlencoded'
              const pairs: string[] = []
              for (const row of bodyObj.urlencoded) {
                if (!row || typeof row !== 'object') continue
                const rec = row as Record<string, unknown>
                if (rec.disabled === true) continue
                const rawK = typeof rec.key === 'string' ? rec.key.trim() : ''
                if (!rawK) continue
                const key = convertAndScrub(rawK, `${loc}.urlencoded`)
                const val = maybeScrubKv(
                  key,
                  convertAndScrub(typeof rec.value === 'string' ? rec.value : '', `${loc}.urlencoded.${key}`),
                  `${loc}.urlencoded.${key}`,
                )
                pairs.push(`${key}=${val}`)
              }
              bodyText = pairs.join('&')
            } else if (rawMode === 'formdata' && Array.isArray(bodyObj.formdata)) {
              bodyMode = 'multipart'
              multipartFields = bodyObj.formdata
                .filter((row): row is Record<string, unknown> => Boolean(row && typeof row === 'object'))
                .map((row) => {
                  const key = convertAndScrub(typeof row.key === 'string' ? row.key.trim() : '', `${loc}.formdata`)
                  const isFile = typeof row.type === 'string' && row.type.toLowerCase() === 'file'
                  const filePath = isFile
                    ? convertAndScrub(
                        typeof row.src === 'string'
                          ? row.src
                          : Array.isArray(row.src)
                            ? String(row.src[0] ?? '')
                            : '',
                        `${loc}.formdata.src`,
                      )
                    : ''
                  const val = isFile
                    ? ''
                    : maybeScrubKv(
                        key,
                        convertAndScrub(typeof row.value === 'string' ? row.value : '', `${loc}.formdata.${key}`),
                        `${loc}.formdata.${key}`,
                      )
                  return {
                    key,
                    field_type: isFile ? 'file' : 'text',
                    value: val,
                    file_path: filePath,
                    content_type: typeof row.contentType === 'string' ? row.contentType.trim() : '',
                    enabled: row.disabled !== true,
                    description: convertAndScrub(extractDescription(row.description), `${loc}.formdata.desc`),
                  } satisfies MultipartFieldSpec
                })
                .filter((row) => Boolean(row.key))
            } else if (rawMode === 'file') {
              bodyMode = 'binary'
              const f = bodyObj.file as { src?: unknown } | undefined
              binaryFilePath =
                typeof f?.src === 'string' ? convertAndScrub(f.src, `${loc}.body.file`) : ''
            }
          }
        } else {
          skippedItems += 1
          continue
        }

        const name = nameHint || (url ? `${method} ${url}` : method)
        const description = convertAndScrub(
          extractDescription(itemObj.description) || reqDesc,
          `${name}.description`,
        )
        extractEvents(itemObj.event, name)
        requests.push({
          id: `req-postman-${seq++}`,
          name,
          directory_path: currentDir,
          sort_order: requests.length,
          protocol,
          method,
          url,
          params,
          path_params: pathParams,
          headers,
          disabled_auto_headers: [],
          body_mode: bodyMode,
          body_text: bodyText,
          multipart_fields: multipartFields,
          binary_file_path: binaryFilePath,
          auth,
          graphql_query: graphqlQuery,
          graphql_variables: graphqlVariables,
          graphql_operation_name: '',
          grpc_service: '',
          grpc_method: '',
          grpc_call_type: 'unary',
          grpc_message_json: '',
          grpc_metadata: [],
          ws_send_text: '',
          ws_frame_type: 'text',
          assertions: [],
          extract_rules: [],
          pre_steps: [],
          post_steps: [],
          settings: defaultSettings(),
          description,
        })
      } else if (Array.isArray(itemObj.item)) {
        const rawFolder = typeof itemObj.name === 'string' && itemObj.name.trim() ? itemObj.name.trim() : 'Folder'
        const safeFolder = rawFolder.replace(/[\/\\]/g, '-')
        const nextDir = currentDir ? `${currentDir}/${safeFolder}` : safeFolder
        pushDir(nextDir)
        const folderAuth =
          itemObj.auth !== undefined && itemObj.auth !== null
            ? parseAuth(itemObj.auth, nextDir)
            : inheritedAuth
        extractEvents(itemObj.event, nextDir)
        walk(itemObj.item, nextDir, folderAuth)
      } else {
        skippedItems += 1
      }
    }
  }

  const rootAuth = parseAuth(root.auth, collectionName)
  extractEvents(root.event, collectionName)
  walk(root.item as unknown[], '', rootAuth)

  return {
    collection_name: collectionName,
    requests,
    directories,
    diagnostics,
    skipped_scripts: skippedScripts,
    skipped_items: skippedItems,
  }
}
