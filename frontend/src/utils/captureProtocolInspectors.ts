import type { CaptureEntryDetail } from '../types/host.ts'

export interface SseEventItem {
  seq: number
  event: string
  id: string
  retry: number | null
  data: string
  jsonData: Record<string, unknown> | null
}

export interface LlmToolCallPreview {
  name: string
  args: string
}

export interface LlmStreamSummary {
  provider: 'openai' | 'anthropic' | 'gemini'
  model: string | null
  assembledText: string
  assembledReasoning: string
  toolCalls: LlmToolCallPreview[]
  finishReason: string | null
  promptTokens: number | null
  completionTokens: number | null
  totalTokens: number | null
}

export interface SseStreamAnalysis {
  isSse: boolean
  events: SseEventItem[]
  truncatedCount: number
  llm: LlmStreamSummary | null
}

export interface GraphQlCaptureAnalysis {
  operationType: 'query' | 'mutation' | 'subscription' | 'unknown'
  operationName: string | null
  query: string
  variablesJson: string | null
  responseErrorsCount: number
  hasResponseData: boolean
}

const MAX_SSE_EVENTS = 500

function getHeaderCi(headers: Record<string, string> | undefined, key: string): string {
  if (!headers) return ''
  const target = key.toLowerCase()
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v
  }
  return ''
}

function asRecord(val: unknown): Record<string, unknown> | null {
  return val && typeof val === 'object' && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : null
}

function asNumber(val: unknown): number | null {
  return typeof val === 'number' && Number.isFinite(val) ? val : null
}

/** Parses W3C `text/event-stream` responses and detects/assembles OpenAI, Anthropic, and Gemini streams. */
export function parseSseStream(
  body: string,
  responseHeaders?: Record<string, string>,
): SseStreamAnalysis {
  const ct = getHeaderCi(responseHeaders, 'content-type').toLowerCase()
  const looksSseByHeader = ct.includes('text/event-stream')
  const normalized = body.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
  const looksSseByBody = /(?:^|\n)(?:event|data|id):/.test(normalized)
  if (!normalized.trim() || (!looksSseByHeader && !looksSseByBody)) {
    return { isSse: looksSseByHeader, events: [], truncatedCount: 0, llm: null }
  }

  const blocks = normalized.split(/\n\n+/)
  const allEvents: SseEventItem[] = []
  let seq = 0

  for (const block of blocks) {
    if (!block.trim()) continue
    let eventName = 'message'
    let id = ''
    let retry: number | null = null
    const dataLines: string[] = []
    let hasField = false

    for (const line of block.split('\n')) {
      if (!line || line.startsWith(':')) continue
      const colonIdx = line.indexOf(':')
      const field = colonIdx >= 0 ? line.slice(0, colonIdx).trim() : line.trim()
      const rawVal = colonIdx >= 0 ? line.slice(colonIdx + 1) : ''
      const value = rawVal.startsWith(' ') ? rawVal.slice(1) : rawVal

      if (field === 'event') {
        eventName = value
        hasField = true
      } else if (field === 'data') {
        dataLines.push(value)
        hasField = true
      } else if (field === 'id') {
        id = value
        hasField = true
      } else if (field === 'retry') {
        const parsed = Number.parseInt(value, 10)
        if (Number.isFinite(parsed) && parsed >= 0) retry = parsed
        hasField = true
      }
    }

    if (!hasField) continue
    seq += 1
    const data = dataLines.join('\n')
    let jsonData: Record<string, unknown> | null = null
    if (data && data !== '[DONE]') {
      try {
        jsonData = asRecord(JSON.parse(data))
      } catch {
        jsonData = null
      }
    }
    allEvents.push({ seq, event: eventName, id, retry, data, jsonData })
  }

  const llm = analyzeLlmEvents(allEvents)
  const truncatedCount = Math.max(0, allEvents.length - MAX_SSE_EVENTS)
  const events = truncatedCount > 0 ? allEvents.slice(0, MAX_SSE_EVENTS) : allEvents
  return {
    isSse: looksSseByHeader || allEvents.length > 0,
    events,
    truncatedCount,
    llm,
  }
}

function analyzeLlmEvents(events: SseEventItem[]): LlmStreamSummary | null {
  let provider: LlmStreamSummary['provider'] | null = null
  let model: string | null = null
  let assembledText = ''
  let assembledReasoning = ''
  let finishReason: string | null = null
  let promptTokens: number | null = null
  let completionTokens: number | null = null
  let totalTokens: number | null = null
  const toolCallsByIdx = new Map<number, { name: string; args: string }>()
  const looseToolCalls: LlmToolCallPreview[] = []

  for (const ev of events) {
    const obj = ev.jsonData
    if (!obj) continue

    // OpenAI Chat Completions stream
    if (Array.isArray(obj.choices)) {
      provider = 'openai'
      if (typeof obj.model === 'string') model = obj.model
      const usage = asRecord(obj.usage)
      if (usage) {
        promptTokens = asNumber(usage.prompt_tokens) ?? promptTokens
        completionTokens = asNumber(usage.completion_tokens) ?? completionTokens
        totalTokens = asNumber(usage.total_tokens) ?? totalTokens
      }
      for (const ch of obj.choices) {
        const choice = asRecord(ch)
        if (!choice) continue
        if (typeof choice.finish_reason === 'string') finishReason = choice.finish_reason
        const delta = asRecord(choice.delta)
        if (!delta) continue
        if (typeof delta.content === 'string') assembledText += delta.content
        if (typeof delta.reasoning_content === 'string') {
          assembledReasoning += delta.reasoning_content
        }
        if (Array.isArray(delta.tool_calls)) {
          for (const tcRaw of delta.tool_calls) {
            const tc = asRecord(tcRaw)
            if (!tc) continue
            const idx = asNumber(tc.index) ?? 0
            const fn = asRecord(tc.function)
            const cur = toolCallsByIdx.get(idx) ?? { name: '', args: '' }
            if (typeof fn?.name === 'string') cur.name += fn.name
            if (typeof fn?.arguments === 'string') cur.args += fn.arguments
            toolCallsByIdx.set(idx, cur)
          }
        }
      }
      continue
    }

    // OpenAI Responses API stream
    const evType = typeof obj.type === 'string' ? obj.type : ev.event
    if (evType === 'response.output_text.delta' && typeof obj.delta === 'string') {
      provider = 'openai'
      assembledText += obj.delta
      continue
    }
    if (evType === 'response.completed') {
      const resp = asRecord(obj.response)
      if (resp) {
        provider = 'openai'
        if (typeof resp.model === 'string') model = resp.model
        const usage = asRecord(resp.usage)
        if (usage) {
          promptTokens = asNumber(usage.input_tokens) ?? promptTokens
          completionTokens = asNumber(usage.output_tokens) ?? completionTokens
          totalTokens = asNumber(usage.total_tokens) ?? totalTokens
        }
      }
      continue
    }

    // Anthropic Messages API stream
    if (evType === 'message_start') {
      const msg = asRecord(obj.message)
      if (msg && msg.role === 'assistant') {
        provider = 'anthropic'
        if (typeof msg.model === 'string') model = msg.model
        const usage = asRecord(msg.usage)
        if (usage) promptTokens = asNumber(usage.input_tokens) ?? promptTokens
      }
      continue
    }
    if (evType === 'content_block_delta') {
      const delta = asRecord(obj.delta)
      if (!delta) continue
      if (delta.type === 'text_delta' && typeof delta.text === 'string') {
        provider = 'anthropic'
        assembledText += delta.text
      } else if (delta.type === 'thinking_delta' && typeof delta.thinking === 'string') {
        provider = 'anthropic'
        assembledReasoning += delta.thinking
      } else if (delta.type === 'input_json_delta' && typeof delta.partial_json === 'string') {
        provider = 'anthropic'
        const idx = asNumber(obj.index) ?? 0
        const cur = toolCallsByIdx.get(idx) ?? { name: '', args: '' }
        cur.args += delta.partial_json
        toolCallsByIdx.set(idx, cur)
      }
      continue
    }
    if (evType === 'content_block_start') {
      const block = asRecord(obj.content_block)
      if (block && block.type === 'tool_use') {
        provider = 'anthropic'
        const idx = asNumber(obj.index) ?? 0
        const cur = toolCallsByIdx.get(idx) ?? { name: '', args: '' }
        if (typeof block.name === 'string') cur.name = block.name
        toolCallsByIdx.set(idx, cur)
      }
      continue
    }
    if (evType === 'message_delta') {
      provider = 'anthropic'
      const delta = asRecord(obj.delta)
      if (typeof delta?.stop_reason === 'string') finishReason = delta.stop_reason
      const usage = asRecord(obj.usage)
      if (usage) completionTokens = asNumber(usage.output_tokens) ?? completionTokens
      continue
    }

    // Gemini streamGenerateContent
    if (Array.isArray(obj.candidates)) {
      provider = 'gemini'
      if (typeof obj.modelVersion === 'string') model = obj.modelVersion
      const usage = asRecord(obj.usageMetadata)
      if (usage) {
        promptTokens = asNumber(usage.promptTokenCount) ?? promptTokens
        completionTokens = asNumber(usage.candidatesTokenCount) ?? completionTokens
        totalTokens = asNumber(usage.totalTokenCount) ?? totalTokens
      }
      for (const cRaw of obj.candidates) {
        const cand = asRecord(cRaw)
        if (!cand) continue
        if (typeof cand.finishReason === 'string') finishReason = cand.finishReason
        const content = asRecord(cand.content)
        if (!content || !Array.isArray(content.parts)) continue
        for (const pRaw of content.parts) {
          const part = asRecord(pRaw)
          if (!part) continue
          if (typeof part.text === 'string') {
            if (part.thought === true) {
              assembledReasoning += part.text
            } else {
              assembledText += part.text
            }
          } else if (part.functionCall) {
            const fc = asRecord(part.functionCall)
            if (fc && typeof fc.name === 'string') {
              looseToolCalls.push({
                name: fc.name,
                args: JSON.stringify(fc.args ?? {}, null, 2),
              })
            }
          }
        }
      }
    }
  }

  if (!provider) return null
  if (totalTokens === null && (promptTokens !== null || completionTokens !== null)) {
    totalTokens = (promptTokens ?? 0) + (completionTokens ?? 0)
  }
  const toolCalls = [
    ...Array.from(toolCallsByIdx.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([, val]) => val),
    ...looseToolCalls,
  ]
  return {
    provider,
    model,
    assembledText,
    assembledReasoning,
    toolCalls,
    finishReason,
    promptTokens,
    completionTokens,
    totalTokens,
  }
}

function inferGraphQlOperation(query: string): {
  operationType: GraphQlCaptureAnalysis['operationType']
  operationName: string | null
} {
  const m = query.match(/^\s*(query|mutation|subscription)\b(?:\s+([A-Za-z_][A-Za-z0-9_]*))?/m)
  if (!m) {
    return { operationType: query.trim().startsWith('{') ? 'query' : 'unknown', operationName: null }
  }
  return {
    operationType: m[1].toLowerCase() as GraphQlCaptureAnalysis['operationType'],
    operationName: m[2] ?? null,
  }
}

/** Extracts GraphQL operation metadata, query, variables, and response error counts. */
export function parseGraphQlCapture(
  method: string,
  queryString: string,
  requestHeaders: Record<string, string> | undefined,
  requestBody: string,
  responseBody: string,
): GraphQlCaptureAnalysis | null {
  const ct = getHeaderCi(requestHeaders, 'content-type').toLowerCase()
  let query = ''
  let explicitOpName: string | null = null
  let variablesRaw: unknown = undefined

  if (method.toUpperCase() === 'GET') {
    const params = new URLSearchParams(queryString)
    const q = params.get('query')
    if (!q || !q.trim()) return null
    query = q
    explicitOpName = params.get('operationName')?.trim() || null
    const varsParam = params.get('variables')
    if (varsParam) {
      try {
        variablesRaw = JSON.parse(varsParam)
      } catch {
        variablesRaw = varsParam
      }
    }
  } else if (ct.includes('application/graphql')) {
    if (!requestBody.trim()) return null
    query = requestBody
  } else if (requestBody.trim().startsWith('{')) {
    try {
      const parsed = asRecord(JSON.parse(requestBody))
      if (!parsed || typeof parsed.query !== 'string' || !parsed.query.trim()) {
        return null
      }
      query = parsed.query
      explicitOpName =
        typeof parsed.operationName === 'string' && parsed.operationName.trim()
          ? parsed.operationName.trim()
          : null
      if (parsed.variables !== undefined && parsed.variables !== null) {
        variablesRaw = parsed.variables
      }
    } catch {
      return null
    }
  } else {
    return null
  }

  const inferred = inferGraphQlOperation(query)
  const isLikelyGraphQl =
    ct.includes('application/graphql') ||
    inferred.operationType !== 'unknown' ||
    Boolean(explicitOpName)
  if (!isLikelyGraphQl) return null

  let variablesJson: string | null = null
  if (variablesRaw !== undefined) {
    variablesJson =
      typeof variablesRaw === 'string' ? variablesRaw : JSON.stringify(variablesRaw, null, 2)
  }

  let responseErrorsCount = 0
  let hasResponseData = false
  if (responseBody.trim().startsWith('{')) {
    try {
      const respObj = asRecord(JSON.parse(responseBody))
      if (respObj) {
        if (Array.isArray(respObj.errors)) responseErrorsCount = respObj.errors.length
        hasResponseData = respObj.data !== undefined && respObj.data !== null
      }
    } catch {
      // Ignore non-JSON response bodies.
    }
  }

  return {
    operationType: inferred.operationType,
    operationName: explicitOpName ?? inferred.operationName,
    query,
    variablesJson,
    responseErrorsCount,
    hasResponseData,
  }
}

/** Returns true when a captured entry carries gRPC or Protobuf traffic. */
export function isGrpcOrProtobufCapture(detail: CaptureEntryDetail | null | undefined): boolean {
  if (!detail) return false
  const sumCt = (detail.summary.content_type || '').toLowerCase()
  const reqCt = getHeaderCi(detail.request_headers, 'content-type').toLowerCase()
  const respCt = getHeaderCi(detail.response_headers, 'content-type').toLowerCase()
  return [sumCt, reqCt, respCt].some(
    (ct) => ct.includes('application/grpc') || ct.includes('protobuf'),
  )
}
