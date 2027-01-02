import assert from 'node:assert/strict'
import test from 'node:test'

import {
  isGrpcOrProtobufCapture,
  parseGraphQlCapture,
  parseSseStream,
} from '../src/utils/captureProtocolInspectors.ts'
import type { CaptureEntryDetail } from '../src/types/host.ts'

test('parseSseStream parses standard multi-line SSE frames and ignores comments', () => {
  const raw = [
    ': keep-alive',
    'id: 1',
    'event: update',
    'retry: 3000',
    'data: line1',
    'data: line2',
    '',
    'data: plain',
    '',
  ].join('\n')

  const res = parseSseStream(raw, { 'Content-Type': 'text/event-stream; charset=utf-8' })
  assert.equal(res.isSse, true)
  assert.equal(res.events.length, 2)
  assert.deepEqual(res.events[0], {
    seq: 1,
    event: 'update',
    id: '1',
    retry: 3000,
    data: 'line1\nline2',
    jsonData: null,
  })
  assert.equal(res.events[1].event, 'message')
  assert.equal(res.events[1].data, 'plain')
  assert.equal(res.llm, null)
})

test('parseSseStream assembles OpenAI Chat Completions stream with reasoning, tool calls, and usage', () => {
  const raw = [
    'data: {"model":"gpt-4o","choices":[{"delta":{"reasoning_content":"think "}}]}',
    '',
    'data: {"model":"gpt-4o","choices":[{"delta":{"content":"Hello "}}]}',
    '',
    'data: {"model":"gpt-4o","choices":[{"delta":{"content":"world!","tool_calls":[{"index":0,"function":{"name":"get_","arguments":"{\\"q\\":"}}]}}]}',
    '',
    'data: {"model":"gpt-4o","choices":[{"finish_reason":"stop","delta":{"tool_calls":[{"index":0,"function":{"name":"weather","arguments":"\\"BJ\\"}"}}]}}],"usage":{"prompt_tokens":12,"completion_tokens":8,"total_tokens":20}}',
    '',
    'data: [DONE]',
    '',
  ].join('\n')

  const res = parseSseStream(raw, { 'content-type': 'text/event-stream' })
  assert.ok(res.llm)
  assert.equal(res.llm.provider, 'openai')
  assert.equal(res.llm.model, 'gpt-4o')
  assert.equal(res.llm.assembledReasoning, 'think ')
  assert.equal(res.llm.assembledText, 'Hello world!')
  assert.equal(res.llm.finishReason, 'stop')
  assert.deepEqual(res.llm.toolCalls, [{ name: 'get_weather', args: '{"q":"BJ"}' }])
  assert.equal(res.llm.promptTokens, 12)
  assert.equal(res.llm.completionTokens, 8)
  assert.equal(res.llm.totalTokens, 20)
})

test('parseSseStream assembles Anthropic Messages and Gemini streams', () => {
  const anthropic = [
    'event: message_start',
    'data: {"type":"message_start","message":{"role":"assistant","model":"claude-test","usage":{"input_tokens":15}}}',
    '',
    'event: content_block_delta',
    'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi "}}',
    '',
    'event: content_block_delta',
    'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"there"}}',
    '',
    'event: message_delta',
    'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}',
    '',
  ].join('\n')

  const aRes = parseSseStream(anthropic, { 'content-type': 'text/event-stream' })
  assert.equal(aRes.llm?.provider, 'anthropic')
  assert.equal(aRes.llm?.assembledText, 'Hi there')
  assert.equal(aRes.llm?.promptTokens, 15)
  assert.equal(aRes.llm?.completionTokens, 5)
  assert.equal(aRes.llm?.totalTokens, 20)
  assert.equal(aRes.llm?.finishReason, 'end_turn')

  const gemini = [
    'data: {"modelVersion":"gemini-test","candidates":[{"content":{"parts":[{"text":"Step","thought":true},{"text":"Answer "}]}}]}',
    '',
    'data: {"modelVersion":"gemini-test","candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"done"}]}}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":4,"totalTokenCount":14}}',
    '',
  ].join('\n')

  const gRes = parseSseStream(gemini, { 'content-type': 'text/event-stream' })
  assert.equal(gRes.llm?.provider, 'gemini')
  assert.equal(gRes.llm?.assembledReasoning, 'Step')
  assert.equal(gRes.llm?.assembledText, 'Answer done')
  assert.equal(gRes.llm?.totalTokens, 14)
  assert.equal(gRes.llm?.finishReason, 'STOP')
})

test('parseGraphQlCapture supports POST JSON, application/graphql, and GET queries', () => {
  const postJson = parseGraphQlCapture(
    'POST',
    '',
    { 'content-type': 'application/json' },
    JSON.stringify({
      operationName: 'GetOrder',
      query: 'query GetOrder($id: ID!) { order(id: $id) { id } }',
      variables: { id: 'o-1' },
    }),
    JSON.stringify({ data: { order: { id: 'o-1' } }, errors: [{ message: 'warn' }] }),
  )
  assert.ok(postJson)
  assert.equal(postJson.operationType, 'query')
  assert.equal(postJson.operationName, 'GetOrder')
  assert.equal(postJson.hasResponseData, true)
  assert.equal(postJson.responseErrorsCount, 1)
  assert.ok(postJson.variablesJson?.includes('"o-1"'))

  const getRes = parseGraphQlCapture(
    'GET',
    'query=mutation+Ping+%7B+ping+%7D&operationName=Ping',
    {},
    '',
    '{}',
  )
  assert.equal(getRes?.operationType, 'mutation')
  assert.equal(getRes?.operationName, 'Ping')

  const rawGql = parseGraphQlCapture(
    'POST',
    '',
    { 'content-type': 'application/graphql' },
    'subscription OnMsg { messageAdded { id } }',
    '',
  )
  assert.equal(rawGql?.operationType, 'subscription')

  assert.equal(
    parseGraphQlCapture('POST', '', { 'content-type': 'application/json' }, '{"foo":"bar"}', ''),
    null,
  )
})

test('isGrpcOrProtobufCapture checks summary, request, and response content-type headers', () => {
  const base = {
    summary: { content_type: 'application/json' },
    request_headers: {},
    response_headers: {},
  } as unknown as CaptureEntryDetail
  assert.equal(isGrpcOrProtobufCapture(base), false)

  assert.equal(
    isGrpcOrProtobufCapture({
      ...base,
      request_headers: { 'Content-Type': 'application/grpc+proto' },
    }),
    true,
  )
  assert.equal(
    isGrpcOrProtobufCapture({
      ...base,
      summary: { ...base.summary, content_type: 'application/x-protobuf' },
    }),
    true,
  )
})
