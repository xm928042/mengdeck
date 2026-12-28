import assert from 'node:assert/strict'
import test from 'node:test'

import {
  RESERVED_MOCK_PROJECT_CODES,
  buildLocalMockUrl,
  filterMockHubEntries,
  validateMockProjectCode,
  type MockHubEntry,
} from '../src/utils/mockHub.ts'

test('validateMockProjectCode enforces lowercase length 2..63 and blocks reserved words and traversal', () => {
  assert.equal(validateMockProjectCode('orders-api_1'), true)
  assert.equal(validateMockProjectCode('ab'), true)
  assert.equal(validateMockProjectCode('a'), false)
  assert.equal(validateMockProjectCode('Orders'), false)
  assert.equal(validateMockProjectCode('a'.repeat(64)), false)
  assert.equal(validateMockProjectCode('foo..bar'), false)
  assert.equal(validateMockProjectCode('foo.bar'), false)
  assert.equal(validateMockProjectCode('foo?x=1'), false)
  assert.equal(validateMockProjectCode('foo#bar'), false)
  assert.equal(validateMockProjectCode('foo%20bar'), false)

  for (const reserved of RESERVED_MOCK_PROJECT_CODES) {
    assert.equal(validateMockProjectCode(reserved), false, `Expected reserved code "${reserved}" to be rejected`)
  }
})

test('buildLocalMockUrl constructs unified gateway URLs using local_route_slug and normalizes slashes', () => {
  assert.equal(buildLocalMockUrl(9000, 'orders-2'), 'http://127.0.0.1:9000/mock/orders-2')
  assert.equal(buildLocalMockUrl(9123, '/orders-2/', '/'), 'http://127.0.0.1:9123/mock/orders-2')
  assert.equal(buildLocalMockUrl(9123, 'orders-2', 'v1/list'), 'http://127.0.0.1:9123/mock/orders-2/v1/list')
  assert.equal(buildLocalMockUrl(9123, 'orders-2', '/api/health'), 'http://127.0.0.1:9123/mock/orders-2/api/health')
})

test('filterMockHubEntries partitions all, local_only, synced, and cloud_only without mutating source', () => {
  const entries: MockHubEntry[] = [
    { key: '1', code: 'a', name: 'A', syncStatus: 'local_only', mounted: false, standalonePort: null, standaloneKeepPrefix: true },
    { key: '2', code: 'b', name: 'B', syncStatus: 'synced', mounted: true, standalonePort: null, standaloneKeepPrefix: true },
    { key: '3', code: 'c', name: 'C', syncStatus: 'cloud_only', mounted: false, standalonePort: null, standaloneKeepPrefix: true },
  ]
  assert.equal(filterMockHubEntries(entries, 'all').length, 3)
  assert.deepEqual(filterMockHubEntries(entries, 'local_only').map((e) => e.code), ['a'])
  assert.deepEqual(filterMockHubEntries(entries, 'synced').map((e) => e.code), ['b'])
  assert.deepEqual(filterMockHubEntries(entries, 'cloud_only').map((e) => e.code), ['c'])
  assert.equal(entries.length, 3)
})
