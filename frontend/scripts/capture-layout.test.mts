import assert from 'node:assert/strict'
import test from 'node:test'

import {
  CAPTURE_LAYOUT_SIZES_STORAGE_KEY,
  DEFAULT_CAPTURE_H_SPLIT_RATIO,
  DEFAULT_CAPTURE_TREE_WIDTH,
  DEFAULT_CAPTURE_V_SPLIT_RATIO,
  MAX_CAPTURE_H_SPLIT_RATIO,
  MAX_CAPTURE_TREE_WIDTH,
  MAX_CAPTURE_V_SPLIT_RATIO,
  MIN_CAPTURE_H_SPLIT_RATIO,
  MIN_CAPTURE_TREE_WIDTH,
  MIN_CAPTURE_V_SPLIT_RATIO,
  clampCaptureColumnWidth,
  clampCaptureHorizontalSplit,
  clampCaptureTreeWidth,
  clampCaptureVerticalSplit,
  computeCustomTableMinWidth,
  createDefaultCaptureLayoutSizes,
  hasAnyCustomCaptureLayoutSize,
  readPersistedCaptureLayoutSizes,
  writePersistedCaptureLayoutSizes,
} from '../src/utils/captureLayout.ts'

function installMemoryLocalStorage() {
  const store = new Map<string, string>()
  const prev = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => {
        store.set(key, value)
      },
      removeItem: (key: string) => {
        store.delete(key)
      },
      clear: () => {
        store.clear()
      },
    },
  })
  return {
    store,
    restore() {
      if (prev) {
        Object.defineProperty(globalThis, 'localStorage', prev)
      } else {
        delete (globalThis as { localStorage?: unknown }).localStorage
      }
    },
  }
}

test('captureLayout clamp helpers enforce min/max bounds and handle non-finite input', () => {
  assert.equal(clampCaptureTreeWidth(50), MIN_CAPTURE_TREE_WIDTH)
  assert.equal(clampCaptureTreeWidth(999), MAX_CAPTURE_TREE_WIDTH)
  assert.equal(clampCaptureTreeWidth(240.6), 241)
  assert.equal(clampCaptureTreeWidth(Number.NaN), DEFAULT_CAPTURE_TREE_WIDTH)

  assert.equal(clampCaptureHorizontalSplit(0.05), MIN_CAPTURE_H_SPLIT_RATIO)
  assert.equal(clampCaptureHorizontalSplit(0.95), MAX_CAPTURE_H_SPLIT_RATIO)
  assert.equal(clampCaptureHorizontalSplit(0.45678), 0.4568)
  assert.equal(clampCaptureHorizontalSplit(Number.POSITIVE_INFINITY), DEFAULT_CAPTURE_H_SPLIT_RATIO)

  assert.equal(clampCaptureVerticalSplit(0.02), MIN_CAPTURE_V_SPLIT_RATIO)
  assert.equal(clampCaptureVerticalSplit(0.99), MAX_CAPTURE_V_SPLIT_RATIO)
  assert.equal(clampCaptureVerticalSplit(0.33333), 0.3333)
  assert.equal(clampCaptureVerticalSplit(Number.NaN), DEFAULT_CAPTURE_V_SPLIT_RATIO)

  assert.equal(clampCaptureColumnWidth('app', 20), 64)
  assert.equal(clampCaptureColumnWidth('app', 500), 260)
  assert.equal(clampCaptureColumnWidth('host', 210.4), 210)
  assert.equal(clampCaptureColumnWidth('path', 9999), 720)
  assert.equal(clampCaptureColumnWidth('size', 10), 64)
  assert.equal(clampCaptureColumnWidth('time', Number.NaN), 62)
})

test('computeCustomTableMinWidth matches exact track sum + gaps + padding across breakpoints', () => {
  assert.equal(computeCustomTableMinWidth({}, 'wide'), 862)
  assert.equal(computeCustomTableMinWidth({}, 'mid'), 670)
  assert.equal(computeCustomTableMinWidth({}, 'narrow'), 500)

  // Override host + path in wide (+88 +72 = +160)
  assert.equal(computeCustomTableMinWidth({ host: 200, path: 200 }, 'wide'), 1022)
  // Override host + path in mid (+100 +80 = +180)
  assert.equal(computeCustomTableMinWidth({ host: 200, path: 200 }, 'mid'), 850)
  // Override host + path in narrow (+100 +90 = +190); ignored app/start
  assert.equal(computeCustomTableMinWidth({ app: 200, host: 200, path: 200, start: 120 }, 'narrow'), 690)
})

test('readPersistedCaptureLayoutSizes & writePersistedCaptureLayoutSizes round-trip, clamp, recover, and clear', (t) => {
  const mem = installMemoryLocalStorage()
  t.after(() => mem.restore())

  // Empty storage yields defaults
  const initial = readPersistedCaptureLayoutSizes()
  assert.deepEqual(initial, createDefaultCaptureLayoutSizes())
  assert.equal(hasAnyCustomCaptureLayoutSize(initial), false)

  // Persist custom sizes
  writePersistedCaptureLayoutSizes({
    treeWidth: 260,
    horizontalSplitRatio: 0.48,
    verticalSplitRatio: 0.36,
    columns: { host: 220, path: 340 },
  })
  assert.equal(mem.store.has(CAPTURE_LAYOUT_SIZES_STORAGE_KEY), true)
  const restored = readPersistedCaptureLayoutSizes()
  assert.deepEqual(restored, {
    treeWidth: 260,
    horizontalSplitRatio: 0.48,
    verticalSplitRatio: 0.36,
    columns: { host: 220, path: 340 },
  })
  assert.equal(hasAnyCustomCaptureLayoutSize(restored), true)

  // Out-of-range & unknown column values get sanitized
  mem.store.set(
    CAPTURE_LAYOUT_SIZES_STORAGE_KEY,
    JSON.stringify({
      treeWidth: 9999,
      horizontalSplitRatio: 0.01,
      verticalSplitRatio: 2.5,
      columns: { host: 12, badCol: 200, path: 'nope', size: 140 },
    }),
  )
  assert.deepEqual(readPersistedCaptureLayoutSizes(), {
    treeWidth: MAX_CAPTURE_TREE_WIDTH,
    horizontalSplitRatio: MIN_CAPTURE_H_SPLIT_RATIO,
    verticalSplitRatio: MAX_CAPTURE_V_SPLIT_RATIO,
    columns: { host: 100, size: 140 },
  })

  // Corrupt JSON recovers cleanly
  mem.store.set(CAPTURE_LAYOUT_SIZES_STORAGE_KEY, '{broken')
  assert.deepEqual(readPersistedCaptureLayoutSizes(), createDefaultCaptureLayoutSizes())

  // Resetting to defaults deletes storage key
  writePersistedCaptureLayoutSizes(createDefaultCaptureLayoutSizes())
  assert.equal(mem.store.has(CAPTURE_LAYOUT_SIZES_STORAGE_KEY), false)
})
