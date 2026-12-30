import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import {
  computePopoverFitPosition,
  measurePopoverNaturalSize,
  normalizePopoverFitOptions,
} from '../src/utils/popoverFit.ts'

test('normalizePopoverFitOptions handles string, object, and defaults', () => {
  assert.deepEqual(normalizePopoverFitOptions(undefined), {
    align: 'auto',
    placement: 'bottom',
    gap: 4,
    margin: 10,
  })
  assert.deepEqual(normalizePopoverFitOptions('right'), {
    align: 'right',
    placement: 'bottom',
    gap: 4,
    margin: 10,
  })
  assert.deepEqual(normalizePopoverFitOptions({ placement: 'right-submenu' }), {
    align: 'auto',
    placement: 'right-submenu',
    gap: 0,
    margin: 10,
  })
})

test('computePopoverFitPosition prevents right/left clipping and flips vertically near bottom', () => {
  const viewport = { width: 800, height: 600 }

  // Left-aligned popover overflowing right edge auto-flips to align anchor right.
  const flipRight = computePopoverFitPosition(
    { left: 650, top: 40, right: 770, bottom: 68, width: 120, height: 28 },
    { width: 260, height: 140 },
    viewport,
  )
  assert.equal(flipRight.left, 510)
  assert.equal(flipRight.top, 72)
  assert.equal(flipRight.flippedX, true)
  assert.equal(flipRight.flippedY, false)
  assert.equal(flipRight.maxWidth, 780)
  assert.equal(flipRight.maxHeight, 518)

  // Right-aligned popover overflowing left edge falls back to align anchor left.
  const flipLeft = computePopoverFitPosition(
    { left: 20, top: 40, right: 120, bottom: 68, width: 100, height: 28 },
    { width: 260, height: 120 },
    viewport,
    { align: 'right' },
  )
  assert.equal(flipLeft.left, 20)
  assert.equal(flipLeft.flippedX, true)

  // Near bottom flips upward and caps maxHeight to available space above.
  const flipUp = computePopoverFitPosition(
    { left: 100, top: 520, right: 200, bottom: 548, width: 100, height: 28 },
    { width: 220, height: 200 },
    viewport,
  )
  assert.equal(flipUp.flippedY, true)
  assert.equal(flipUp.top, 316)
  assert.equal(flipUp.maxHeight, 506)

  // Wide popover clamps within viewport margin on narrow window.
  const clamped = computePopoverFitPosition(
    { left: 100, top: 100, right: 200, bottom: 128, width: 100, height: 28 },
    { width: 900, height: 100 },
    { width: 500, height: 400 },
  )
  assert.equal(clamped.maxWidth, 480)
  assert.equal(clamped.left, 10)
})

test('computePopoverFitPosition flips right-submenu left when overflowing right edge', () => {
  const viewport = { width: 800, height: 600 }

  // Fits on right.
  const right = computePopoverFitPosition(
    { left: 100, top: 80, right: 260, bottom: 108, width: 160, height: 28 },
    { width: 170, height: 200 },
    viewport,
    { placement: 'right-submenu', gap: 0 },
  )
  assert.equal(right.left, 260)
  assert.equal(right.top, 76)
  assert.equal(right.flippedX, false)

  // Overflows right edge -> flips to left of anchor.
  const left = computePopoverFitPosition(
    { left: 620, top: 520, right: 780, bottom: 548, width: 160, height: 28 },
    { width: 170, height: 200 },
    viewport,
    { placement: 'right-submenu', gap: 0 },
  )
  assert.equal(left.left, 450)
  assert.equal(left.top, 390)
  assert.equal(left.flippedX, true)
  assert.equal(left.flippedY, true)
})

test('measurePopoverNaturalSize ignores transform scale shrinkage during enter transitions', () => {
  const scaled = measurePopoverNaturalSize({
    offsetWidth: 280,
    offsetHeight: 220,
    scrollHeight: 240,
    getBoundingClientRect: () => ({ width: 268.8, height: 211.2 }),
  })
  assert.deepEqual(scaled, { width: 280, height: 240 })

  const fallback = measurePopoverNaturalSize({
    offsetWidth: 0,
    offsetHeight: 0,
    scrollHeight: 0,
    getBoundingClientRect: () => ({ width: 260, height: 150 }),
  })
  assert.deepEqual(fallback, { width: 260, height: 150 })
})

test('main.ts registers v-popover-fit and all 7 popover components bind it', () => {
  const mainTs = readFileSync(new URL('../src/main.ts', import.meta.url), 'utf8')
  assert.ok(mainTs.includes("app.directive('popover-fit', popoverFitDirective)"))

  const expectedCounts: Array<[string, number]> = [
    ['../src/components/capture/TrafficCaptureWorkbenchPane.vue', 9],
    ['../src/components/workbench/TopWorkbenchBar.vue', 2],
    ['../src/components/mock/MockServiceWorkbenchPane.vue', 1],
    ['../src/components/mock/MockRoutesSidebar.vue', 1],
    ['../src/components/workbench/WorkbenchTabStrip.vue', 1],
    ['../src/components/workbench/RequestCollectionSidebar.vue', 3],
    ['../src/components/workbench/DesktopWindowBar.vue', 1],
  ]
  for (const [rel, minCount] of expectedCounts) {
    const src = readFileSync(new URL(rel, import.meta.url), 'utf8')
    const matches = src.match(/v-popover-fit/g) ?? []
    assert.ok(
      matches.length >= minCount,
      `Expected at least ${minCount} v-popover-fit bindings in ${rel}, got ${matches.length}`,
    )
  }
})
