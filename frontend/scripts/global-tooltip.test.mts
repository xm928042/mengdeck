import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import {
  GLOBAL_RICH_TOOLTIP_ATTR,
  GLOBAL_TOOLTIP_ATTR,
  absorbTitleAttribute,
  computeGlobalTooltipPosition,
  findTooltipAnchor,
  getRichTooltip,
  reconcileTitleMutations,
  setRichTooltip,
  shouldBreakAllText,
  sweepTitleAttributes,
  type ElementLike,
} from '../src/utils/globalTooltip.ts'

class FakeElement implements ElementLike {
  attrs = new Map<string, string>()
  parentElement: FakeElement | null = null
  parentNode: FakeElement | null = null
  children: FakeElement[] = []

  constructor(initialAttrs: Record<string, string> = {}) {
    for (const [k, v] of Object.entries(initialAttrs)) {
      this.attrs.set(k, v)
    }
  }

  appendChild(child: FakeElement): FakeElement {
    child.parentElement = this
    child.parentNode = this
    this.children.push(child)
    return child
  }

  getAttribute(name: string): string | null {
    return this.attrs.has(name) ? (this.attrs.get(name) ?? null) : null
  }

  setAttribute(name: string, value: string): void {
    this.attrs.set(name, value)
  }

  removeAttribute(name: string): void {
    this.attrs.delete(name)
  }

  querySelectorAll(selector: string): FakeElement[] {
    assert.equal(selector, '[title]')
    const out: FakeElement[] = []
    const walk = (node: FakeElement) => {
      for (const child of node.children) {
        if (child.getAttribute('title') !== null) out.push(child)
        walk(child)
      }
    }
    walk(this)
    return out
  }
}

test('absorbTitleAttribute and reconcileTitleMutations handle absorb, update, clear, and duplicate batches', () => {
  const selfRemoving = new WeakSet<object>()
  const el = new FakeElement({ title: '  Save request  ' })

  assert.equal(absorbTitleAttribute(el, selfRemoving), 'Save request')
  assert.equal(el.getAttribute('title'), null)
  assert.equal(el.getAttribute(GLOBAL_TOOLTIP_ATTR), 'Save request')

  // Self-triggered removal mutation must preserve data-sm-tooltip.
  const selfChanged = reconcileTitleMutations([el, el], selfRemoving)
  assert.equal(selfChanged.size, 0)
  assert.equal(el.getAttribute(GLOBAL_TOOLTIP_ATTR), 'Save request')

  // Dynamic title update replaces data-sm-tooltip and clears title again.
  el.setAttribute('title', 'Updated tooltip')
  const updatedChanged = reconcileTitleMutations([el, el], selfRemoving)
  assert.equal(updatedChanged.has(el), true)
  assert.equal(el.getAttribute('title'), null)
  assert.equal(el.getAttribute(GLOBAL_TOOLTIP_ATTR), 'Updated tooltip')

  // Consume self-removal callback from the update above.
  assert.equal(reconcileTitleMutations([el], selfRemoving).size, 0)
  assert.equal(el.getAttribute(GLOBAL_TOOLTIP_ATTR), 'Updated tooltip')

  // External clear (e.g. Vue :title="undefined") removes data-sm-tooltip.
  const clearedChanged = reconcileTitleMutations([el], selfRemoving)
  assert.equal(clearedChanged.has(el), true)
  assert.equal(el.getAttribute(GLOBAL_TOOLTIP_ATTR), null)

  // Blank title removes both attributes.
  el.setAttribute('title', '   ')
  assert.equal(absorbTitleAttribute(el, selfRemoving), null)
  assert.equal(el.getAttribute('title'), null)
  assert.equal(el.getAttribute(GLOBAL_TOOLTIP_ATTR), null)
})

test('sweepTitleAttributes and findTooltipAnchor absorb ancestors and respect role=tooltip', () => {
  const selfRemoving = new WeakSet<object>()
  const root = new FakeElement({ title: 'Root tip' })
  const btn = root.appendChild(new FakeElement({ title: 'Outer action' }))
  const icon = btn.appendChild(new FakeElement())

  const found = findTooltipAnchor(icon, root, selfRemoving)
  assert.equal(found?.element, btn)
  assert.equal(found?.kind, 'text')
  if (found?.kind === 'text') {
    assert.equal(found.text, 'Outer action')
  }
  assert.equal(btn.getAttribute('title'), null)
  assert.equal(root.getAttribute('title'), null)
  assert.equal(root.getAttribute(GLOBAL_TOOLTIP_ATTR), 'Root tip')

  // Inside role="tooltip" must return null so custom tooltips never stack.
  const tooltipEl = root.appendChild(new FakeElement({ role: 'tooltip', title: 'Inner' }))
  const tooltipChild = tooltipEl.appendChild(new FakeElement())
  assert.equal(findTooltipAnchor(tooltipChild, root, selfRemoving), null)

  // sweepTitleAttributes handles root and descendants.
  const container = new FakeElement({ title: 'Container' })
  const child = container.appendChild(new FakeElement({ title: 'Child' }))
  sweepTitleAttributes(container, selfRemoving)
  assert.equal(container.getAttribute('title'), null)
  assert.equal(container.getAttribute(GLOBAL_TOOLTIP_ATTR), 'Container')
  assert.equal(child.getAttribute('title'), null)
  assert.equal(child.getAttribute(GLOBAL_TOOLTIP_ATTR), 'Child')
})

test('computeGlobalTooltipPosition aligns narrow/wide anchors, flips near top, and clamps to viewport', () => {
  const viewport = { width: 800, height: 600 }
  const tipSize = { width: 200, height: 40 }

  // Narrow button centered above anchor.
  const aboveNarrow = computeGlobalTooltipPosition(
    { left: 300, top: 200, right: 340, bottom: 224, width: 40, height: 24 },
    tipSize,
    viewport,
  )
  assert.deepEqual(aboveNarrow, { left: 220, top: 154 })

  // Wide element left-aligned above anchor.
  const aboveWide = computeGlobalTooltipPosition(
    { left: 100, top: 200, right: 520, bottom: 224, width: 420, height: 24 },
    tipSize,
    viewport,
  )
  assert.deepEqual(aboveWide, { left: 100, top: 154 })

  // Near top edge flips below anchor.
  const flipped = computeGlobalTooltipPosition(
    { left: 300, top: 12, right: 340, bottom: 36, width: 40, height: 24 },
    tipSize,
    viewport,
  )
  assert.deepEqual(flipped, { left: 220, top: 42 })

  // Clamps right edge and bottom edge within margin=10.
  const clampedRight = computeGlobalTooltipPosition(
    { left: 770, top: 580, right: 798, bottom: 598, width: 28, height: 18 },
    tipSize,
    viewport,
  )
  assert.deepEqual(clampedRight, { left: 590, top: 534 })

  // Clamps left edge within margin=10.
  const clampedLeft = computeGlobalTooltipPosition(
    { left: 2, top: 200, right: 26, bottom: 224, width: 24, height: 24 },
    tipSize,
    viewport,
  )
  assert.deepEqual(clampedLeft, { left: 10, top: 154 })
})

test('App.vue mounts GlobalTooltipOverlay and tokens define tooltip z-index', () => {
  const appSource = readFileSync(new URL('../src/App.vue', import.meta.url), 'utf8')
  assert.ok(appSource.includes('<GlobalTooltipOverlay />'))

  const tokensCss = readFileSync(new URL('../src/styles/tokens.css', import.meta.url), 'utf8')
  assert.ok(tokensCss.includes('--sm-z-tooltip: 140;'))

  const wbCss = readFileSync(new URL('../src/styles/workbench.css', import.meta.url), 'utf8')
  assert.ok(wbCss.includes('--sm-wb-z-tooltip: 140;'))
  assert.ok(wbCss.includes('.monaco-editor .monaco-hover'))
})

test('setRichTooltip resolves rich payloads and lets child button titles take priority', () => {
  const selfRemoving = new WeakSet<object>()
  const card = new FakeElement()
  const label = card.appendChild(new FakeElement())
  const dotBtn = card.appendChild(new FakeElement({ title: 'Disable rule' }))

  setRichTooltip(card, {
    badge: 'R',
    badgeTone: 'warning',
    prefix: 'Enabled',
    title: 'POST /v1:GetModels',
    subtitle: 'https://optimizationguide-pa.googleapis.com/v1:GetModels*',
  })
  assert.equal(card.getAttribute(GLOBAL_RICH_TOOLTIP_ATTR), '1')
  assert.equal(getRichTooltip(card)?.badge, 'R')

  // Hovering the card body shows the rich tooltip payload.
  const cardHit = findTooltipAnchor(label, card, selfRemoving)
  assert.equal(cardHit?.kind, 'rich')
  if (cardHit?.kind === 'rich') {
    assert.equal(cardHit.rich.title, 'POST /v1:GetModels')
  }

  // Hovering an inner icon button with its own :title takes priority over the card rich tooltip.
  const btnHit = findTooltipAnchor(dotBtn, card, selfRemoving)
  assert.equal(btnHit?.kind, 'text')
  if (btnHit?.kind === 'text') {
    assert.equal(btnHit.text, 'Disable rule')
  }

  // Clearing removes both WeakMap entry and marker attribute.
  setRichTooltip(card, null)
  assert.equal(getRichTooltip(card), null)
  assert.equal(card.getAttribute(GLOBAL_RICH_TOOLTIP_ATTR), null)
  assert.equal(findTooltipAnchor(label, card, selfRemoving), null)
})

test('main.ts registers v-rich-tooltip and all 8 target views bind it', () => {
  const mainTs = readFileSync(new URL('../src/main.ts', import.meta.url), 'utf8')
  assert.ok(mainTs.includes("app.directive('rich-tooltip', richTooltipDirective)"))

  const views = [
    '../src/components/capture/CaptureBreakpointRulesModal.vue',
    '../src/components/capture/CaptureRewriteRulesModal.vue',
    '../src/components/capture/TrafficCaptureWorkbenchPane.vue',
    '../src/components/mock/MockRoutesSidebar.vue',
    '../src/components/traffic/LiveTrafficDrawer.vue',
    '../src/components/scenarios/ScenarioWorkbenchPane.vue',
    '../src/components/load/LoadRunnerWorkbenchPane.vue',
    '../src/components/bank/DataBankWorkbenchPane.vue',
  ]
  for (const rel of views) {
    const src = readFileSync(new URL(rel, import.meta.url), 'utf8')
    assert.ok(src.includes('v-rich-tooltip='), `Expected v-rich-tooltip in ${rel}`)
  }
})

test('shouldBreakAllText detects long unbroken URLs/paths and spares normal prose', () => {
  assert.equal(
    shouldBreakAllText('/edgedl/diffgen-puffin/ggkkehgbnfjpeggfpleeakpidbkibbmn/4cd85ff2fe3a0f5aa1044ba1b5f08218'),
    true,
  )
  assert.equal(
    shouldBreakAllText('https://optimizationguide-pa.googleapis.com/v1:GetModels*'),
    true,
  )
  assert.equal(
    shouldBreakAllText('/Users/zhouxiongwang/Documents/MengDeck/environments/local-default.env.json'),
    true,
  )
  assert.equal(shouldBreakAllText('Add this host to the HTTPS bypass list'), false)
  assert.equal(shouldBreakAllText('Content-Type'), false)
  assert.equal(shouldBreakAllText('响应体已截断预览，仅保存前部采样'), false)
  assert.equal(shouldBreakAllText(''), false)
  assert.equal(shouldBreakAllText(null), false)
  assert.equal(shouldBreakAllText(undefined), false)
})
