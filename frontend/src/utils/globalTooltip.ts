import type { ObjectDirective } from 'vue'

export const GLOBAL_TOOLTIP_ATTR = 'data-sm-tooltip'
export const GLOBAL_RICH_TOOLTIP_ATTR = 'data-sm-rich-tooltip'

export type RichTooltipTone =
  | 'get'
  | 'post'
  | 'put'
  | 'patch'
  | 'delete'
  | 'graphql'
  | 'sse'
  | 'websocket'
  | 'grpc'
  | 'success'
  | 'warning'
  | 'danger'
  | 'accent'
  | 'neutral'

export interface RichTooltipMetaItem {
  label: string
  value: string
  mono?: boolean
  tone?: 'default' | 'success' | 'warning' | 'danger' | 'accent'
}

export interface RichTooltipPayload {
  badge?: string
  badgeTone?: RichTooltipTone
  prefix?: string
  title: string
  subtitle?: string
  subtitleMono?: boolean
  meta?: RichTooltipMetaItem[]
}

export type TooltipAnchorMatch =
  | { element: ElementLike; kind: 'text'; text: string }
  | { element: ElementLike; kind: 'rich'; rich: RichTooltipPayload }

export interface NodeLike {
  parentNode?: NodeLike | null
}

export interface ElementLike extends NodeLike {
  getAttribute(name: string): string | null
  setAttribute(name: string, value: string): void
  removeAttribute(name: string): void
  parentElement?: ElementLike | null
}

export interface ParentNodeLike {
  querySelectorAll(selector: string): ArrayLike<ElementLike>
}

export interface RectLike {
  left: number
  top: number
  right: number
  bottom: number
  width: number
  height: number
}

export interface SizeLike {
  width: number
  height: number
}

export interface ViewportLike {
  width: number
  height: number
}

export interface TooltipPositionOptions {
  margin?: number
  gap?: number
}

export interface TooltipPositionResult {
  left: number
  top: number
}

const RICH_TOOLTIP_MAP = new WeakMap<object, RichTooltipPayload>()

export function setRichTooltip(
  el: ElementLike,
  payload: RichTooltipPayload | null | undefined,
): void {
  if (!payload || !payload.title.trim()) {
    RICH_TOOLTIP_MAP.delete(el)
    el.removeAttribute(GLOBAL_RICH_TOOLTIP_ATTR)
    return
  }
  RICH_TOOLTIP_MAP.set(el, payload)
  el.setAttribute(GLOBAL_RICH_TOOLTIP_ATTR, '1')
}

export function getRichTooltip(el: ElementLike): RichTooltipPayload | null {
  return RICH_TOOLTIP_MAP.get(el) ?? null
}

export const richTooltipDirective: ObjectDirective<
  HTMLElement,
  RichTooltipPayload | null | undefined
> = {
  mounted(el, binding) {
    setRichTooltip(el, binding.value)
  },
  updated(el, binding) {
    setRichTooltip(el, binding.value)
  },
  unmounted(el) {
    setRichTooltip(el, null)
  },
}

export function isElementLike(node: unknown): node is ElementLike {
  if (!node || typeof node !== 'object') return false
  const candidate = node as Partial<ElementLike>
  return (
    typeof candidate.getAttribute === 'function' &&
    typeof candidate.setAttribute === 'function' &&
    typeof candidate.removeAttribute === 'function'
  )
}

export function absorbTitleAttribute(
  el: ElementLike,
  selfRemoving: WeakSet<object>,
): string | null {
  const rawTitle = el.getAttribute('title')
  if (rawTitle !== null) {
    const trimmed = rawTitle.trim()
    if (trimmed.length > 0) {
      el.setAttribute(GLOBAL_TOOLTIP_ATTR, trimmed)
    } else {
      el.removeAttribute(GLOBAL_TOOLTIP_ATTR)
    }
    selfRemoving.add(el)
    el.removeAttribute('title')
    return trimmed.length > 0 ? trimmed : null
  }
  const existing = el.getAttribute(GLOBAL_TOOLTIP_ATTR)
  const trimmedExisting = existing?.trim() ?? ''
  return trimmedExisting.length > 0 ? trimmedExisting : null
}

export function reconcileTitleMutations(
  targets: Iterable<ElementLike>,
  selfRemoving: WeakSet<object>,
): Set<ElementLike> {
  const uniqueTargets = new Set<ElementLike>(targets)
  const changed = new Set<ElementLike>()

  for (const el of uniqueTargets) {
    const rawTitle = el.getAttribute('title')
    if (rawTitle !== null) {
      selfRemoving.delete(el)
      const prev = el.getAttribute(GLOBAL_TOOLTIP_ATTR)
      const next = absorbTitleAttribute(el, selfRemoving)
      if (prev !== next) {
        changed.add(el)
      }
      continue
    }

    if (selfRemoving.has(el)) {
      selfRemoving.delete(el)
      continue
    }

    if (el.getAttribute(GLOBAL_TOOLTIP_ATTR) !== null) {
      el.removeAttribute(GLOBAL_TOOLTIP_ATTR)
      changed.add(el)
    }
  }

  return changed
}

export function sweepTitleAttributes(
  root: ParentNodeLike,
  selfRemoving: WeakSet<object>,
): void {
  if (isElementLike(root) && root.getAttribute('title') !== null) {
    absorbTitleAttribute(root, selfRemoving)
  }
  const nodes = root.querySelectorAll('[title]')
  for (let i = 0; i < nodes.length; i += 1) {
    const node = nodes[i]
    if (isElementLike(node)) {
      absorbTitleAttribute(node, selfRemoving)
    }
  }
}

export function findTooltipAnchor(
  startNode: NodeLike | null,
  stopAt: NodeLike | null,
  selfRemoving: WeakSet<object>,
): TooltipAnchorMatch | null {
  let curr: NodeLike | null = startNode
  let found: TooltipAnchorMatch | null = null

  while (curr) {
    if (isElementLike(curr)) {
      if (curr.getAttribute('role') === 'tooltip') {
        return null
      }
      const text = absorbTitleAttribute(curr, selfRemoving)
      if (!found) {
        if (text) {
          found = { element: curr, kind: 'text', text }
        } else {
          const rich = getRichTooltip(curr)
          if (rich) {
            found = { element: curr, kind: 'rich', rich }
          }
        }
      }
    }
    if (curr === stopAt) break
    const nextParent: NodeLike | null = isElementLike(curr)
      ? (curr.parentElement ?? curr.parentNode ?? null)
      : (curr.parentNode ?? null)
    curr = nextParent
  }

  return found
}

export function computeGlobalTooltipPosition(
  anchorRect: RectLike,
  tipSize: SizeLike,
  viewport: ViewportLike,
  options: TooltipPositionOptions = {},
): TooltipPositionResult {
  const margin = options.margin ?? 10
  const gap = options.gap ?? 6
  const maxLeft = Math.max(margin, viewport.width - tipSize.width - margin)
  const rawLeft =
    anchorRect.width <= tipSize.width
      ? anchorRect.left + (anchorRect.width - tipSize.width) / 2
      : anchorRect.left
  const left = Math.min(Math.max(margin, rawLeft), maxLeft)

  const maxTop = Math.max(margin, viewport.height - tipSize.height - margin)
  const aboveTop = anchorRect.top - tipSize.height - gap
  const top =
    aboveTop >= margin
      ? aboveTop
      : Math.min(Math.max(margin, anchorRect.bottom + gap), maxTop)

  return {
    left: Math.round(left),
    top: Math.round(top),
  }
}

const LONG_UNBROKEN_ASCII_TOKEN_RE = /[A-Za-z0-9_./:?&=%#+~-]{20,}/

export function shouldBreakAllText(text: string | null | undefined): boolean {
  if (!text) return false
  return LONG_UNBROKEN_ASCII_TOKEN_RE.test(text)
}
