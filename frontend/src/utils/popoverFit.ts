import type { ObjectDirective } from 'vue'

export type PopoverFitAlign = 'left' | 'right' | 'auto'
export type PopoverFitPlacement = 'bottom' | 'right-submenu'

export interface PopoverFitOptions {
  align?: PopoverFitAlign
  placement?: PopoverFitPlacement
  gap?: number
  margin?: number
}

export type PopoverFitBindingValue = PopoverFitAlign | PopoverFitOptions | undefined

export interface PopoverRectLike {
  left: number
  top: number
  right: number
  bottom: number
  width: number
  height: number
}

export interface PopoverSizeLike {
  width: number
  height: number
}

export interface PopoverMeasurableElement {
  offsetWidth: number
  offsetHeight: number
  scrollHeight: number
  getBoundingClientRect: () => Pick<PopoverRectLike, 'width' | 'height'>
}

export function measurePopoverNaturalSize(el: PopoverMeasurableElement): PopoverSizeLike {
  const rect = el.getBoundingClientRect()
  const width = el.offsetWidth > 0 ? el.offsetWidth : rect.width
  const layoutHeight = el.offsetHeight > 0 ? el.offsetHeight : rect.height
  const height = Math.max(layoutHeight, el.scrollHeight || 0)
  return { width, height }
}

export interface PopoverFitResult {
  left: number
  top: number
  maxWidth: number
  maxHeight: number
  flippedX: boolean
  flippedY: boolean
}

export function normalizePopoverFitOptions(value: PopoverFitBindingValue): Required<PopoverFitOptions> {
  if (typeof value === 'string') {
    return {
      align: value,
      placement: 'bottom',
      gap: 4,
      margin: 10,
    }
  }
  return {
    align: value?.align ?? 'auto',
    placement: value?.placement ?? 'bottom',
    gap: value?.gap ?? (value?.placement === 'right-submenu' ? 0 : 4),
    margin: value?.margin ?? 10,
  }
}

export function computePopoverFitPosition(
  anchorRect: PopoverRectLike,
  popSize: PopoverSizeLike,
  viewport: PopoverSizeLike,
  options: PopoverFitOptions = {},
): PopoverFitResult {
  const cfg = normalizePopoverFitOptions(options)
  const { align, placement, gap, margin } = cfg
  const maxWidth = Math.max(180, Math.floor(viewport.width - margin * 2))
  const effectiveW = Math.min(Math.max(0, popSize.width), maxWidth)
  const maxLeft = Math.max(margin, viewport.width - effectiveW - margin)

  if (placement === 'right-submenu') {
    const spaceRight = Math.max(0, viewport.width - anchorRect.right - gap - margin)
    const spaceLeft = Math.max(0, anchorRect.left - gap - margin)
    const openLeft = popSize.width > spaceRight && spaceLeft > spaceRight
    const rawLeft = openLeft ? anchorRect.left - gap - effectiveW : anchorRect.right + gap
    const left = Math.min(Math.max(margin, rawLeft), maxLeft)

    const maxHeight = Math.max(120, Math.floor(viewport.height - margin * 2))
    const effectiveH = Math.min(Math.max(0, popSize.height), maxHeight)
    const maxTop = Math.max(margin, viewport.height - effectiveH - margin)
    const rawTop = anchorRect.top - 4
    const top = Math.min(Math.max(margin, rawTop), maxTop)

    return {
      left: Math.round(left),
      top: Math.round(top),
      maxWidth,
      maxHeight,
      flippedX: openLeft,
      flippedY: rawTop > maxTop,
    }
  }

  const alignLeftLeft = anchorRect.left
  const alignRightLeft = anchorRect.right - effectiveW
  let rawLeft = alignLeftLeft
  let flippedX = false

  if (align === 'right') {
    if (alignRightLeft >= margin) {
      rawLeft = alignRightLeft
    } else if (alignLeftLeft + effectiveW <= viewport.width - margin) {
      rawLeft = alignLeftLeft
      flippedX = true
    } else {
      rawLeft = alignRightLeft
    }
  } else {
    if (alignLeftLeft + effectiveW <= viewport.width - margin) {
      rawLeft = alignLeftLeft
    } else if (alignRightLeft >= margin) {
      rawLeft = alignRightLeft
      flippedX = true
    } else {
      rawLeft = alignRightLeft
      flippedX = true
    }
  }
  const left = Math.min(Math.max(margin, rawLeft), maxLeft)

  const spaceBelow = Math.max(0, viewport.height - anchorRect.bottom - gap - margin)
  const spaceAbove = Math.max(0, anchorRect.top - gap - margin)
  const openAbove = popSize.height > spaceBelow && spaceAbove > spaceBelow
  const maxHeight = Math.max(120, Math.floor(openAbove ? spaceAbove : spaceBelow))
  const effectiveH = Math.min(Math.max(0, popSize.height), maxHeight)
  const rawTop = openAbove ? anchorRect.top - gap - effectiveH : anchorRect.bottom + gap
  const maxTop = Math.max(margin, viewport.height - effectiveH - margin)
  const top = Math.min(Math.max(margin, rawTop), maxTop)

  return {
    left: Math.round(left),
    top: Math.round(top),
    maxWidth,
    maxHeight,
    flippedX,
    flippedY: openAbove,
  }
}

interface PopoverFitState {
  options: Required<PopoverFitOptions>
  cleanup: () => void
  update: () => void
}

const FIT_STATE_MAP = new WeakMap<HTMLElement, PopoverFitState>()

function applyStyleIfChanged(el: HTMLElement, prop: 'position' | 'right' | 'bottom' | 'margin' | 'left' | 'top' | 'maxWidth' | 'maxHeight' | 'overflowY', value: string): void {
  if (el.style[prop] !== value) {
    el.style[prop] = value
  }
}

function positionPopoverElement(el: HTMLElement, options: Required<PopoverFitOptions>): void {
  const anchor = el.parentElement
  if (!anchor || typeof window === 'undefined') return

  applyStyleIfChanged(el, 'position', 'fixed')
  applyStyleIfChanged(el, 'right', 'auto')
  applyStyleIfChanged(el, 'bottom', 'auto')
  applyStyleIfChanged(el, 'margin', '0px')

  const vw = window.innerWidth
  const vh = window.innerHeight
  const viewportMaxW = Math.max(180, Math.floor(vw - options.margin * 2))
  applyStyleIfChanged(el, 'maxWidth', `${viewportMaxW}px`)

  const anchorRect = anchor.getBoundingClientRect()
  const naturalSize = measurePopoverNaturalSize(el)

  const fit = computePopoverFitPosition(
    anchorRect,
    naturalSize,
    { width: vw, height: vh },
    options,
  )

  applyStyleIfChanged(el, 'left', `${fit.left}px`)
  applyStyleIfChanged(el, 'top', `${fit.top}px`)
  applyStyleIfChanged(el, 'maxHeight', `${fit.maxHeight}px`)

  const needsScroll = el.scrollHeight > fit.maxHeight + 1
  if (needsScroll) {
    applyStyleIfChanged(el, 'overflowY', 'auto')
  } else if (el.style.overflowY === 'auto') {
    applyStyleIfChanged(el, 'overflowY', '')
  }

  const nextFlipX = fit.flippedX ? 'true' : 'false'
  const nextFlipY = fit.flippedY ? 'true' : 'false'
  if (el.dataset.popoverFlipX !== nextFlipX) el.dataset.popoverFlipX = nextFlipX
  if (el.dataset.popoverFlipY !== nextFlipY) el.dataset.popoverFlipY = nextFlipY
}

export const popoverFitDirective: ObjectDirective<HTMLElement, PopoverFitBindingValue> = {
  mounted(el, binding) {
    if (typeof window === 'undefined') return
    let rafId: number | null = null
    const state: PopoverFitState = {
      options: normalizePopoverFitOptions(binding.value),
      update: () => {
        if (!el.isConnected) return
        positionPopoverElement(el, state.options)
      },
      cleanup: () => {
        if (rafId !== null) {
          cancelAnimationFrame(rafId)
          rafId = null
        }
        ro?.disconnect()
        window.removeEventListener('resize', scheduleUpdate)
        document.removeEventListener('scroll', handleScroll, true)
      },
    }

    const scheduleUpdate = () => {
      if (rafId !== null) return
      rafId = requestAnimationFrame(() => {
        rafId = null
        state.update()
      })
    }

    const handleScroll = (event: Event) => {
      const target = event.target as Node | null
      if (target && (target === el || el.contains(target))) {
        return
      }
      scheduleUpdate()
    }

    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(scheduleUpdate) : null
    ro?.observe(el)
    if (el.parentElement) ro?.observe(el.parentElement)
    window.addEventListener('resize', scheduleUpdate)
    document.addEventListener('scroll', handleScroll, true)

    FIT_STATE_MAP.set(el, state)
    state.update()
    scheduleUpdate()
  },

  updated(el, binding) {
    const state = FIT_STATE_MAP.get(el)
    if (!state) return
    state.options = normalizePopoverFitOptions(binding.value)
    state.update()
  },

  unmounted(el) {
    const state = FIT_STATE_MAP.get(el)
    if (!state) return
    state.cleanup()
    FIT_STATE_MAP.delete(el)
  },
}
