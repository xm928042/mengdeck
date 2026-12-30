<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import {
  GLOBAL_TOOLTIP_ATTR,
  computeGlobalTooltipPosition,
  findTooltipAnchor,
  getRichTooltip,
  isElementLike,
  reconcileTitleMutations,
  shouldBreakAllText,
  sweepTitleAttributes,
  type ElementLike,
  type NodeLike,
  type RichTooltipPayload,
} from '../../utils/globalTooltip.ts'

const INITIAL_SHOW_DELAY_MS = 220
const HIDE_DELAY_MS = 80
const SWITCH_GRACE_MS = 120

const visible = ref(false)
const tooltipText = ref('')
const tooltipRich = ref<RichTooltipPayload | null>(null)
const tooltipRef = ref<HTMLElement | null>(null)
const tooltipPos = ref<{ left: number; top: number }>({ left: 0, top: 0 })
const instant = ref(false)
const isBreakAllPlain = computed(
  () => !tooltipRich.value && shouldBreakAllText(tooltipText.value),
)
const isBreakAllCrumb = computed(() =>
  Boolean(
    tooltipRich.value &&
      (shouldBreakAllText(tooltipRich.value.prefix) ||
        shouldBreakAllText(tooltipRich.value.title)),
  ),
)

const selfRemoving = new WeakSet<object>()
let observer: MutationObserver | null = null
let activeAnchor: HTMLElement | null = null
let pendingAnchor: HTMLElement | null = null
let showTimer: ReturnType<typeof setTimeout> | null = null
let hideTimer: ReturnType<typeof setTimeout> | null = null
let graceTimer: ReturnType<typeof setTimeout> | null = null
let inSwitchGrace = false

function clearShowTimer(): void {
  if (showTimer !== null) {
    clearTimeout(showTimer)
    showTimer = null
  }
}

function clearHideTimer(): void {
  if (hideTimer !== null) {
    clearTimeout(hideTimer)
    hideTimer = null
  }
}

function clearGraceTimer(): void {
  if (graceTimer !== null) {
    clearTimeout(graceTimer)
    graceTimer = null
  }
}

function startSwitchGrace(): void {
  clearGraceTimer()
  inSwitchGrace = true
  graceTimer = setTimeout(() => {
    graceTimer = null
    inSwitchGrace = false
  }, SWITCH_GRACE_MS)
}

function hideImmediately(preserveGrace = false): void {
  clearShowTimer()
  clearHideTimer()
  if (visible.value && preserveGrace) {
    startSwitchGrace()
  } else if (!preserveGrace) {
    clearGraceTimer()
    inSwitchGrace = false
  }
  visible.value = false
  instant.value = false
  activeAnchor = null
  pendingAnchor = null
}

function updatePosition(anchorEl: HTMLElement): void {
  if (!anchorEl.isConnected) {
    hideImmediately()
    return
  }
  const rect = anchorEl.getBoundingClientRect()
  const vw = typeof window !== 'undefined' ? window.innerWidth : 1280
  const vh = typeof window !== 'undefined' ? window.innerHeight : 800
  const measured = tooltipRef.value?.getBoundingClientRect()
  const tipSize = {
    width: measured && measured.width > 0 ? measured.width : 280,
    height: measured && measured.height > 0 ? measured.height : 40,
  }
  tooltipPos.value = computeGlobalTooltipPosition(
    rect,
    tipSize,
    { width: vw, height: vh },
    { margin: 10, gap: 6 },
  )
}

function showTextForAnchor(anchorEl: HTMLElement, text: string, useInstant: boolean): void {
  clearShowTimer()
  clearHideTimer()
  activeAnchor = anchorEl
  pendingAnchor = null
  tooltipRich.value = null
  tooltipText.value = text
  instant.value = useInstant
  visible.value = true
  updatePosition(anchorEl)
  void nextTick(() => {
    if (activeAnchor === anchorEl && visible.value) {
      updatePosition(anchorEl)
    }
  })
}

function showRichForAnchor(
  anchorEl: HTMLElement,
  rich: RichTooltipPayload,
  useInstant: boolean,
): void {
  clearShowTimer()
  clearHideTimer()
  activeAnchor = anchorEl
  pendingAnchor = null
  tooltipText.value = ''
  tooltipRich.value = rich
  instant.value = useInstant
  visible.value = true
  updatePosition(anchorEl)
  void nextTick(() => {
    if (activeAnchor === anchorEl && visible.value) {
      updatePosition(anchorEl)
    }
  })
}

function scheduleHide(): void {
  clearShowTimer()
  pendingAnchor = null
  if (!visible.value) return
  clearHideTimer()
  hideTimer = setTimeout(() => {
    hideTimer = null
    hideImmediately(true)
  }, HIDE_DELAY_MS)
}

function isSameRichContent(a: RichTooltipPayload | null, b: RichTooltipPayload): boolean {
  if (!a) return false
  return JSON.stringify(a) === JSON.stringify(b)
}

function handlePointerOver(event: Event): void {
  if (typeof document === 'undefined') return
  const target = event.target as NodeLike | null
  const found = findTooltipAnchor(target, document.body, selfRemoving)
  if (!found || !(found.element instanceof HTMLElement)) {
    scheduleHide()
    return
  }

  const anchorEl = found.element
  if (anchorEl === activeAnchor && visible.value) {
    clearHideTimer()
    if (found.kind === 'rich') {
      if (!isSameRichContent(tooltipRich.value, found.rich)) {
        tooltipText.value = ''
        tooltipRich.value = found.rich
        void nextTick(() => {
          if (activeAnchor === anchorEl && visible.value) {
            updatePosition(anchorEl)
          }
        })
      }
    } else if (tooltipRich.value !== null || tooltipText.value !== found.text) {
      tooltipRich.value = null
      tooltipText.value = found.text
      void nextTick(() => {
        if (activeAnchor === anchorEl && visible.value) {
          updatePosition(anchorEl)
        }
      })
    }
    return
  }

  clearHideTimer()
  if (anchorEl === pendingAnchor) return

  if (visible.value || inSwitchGrace) {
    clearGraceTimer()
    inSwitchGrace = false
    if (found.kind === 'rich') {
      showRichForAnchor(anchorEl, found.rich, true)
    } else {
      showTextForAnchor(anchorEl, found.text, true)
    }
    return
  }

  clearShowTimer()
  pendingAnchor = anchorEl
  showTimer = setTimeout(() => {
    showTimer = null
    if (!anchorEl.isConnected) {
      pendingAnchor = null
      return
    }
    const latestText = anchorEl.getAttribute(GLOBAL_TOOLTIP_ATTR)?.trim()
    if (latestText) {
      showTextForAnchor(anchorEl, latestText, false)
      return
    }
    const latestRich = getRichTooltip(anchorEl)
    if (latestRich) {
      showRichForAnchor(anchorEl, latestRich, false)
      return
    }
    pendingAnchor = null
  }, INITIAL_SHOW_DELAY_MS)
}

function handlePointerOut(event: MouseEvent | PointerEvent): void {
  const current = activeAnchor ?? pendingAnchor
  if (!current) return
  const related = event.relatedTarget as Node | null
  if (related && current.contains(related)) {
    return
  }
  scheduleHide()
}

function handleFocusIn(event: FocusEvent): void {
  if (typeof document === 'undefined') return
  const target = event.target as Element | null
  if (!target || typeof target.matches !== 'function') return
  let isFocusVisible = false
  try {
    isFocusVisible = target.matches(':focus-visible')
  } catch {
    return
  }
  if (!isFocusVisible) return

  const found = findTooltipAnchor(target as unknown as NodeLike, document.body, selfRemoving)
  if (!found || !(found.element instanceof HTMLElement)) return
  if (found.kind === 'rich') {
    showRichForAnchor(found.element, found.rich, false)
  } else {
    showTextForAnchor(found.element, found.text, false)
  }
}

function handleFocusOut(): void {
  hideImmediately()
}

function handleKeyDown(event: KeyboardEvent): void {
  if (event.key === 'Escape' || event.key === 'Enter' || event.key === ' ') {
    hideImmediately()
  }
}

function handleDismissEvent(): void {
  hideImmediately()
}

function handleMutations(records: MutationRecord[]): void {
  const attrTargets = new Set<ElementLike>()
  for (const record of records) {
    if (record.type === 'attributes') {
      if (isElementLike(record.target)) {
        attrTargets.add(record.target)
      }
      continue
    }
    if (record.type === 'childList') {
      for (let i = 0; i < record.addedNodes.length; i += 1) {
        const node = record.addedNodes[i]
        if (node.nodeType === 1) {
          sweepTitleAttributes(node as Element, selfRemoving)
        }
      }
    }
  }

  const changed = attrTargets.size > 0
    ? reconcileTitleMutations(attrTargets, selfRemoving)
    : new Set<ElementLike>()

  if (!activeAnchor) return
  if (!activeAnchor.isConnected) {
    hideImmediately()
    return
  }
  if (changed.has(activeAnchor) && tooltipRich.value === null) {
    const latestText = activeAnchor.getAttribute(GLOBAL_TOOLTIP_ATTR)?.trim()
    if (!latestText) {
      const fallbackRich = getRichTooltip(activeAnchor)
      if (fallbackRich) {
        tooltipText.value = ''
        tooltipRich.value = fallbackRich
      } else {
        hideImmediately()
      }
      return
    }
    if (tooltipText.value !== latestText) {
      tooltipText.value = latestText
      const current = activeAnchor
      void nextTick(() => {
        if (activeAnchor === current && visible.value) {
          updatePosition(current)
        }
      })
    }
  }
}

onMounted(() => {
  if (typeof document === 'undefined' || !document.body) return
  sweepTitleAttributes(document.body, selfRemoving)

  observer = new MutationObserver(handleMutations)
  observer.observe(document.body, {
    subtree: true,
    childList: true,
    attributes: true,
    attributeFilter: ['title'],
  })

  document.addEventListener('pointerover', handlePointerOver, true)
  document.addEventListener('mouseover', handlePointerOver, true)
  document.addEventListener('pointerout', handlePointerOut, true)
  document.addEventListener('mouseleave', handlePointerOut, true)
  document.addEventListener('focusin', handleFocusIn, true)
  document.addEventListener('focusout', handleFocusOut, true)
  document.addEventListener('pointerdown', handleDismissEvent, true)
  document.addEventListener('mousedown', handleDismissEvent, true)
  document.addEventListener('wheel', handleDismissEvent, { capture: true, passive: true })
  document.addEventListener('scroll', handleDismissEvent, { capture: true, passive: true })
  document.addEventListener('keydown', handleKeyDown, true)
  window.addEventListener('blur', handleDismissEvent)
  window.addEventListener('resize', handleDismissEvent)
})

onBeforeUnmount(() => {
  hideImmediately()
  observer?.disconnect()
  observer = null
  if (typeof document === 'undefined') return
  document.removeEventListener('pointerover', handlePointerOver, true)
  document.removeEventListener('mouseover', handlePointerOver, true)
  document.removeEventListener('pointerout', handlePointerOut, true)
  document.removeEventListener('mouseleave', handlePointerOut, true)
  document.removeEventListener('focusin', handleFocusIn, true)
  document.removeEventListener('focusout', handleFocusOut, true)
  document.removeEventListener('pointerdown', handleDismissEvent, true)
  document.removeEventListener('mousedown', handleDismissEvent, true)
  document.removeEventListener('wheel', handleDismissEvent, true)
  document.removeEventListener('scroll', handleDismissEvent, true)
  document.removeEventListener('keydown', handleKeyDown, true)
  window.removeEventListener('blur', handleDismissEvent)
  window.removeEventListener('resize', handleDismissEvent)
})
</script>

<template>
  <Teleport to="body">
    <Transition name="sm-global-tip">
      <div
        v-if="visible && (tooltipRich || tooltipText)"
        ref="tooltipRef"
        class="sm-global-tooltip"
        :class="{ 'is-rich': Boolean(tooltipRich), 'is-break-all': isBreakAllPlain }"
        :data-instant="instant ? 'true' : undefined"
        role="tooltip"
        data-testid="global-tooltip"
        :style="{ left: `${tooltipPos.left}px`, top: `${tooltipPos.top}px` }"
      >
        <template v-if="tooltipRich">
          <div class="sm-gtip-head">
            <span
              v-if="tooltipRich.badge"
              class="sm-gtip-badge sm-mono"
              :class="`sm-gtip-badge--${tooltipRich.badgeTone || 'neutral'}`"
            >
              {{ tooltipRich.badge }}
            </span>
            <div class="sm-gtip-crumb" :class="{ 'is-break-all': isBreakAllCrumb }">
              <template v-if="tooltipRich.prefix">
                <span class="sm-gtip-prefix">{{ tooltipRich.prefix }}</span>
                <span class="sm-gtip-sep" aria-hidden="true">/</span>
              </template>
              <strong class="sm-gtip-title">{{ tooltipRich.title }}</strong>
            </div>
          </div>

          <div
            v-if="tooltipRich.subtitle"
            class="sm-gtip-sub"
            :class="{ 'sm-mono': tooltipRich.subtitleMono !== false }"
          >
            {{ tooltipRich.subtitle }}
          </div>

          <div v-if="tooltipRich.meta && tooltipRich.meta.length > 0" class="sm-gtip-meta">
            <span
              v-for="(item, idx) in tooltipRich.meta"
              :key="`${idx}-${item.label}`"
              class="sm-gtip-meta-item"
            >
              <span class="sm-gtip-meta-label">{{ item.label }}</span>
              <span
                class="sm-gtip-meta-val"
                :class="[
                  item.mono ? 'sm-mono' : '',
                  item.tone && item.tone !== 'default' ? `is-${item.tone}` : '',
                ]"
              >
                {{ item.value }}
              </span>
            </span>
          </div>
        </template>
        <template v-else>{{ tooltipText }}</template>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.sm-global-tooltip {
  position: fixed;
  z-index: var(--sm-wb-z-tooltip);
  width: max-content;
  max-width: min(540px, calc(100vw - 24px));
  padding: 7px 10px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border-strong);
  background: var(--sm-wb-elevated);
  box-shadow: var(--sm-wb-shadow-popover);
  color: var(--sm-wb-text);
  font-family: var(--sm-font-sans);
  font-size: 12px;
  font-weight: 500;
  line-height: 1.45;
  white-space: pre-wrap;
  word-break: normal;
  overflow-wrap: break-word;
  pointer-events: none;
}

.sm-global-tooltip.is-rich {
  display: flex;
  flex-direction: column;
  gap: 5px;
  padding: 8px 11px;
  white-space: normal;
}

.sm-gtip-head {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  min-width: 0;
}

.sm-gtip-badge {
  flex-shrink: 0;
  margin-top: 2px;
  padding: 2px 5px;
  border-radius: var(--sm-wb-radius-xs);
  font-size: 10px;
  font-weight: 700;
  line-height: 1;
  letter-spacing: 0.02em;
  white-space: nowrap;
  text-box-trim: none;
  color: var(--sm-badge-neutral-fg);
  background: var(--sm-badge-neutral-bg);
}

.sm-gtip-badge--get { color: var(--sm-badge-get-fg); background: var(--sm-badge-get-bg); }
.sm-gtip-badge--post { color: var(--sm-badge-post-fg); background: var(--sm-badge-post-bg); }
.sm-gtip-badge--put { color: var(--sm-badge-put-fg); background: var(--sm-badge-put-bg); }
.sm-gtip-badge--patch { color: var(--sm-badge-patch-fg); background: var(--sm-badge-patch-bg); }
.sm-gtip-badge--delete { color: var(--sm-badge-delete-fg); background: var(--sm-badge-delete-bg); }
.sm-gtip-badge--graphql { color: var(--sm-badge-graphql-fg); background: var(--sm-badge-graphql-bg); }
.sm-gtip-badge--sse { color: var(--sm-badge-sse-fg); background: var(--sm-badge-sse-bg); }
.sm-gtip-badge--websocket { color: var(--sm-badge-websocket-fg); background: var(--sm-badge-websocket-bg); }
.sm-gtip-badge--grpc { color: var(--sm-badge-grpc-fg); background: var(--sm-badge-grpc-bg); }
.sm-gtip-badge--success { color: var(--sm-wb-success); background: var(--sm-wb-success-soft); }
.sm-gtip-badge--warning { color: var(--sm-wb-warning); background: var(--sm-wb-warning-soft); }
.sm-gtip-badge--danger { color: var(--sm-wb-danger); background: var(--sm-wb-danger-soft); }
.sm-gtip-badge--accent { color: var(--sm-wb-accent); background: var(--sm-wb-accent-soft); }

.sm-gtip-crumb {
  flex: 1 1 auto;
  min-width: 0;
  font-size: 12.5px;
  line-height: 1.45;
  overflow-wrap: break-word;
  word-break: normal;
}

.sm-global-tooltip.is-break-all,
.sm-gtip-crumb.is-break-all {
  word-break: break-all;
  overflow-wrap: anywhere;
}

.sm-gtip-prefix {
  color: var(--sm-wb-text-secondary);
  font-weight: 400;
}

.sm-gtip-sep {
  margin: 0 5px;
  color: var(--sm-wb-text-muted);
  font-weight: 400;
}

.sm-gtip-title {
  color: var(--sm-wb-text);
  font-weight: 600;
}

.sm-gtip-sub {
  padding-top: 4px;
  border-top: 1px solid var(--sm-wb-border-subtle);
  font-size: 11px;
  line-height: 1.4;
  color: var(--sm-wb-text-secondary);
  white-space: pre-wrap;
  word-break: break-all;
  overflow-wrap: anywhere;
}

.sm-gtip-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 12px;
  padding-top: 4px;
  border-top: 1px solid var(--sm-wb-border-subtle);
  font-size: 11px;
  line-height: 1.35;
}

.sm-gtip-meta-item {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.sm-gtip-meta-label {
  color: var(--sm-wb-text-muted);
  font-weight: 400;
}

.sm-gtip-meta-val {
  color: var(--sm-wb-text-regular);
  font-weight: 500;
  white-space: nowrap;
}

.sm-gtip-meta-val.is-success { color: var(--sm-wb-success); }
.sm-gtip-meta-val.is-warning { color: var(--sm-wb-warning); }
.sm-gtip-meta-val.is-danger { color: var(--sm-wb-danger); }
.sm-gtip-meta-val.is-accent { color: var(--sm-wb-accent); }

.sm-global-tip-enter-active,
.sm-global-tip-leave-active {
  transition: opacity var(--sm-wb-ease), transform var(--sm-wb-ease);
}

.sm-global-tooltip[data-instant='true'] {
  transition: none;
}

.sm-global-tip-enter-from,
.sm-global-tip-leave-to {
  opacity: 0;
  transform: translateY(4px);
}

@media (prefers-reduced-motion: reduce) {
  .sm-global-tip-enter-active,
  .sm-global-tip-leave-active {
    transform: none;
    transition: opacity 90ms ease;
  }

  .sm-global-tip-enter-from,
  .sm-global-tip-leave-to {
    transform: none;
  }
}
</style>
