<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { Check, Copy, Minus, Square, X } from 'lucide-vue-next'
import { isTauriRuntime } from '../../services/hostClient.ts'
import { useCaptureStore } from '../../stores/capture.ts'
import { useDomainContextStore } from '../../stores/domainContext.ts'
import { useStorageStore } from '../../stores/storage.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import { useWorkspaceStore } from '../../stores/workspace.ts'
import {
  buildDesktopMenuBar,
  type DesktopMenuAction,
  type DesktopMenuEntry,
  type DesktopMenuGroup,
  type DesktopMenuItem,
} from '../../utils/appMenuModel.ts'

const props = defineProps<{
  hasSidebar: boolean
  sidebarVisible: boolean
}>()

const emit = defineEmits<{
  (e: 'action', action: DesktopMenuAction): void
}>()

const { t } = useI18n()
const workbench = useWorkbenchStore()
const workspace = useWorkspaceStore()
const domainContext = useDomainContextStore()
const storage = useStorageStore()
const capture = useCaptureStore()

const rootRef = ref<HTMLElement | null>(null)
const openMenuId = ref<DesktopMenuGroup['id'] | null>(null)
const focusedItemIndex = ref(-1)
const isMaximized = ref(false)
let unlistenResize: (() => void) | null = null

const windowTitle = computed(() => {
  const badge = domainContext.formatBadgeLabel(workbench.locale === 'en-US' ? 'en-US' : 'zh-CN')
  return `MengDeck — ${badge}`
})

const menuGroups = computed<DesktopMenuGroup[]>(() =>
  buildDesktopMenuBar({
    t: (key: string) => t(key),
    hasWorkspace: Boolean(workspace.activeWorkspaceId || storage.gatewayStatus),
    hasSidebar: props.hasSidebar,
    sidebarVisible: props.sidebarVisible,
    trafficDrawerOpen: workbench.trafficDrawerOpen,
    theme: workbench.theme,
    mockRunning: Boolean(workspace.activeMockStatus?.running || storage.isGatewayRunning),
    captureRunning: capture.status.running,
    systemProxyEnabled: capture.status.system_proxy_enabled,
    recordingPaused: capture.status.recording_paused,
    breakpointsEnabled: capture.status.breakpoints_enabled,
    pendingCount: capture.pendingIntercepts.length,
    isMaximized: isMaximized.value,
  }),
)

const activeGroup = computed<DesktopMenuGroup | null>(() => {
  if (!openMenuId.value) return null
  return menuGroups.value.find((group) => group.id === openMenuId.value) ?? null
})

function syncMaximizedDomFlag(maximized: boolean): void {
  isMaximized.value = maximized
  if (typeof document === 'undefined' || !document.documentElement) return
  document.documentElement.dataset.windowMaximized = maximized ? 'true' : 'false'
  document.documentElement.classList.toggle('is-window-maximized', maximized)
}

function getEnabledIndices(group: DesktopMenuGroup): number[] {
  const indices: number[] = []
  group.items.forEach((entry, index) => {
    if (entry.type === 'item' && !entry.disabled) {
      indices.push(index)
    }
  })
  return indices
}

function closeMenu(restoreTriggerFocus = false): void {
  const prevId = openMenuId.value
  openMenuId.value = null
  focusedItemIndex.value = -1
  if (restoreTriggerFocus && prevId && rootRef.value) {
    const trigger = rootRef.value.querySelector<HTMLButtonElement>(
      `[data-menu-trigger="${prevId}"]`,
    )
    trigger?.focus()
  }
}

function openGroup(groupId: DesktopMenuGroup['id'], selectFirst = false): void {
  openMenuId.value = groupId
  if (!selectFirst) {
    focusedItemIndex.value = -1
    return
  }
  const group = menuGroups.value.find((g) => g.id === groupId)
  if (!group) {
    focusedItemIndex.value = -1
    return
  }
  const enabled = getEnabledIndices(group)
  focusedItemIndex.value = enabled.length > 0 ? enabled[0] : -1
}

function toggleGroup(groupId: DesktopMenuGroup['id']): void {
  if (openMenuId.value === groupId) {
    closeMenu()
  } else {
    openGroup(groupId, false)
  }
}

function handleTriggerMouseEnter(groupId: DesktopMenuGroup['id']): void {
  if (openMenuId.value !== null && openMenuId.value !== groupId) {
    openGroup(groupId, false)
  }
}

function cycleGroup(delta: number): void {
  const groups = menuGroups.value
  if (groups.length === 0) return
  const currentIdx = groups.findIndex((g) => g.id === openMenuId.value)
  const baseIdx = currentIdx >= 0 ? currentIdx : 0
  const nextIdx = (baseIdx + delta + groups.length) % groups.length
  openGroup(groups[nextIdx].id, true)
}

function moveHighlight(delta: number): void {
  const group = activeGroup.value
  if (!group) return
  const enabled = getEnabledIndices(group)
  if (enabled.length === 0) {
    focusedItemIndex.value = -1
    return
  }
  const pos = enabled.indexOf(focusedItemIndex.value)
  if (pos < 0) {
    focusedItemIndex.value = delta >= 0 ? enabled[0] : enabled[enabled.length - 1]
    return
  }
  const nextPos = (pos + delta + enabled.length) % enabled.length
  focusedItemIndex.value = enabled[nextPos]
}

async function runWindowControl(kind: 'minimize' | 'toggle_maximize' | 'close'): Promise<void> {
  if (!isTauriRuntime()) return
  try {
    const { getCurrentWindow } = await import('@tauri-apps/api/window')
    const win = getCurrentWindow()
    if (kind === 'minimize') {
      await win.minimize()
    } else if (kind === 'toggle_maximize') {
      await win.toggleMaximize()
      syncMaximizedDomFlag(await win.isMaximized())
    } else {
      await win.close()
    }
  } catch {
    // Ignore errors outside a native window context.
  }
}

function handleMenuItemClick(item: DesktopMenuItem): void {
  if (item.disabled) return
  closeMenu()
  if (item.id === 'window_minimize') {
    void runWindowControl('minimize')
    return
  }
  if (item.id === 'window_toggle_maximize') {
    void runWindowControl('toggle_maximize')
    return
  }
  if (item.id === 'window_close') {
    void runWindowControl('close')
    return
  }
  emit('action', item.id)
}

function handleTitlebarKeyDown(event: KeyboardEvent): void {
  if (!openMenuId.value) return
  if (event.key === 'Escape') {
    event.preventDefault()
    event.stopPropagation()
    closeMenu(true)
    return
  }
  if (event.key === 'ArrowRight') {
    event.preventDefault()
    event.stopPropagation()
    cycleGroup(1)
    return
  }
  if (event.key === 'ArrowLeft') {
    event.preventDefault()
    event.stopPropagation()
    cycleGroup(-1)
    return
  }
  if (event.key === 'ArrowDown') {
    event.preventDefault()
    event.stopPropagation()
    moveHighlight(1)
    return
  }
  if (event.key === 'ArrowUp') {
    event.preventDefault()
    event.stopPropagation()
    moveHighlight(-1)
    return
  }
  if (event.key === 'Enter' || event.key === ' ') {
    const group = activeGroup.value
    if (!group || focusedItemIndex.value < 0) return
    const entry = group.items[focusedItemIndex.value]
    if (entry && entry.type === 'item' && !entry.disabled) {
      event.preventDefault()
      event.stopPropagation()
      handleMenuItemClick(entry)
    }
  }
}

function handleTriggerKeyDown(event: KeyboardEvent, groupId: DesktopMenuGroup['id']): void {
  if (event.key === 'ArrowDown' || event.key === 'Enter' || event.key === ' ') {
    event.preventDefault()
    openGroup(groupId, true)
  } else if (event.key === 'ArrowRight') {
    event.preventDefault()
    const groups = menuGroups.value
    const idx = groups.findIndex((g) => g.id === groupId)
    const next = groups[(idx + 1) % groups.length]
    if (next) {
      const btn = rootRef.value?.querySelector<HTMLButtonElement>(`[data-menu-trigger="${next.id}"]`)
      btn?.focus()
      if (openMenuId.value !== null) openGroup(next.id, true)
    }
  } else if (event.key === 'ArrowLeft') {
    event.preventDefault()
    const groups = menuGroups.value
    const idx = groups.findIndex((g) => g.id === groupId)
    const prev = groups[(idx - 1 + groups.length) % groups.length]
    if (prev) {
      const btn = rootRef.value?.querySelector<HTMLButtonElement>(`[data-menu-trigger="${prev.id}"]`)
      btn?.focus()
      if (openMenuId.value !== null) openGroup(prev.id, true)
    }
  }
}

function handleDocumentMouseDown(event: MouseEvent): void {
  if (!openMenuId.value) return
  const target = event.target as Node | null
  if (rootRef.value && target && !rootRef.value.contains(target)) {
    closeMenu()
  }
}

function handleWindowBlur(): void {
  if (openMenuId.value) closeMenu()
}

function handleRootFocusOut(event: FocusEvent): void {
  if (!openMenuId.value) return
  const nextTarget = event.relatedTarget as Node | null
  if (nextTarget && rootRef.value && !rootRef.value.contains(nextTarget)) {
    closeMenu()
  }
}

function isItemHighlighted(entry: DesktopMenuEntry, index: number): boolean {
  return entry.type === 'item' && !entry.disabled && focusedItemIndex.value === index
}

onMounted(async () => {
  document.addEventListener('mousedown', handleDocumentMouseDown)
  window.addEventListener('blur', handleWindowBlur)
  window.addEventListener('keydown', handleTitlebarKeyDown, true)

  if (isTauriRuntime()) {
    try {
      const { getCurrentWindow } = await import('@tauri-apps/api/window')
      const win = getCurrentWindow()
      syncMaximizedDomFlag(await win.isMaximized())
      unlistenResize = await win.onResized(async () => {
        try {
          syncMaximizedDomFlag(await win.isMaximized())
        } catch {
          // Ignore transient resize query errors.
        }
      })
    } catch {
      syncMaximizedDomFlag(false)
    }
  } else {
    syncMaximizedDomFlag(false)
  }
})

onBeforeUnmount(() => {
  document.removeEventListener('mousedown', handleDocumentMouseDown)
  window.removeEventListener('blur', handleWindowBlur)
  window.removeEventListener('keydown', handleTitlebarKeyDown, true)
  try {
    unlistenResize?.()
  } catch {
    // Ignore listener cleanup errors.
  }
  unlistenResize = null
})
</script>

<template>
  <div
    ref="rootRef"
    class="desktop-window-bar"
    data-testid="desktop-window-bar"
    :aria-label="t('menuBar.appMenuLabel')"
    @focusout="handleRootFocusOut"
  >
    <!-- Left: Brand Icon + Application Menu Bar -->
    <div class="window-bar-left" data-tauri-drag-region="false">
      <div class="window-brand" aria-hidden="true">
        <svg
          xmlns="http://www.w3.org/2000/svg"
          width="18"
          height="18"
          viewBox="200 202 618 618"
          fill="currentColor"
          aria-hidden="true"
        >
          <path d="M 424 222 C 470 256, 510 300, 538 346 C 472 336, 404 334, 336 340 C 362 292, 392 250, 424 222 Z" />
          <path d="M 322 372 C 398 362, 474 366, 542 384 C 546 418, 542 452, 530 484 C 452 470, 372 470, 294 484 C 300 444, 309 406, 322 372 Z" />
          <path d="M 286 516 C 368 500, 448 500, 520 516 C 510 546, 498 574, 484 598 C 414 588, 344 592, 274 606 C 276 574, 280 544, 286 516 Z" />
          <path d="M 626 340 C 664 370, 694 408, 714 452 C 664 442, 614 438, 566 442 C 582 402, 602 368, 626 340 Z" />
          <path d="M 558 474 C 614 466, 670 472, 722 490 C 728 526, 722 560, 710 590 C 654 582, 596 586, 542 598 C 544 556, 549 514, 558 474 Z" />
          <path d="M 222 612 C 366 658, 578 656, 796 586 C 760 658, 704 696, 624 704 L 352 704 C 282 702, 240 670, 222 612 Z" />
          <path d="M 244 736 C 330 718, 412 718, 496 734 C 580 750, 668 748, 756 728 C 674 762, 580 768, 492 752 C 410 736, 326 738, 244 736 Z" />
          <path d="M 324 780 C 402 766, 476 766, 548 778 C 608 788, 662 786, 712 772 C 660 800, 602 806, 542 794 C 468 780, 398 782, 324 780 Z" />
        </svg>
      </div>

      <nav class="window-menubar" role="menubar" :aria-label="t('menuBar.appMenuLabel')">
        <div
          v-for="group in menuGroups"
          :key="group.id"
          class="menubar-group"
        >
          <button
            type="button"
            role="menuitem"
            class="menubar-trigger"
            :class="{ 'is-open': openMenuId === group.id }"
            :data-menu-trigger="group.id"
            :data-testid="`menubar-trigger-${group.id}`"
            aria-haspopup="menu"
            :aria-expanded="openMenuId === group.id"
            @mousedown.prevent
            @click="toggleGroup(group.id)"
            @mouseenter="handleTriggerMouseEnter(group.id)"
            @keydown="handleTriggerKeyDown($event, group.id)"
          >
            {{ group.label }}
          </button>

          <div
            v-if="openMenuId === group.id"
            v-popover-fit="{ align: 'left', gap: 0 }"
            class="menubar-dropdown"
            role="menu"
            :aria-label="group.label"
            data-tauri-drag-region="false"
            :data-testid="`menubar-dropdown-${group.id}`"
          >
            <template v-for="(entry, idx) in group.items" :key="entry.id">
              <div v-if="entry.type === 'separator'" class="menubar-sep" role="separator" />
              <button
                v-else
                type="button"
                class="menubar-item"
                :class="{
                  'is-disabled': entry.disabled,
                  'is-highlighted': isItemHighlighted(entry, idx),
                }"
                :role="entry.checked !== undefined ? 'menuitemcheckbox' : 'menuitem'"
                :aria-checked="entry.checked !== undefined ? entry.checked : undefined"
                :disabled="entry.disabled"
                :data-testid="`menubar-item-${entry.id}`"
                @mousedown.prevent
                @mouseenter="!entry.disabled && (focusedItemIndex = idx)"
                @click="handleMenuItemClick(entry)"
              >
                <span class="menubar-item-check" aria-hidden="true">
                  <Check v-if="entry.checked" :size="13" />
                </span>
                <span class="menubar-item-label">{{ entry.label }}</span>
                <span v-if="entry.shortcut" class="menubar-item-shortcut sm-mono">
                  {{ entry.shortcut }}
                </span>
              </button>
            </template>
          </div>
        </div>
      </nav>
    </div>

    <!-- Center: Draggable Title Region -->
    <div
      class="window-bar-drag"
      data-tauri-drag-region
      @dblclick="runWindowControl('toggle_maximize')"
    >
      <span class="window-bar-title truncate">{{ windowTitle }}</span>
    </div>

    <!-- Right: Native Windows 11 Style Window Controls -->
    <div
      class="window-controls"
      role="group"
      :aria-label="t('menuBar.windowControlsLabel')"
      data-tauri-drag-region="false"
    >
      <button
        type="button"
        class="window-ctrl-btn"
        :title="t('menuBar.minimize')"
        :aria-label="t('menuBar.minimize')"
        data-testid="window-btn-minimize"
        @mousedown.prevent
        @click="runWindowControl('minimize')"
      >
        <Minus :size="13" aria-hidden="true" />
      </button>
      <button
        type="button"
        class="window-ctrl-btn"
        :title="isMaximized ? t('menuBar.restore') : t('menuBar.maximize')"
        :aria-label="isMaximized ? t('menuBar.restore') : t('menuBar.maximize')"
        data-testid="window-btn-maximize"
        @mousedown.prevent
        @click="runWindowControl('toggle_maximize')"
      >
        <Copy v-if="isMaximized" :size="11" aria-hidden="true" />
        <Square v-else :size="11" aria-hidden="true" />
      </button>
      <button
        type="button"
        class="window-ctrl-btn window-ctrl-btn--close"
        :title="t('menuBar.closeWindow')"
        :aria-label="t('menuBar.closeWindow')"
        data-testid="window-btn-close"
        @mousedown.prevent
        @click="runWindowControl('close')"
      >
        <X :size="14" aria-hidden="true" />
      </button>
    </div>
  </div>
</template>

<style scoped>
.desktop-window-bar {
  position: relative;
  z-index: var(--sm-z-menubar);
  height: var(--sm-windowbar-h);
  flex: 0 0 var(--sm-windowbar-h);
  display: flex;
  align-items: stretch;
  background: var(--sm-wb-panel-alt);
  border-bottom: 1px solid var(--sm-wb-border-subtle);
  user-select: none;
  font-family: var(--sm-font-sans);
}

.window-bar-left {
  display: flex;
  align-items: center;
  flex-shrink: 0;
  padding-left: 10px;
  gap: 6px;
}

.window-brand {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 18px;
  height: 18px;
  flex-shrink: 0;
  color: var(--sm-wb-text);
}

.window-menubar {
  display: flex;
  align-items: center;
  gap: 1px;
  height: 100%;
}

.menubar-group {
  position: relative;
  display: flex;
  align-items: center;
  height: 100%;
}

.menubar-trigger {
  height: 24px;
  padding: 0 8px;
  border: 0;
  border-radius: var(--sm-wb-radius-xs);
  background: transparent;
  color: var(--sm-wb-text-regular);
  font-size: 12px;
  font-weight: 400;
  line-height: 1;
  white-space: nowrap;
  transition:
    background var(--sm-wb-ease),
    color var(--sm-wb-ease);
}

.menubar-trigger:hover,
.menubar-trigger.is-open {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.menubar-dropdown {
  position: absolute;
  top: calc(100% - 2px);
  left: 0;
  z-index: var(--sm-z-menubar);
  min-width: 228px;
  padding: 4px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-elevated);
  box-shadow: var(--sm-wb-shadow-popover);
}

.menubar-sep {
  height: 1px;
  margin: 4px 6px;
  background: var(--sm-wb-border);
}

.menubar-item {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 5px 10px 5px 6px;
  border: 0;
  border-radius: var(--sm-wb-radius-xs);
  background: transparent;
  color: var(--sm-wb-text-regular);
  font-size: 12px;
  font-weight: 400;
  line-height: 1.35;
  text-align: left;
  white-space: nowrap;
}

.menubar-item:hover:not(:disabled),
.menubar-item.is-highlighted:not(:disabled) {
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-text);
}

.menubar-item.is-disabled,
.menubar-item:disabled {
  color: var(--sm-wb-text-muted);
  opacity: 0.55;
  cursor: default;
}

.menubar-item-check {
  width: 14px;
  height: 14px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--sm-wb-accent);
  flex-shrink: 0;
}

.menubar-item-label {
  flex: 1 1 auto;
  min-width: 0;
}

.menubar-item-shortcut {
  margin-left: 18px;
  font-size: 11px;
  color: var(--sm-wb-text-muted);
  flex-shrink: 0;
}

.window-bar-drag {
  flex: 1 1 auto;
  min-width: 48px;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 0 12px;
}

.window-bar-title {
  pointer-events: none;
  font-size: 11.5px;
  font-weight: 500;
  color: var(--sm-wb-text-muted);
}

.window-controls {
  display: flex;
  align-items: stretch;
  flex-shrink: 0;
}

.window-ctrl-btn {
  width: 46px;
  height: 100%;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border: 0;
  border-radius: 0;
  background: transparent;
  color: var(--sm-wb-text-secondary);
  transition:
    background var(--sm-wb-ease),
    color var(--sm-wb-ease);
}

.window-ctrl-btn:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.window-ctrl-btn--close:hover {
  background: var(--sm-window-close-hover-bg);
  color: var(--sm-window-close-hover-fg);
}

.truncate {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
