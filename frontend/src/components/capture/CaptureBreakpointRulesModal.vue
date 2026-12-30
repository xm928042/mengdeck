<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { PauseCircle, Plus, Save, Trash2, X } from 'lucide-vue-next'
import { useCaptureStore } from '../../stores/capture.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import type { CaptureBreakpointRule } from '../../types/host.ts'
import type { RichTooltipMetaItem, RichTooltipPayload } from '../../utils/globalTooltip.ts'
import { formatHostError } from '../../utils/hostError.ts'

const { t } = useI18n()
const capture = useCaptureStore()
const workbench = useWorkbenchStore()

const draftId = ref('')
const draftName = ref('')
const draftEnabled = ref(true)
const draftPattern = ref('*')
const draftIsRegex = ref(false)
const draftMethods = ref('')
const draftBreakReq = ref(true)
const draftBreakResp = ref(false)
const draftStatusFilter = ref('')
const draftSortOrder = ref(1)
const formError = ref('')

function phaseBadgeLabel(rule: CaptureBreakpointRule): string {
  if (rule.break_request && rule.break_response) return 'R·S'
  if (rule.break_request) return 'R'
  if (rule.break_response) return 'S'
  return '-'
}

function breakpointRuleTooltip(rule: CaptureBreakpointRule): RichTooltipPayload {
  const phaseLabel =
    rule.break_request && rule.break_response
      ? `${t('capture.breakpoint.ruleBreakReq')} + ${t('capture.breakpoint.ruleBreakResp')}`
      : rule.break_request
        ? t('capture.breakpoint.ruleBreakReq')
        : rule.break_response
          ? t('capture.breakpoint.ruleBreakResp')
          : '-'
  const meta: RichTooltipMetaItem[] = [
    {
      label: t('notifications.richTip.status'),
      value: rule.enabled ? t('notifications.richTip.enabled') : t('notifications.richTip.disabled'),
      tone: rule.enabled ? 'success' : 'default',
    },
    { label: t('notifications.richTip.phase'), value: phaseLabel },
    {
      label: t('notifications.richTip.mode'),
      value: rule.is_regex ? t('notifications.richTip.regex') : t('notifications.richTip.wildcard'),
    },
    {
      label: t('notifications.richTip.methods'),
      value: rule.methods.length > 0 ? rule.methods.join(', ') : t('notifications.richTip.allMethods'),
      mono: rule.methods.length > 0,
    },
    {
      label: t('notifications.richTip.priority'),
      value: `#${rule.sort_order || 1}`,
      mono: true,
    },
  ]
  if (rule.status_filter) {
    meta.push({
      label: t('notifications.richTip.statusFilter'),
      value: rule.status_filter,
      mono: true,
    })
  }
  return {
    badge: phaseBadgeLabel(rule),
    badgeTone: rule.enabled ? 'warning' : 'neutral',
    prefix: rule.enabled ? t('notifications.richTip.enabled') : t('notifications.richTip.disabled'),
    title: rule.name || rule.url_pattern,
    subtitle: rule.url_pattern,
    subtitleMono: true,
    meta,
  }
}

function closeModal(): void {
  capture.breakpointRulesModalOpen = false
}

function loadRule(rule: CaptureBreakpointRule): void {
  formError.value = ''
  draftId.value = rule.id
  draftName.value = rule.name
  draftEnabled.value = rule.enabled
  draftPattern.value = rule.url_pattern
  draftIsRegex.value = rule.is_regex
  draftMethods.value = rule.methods.join(',')
  draftBreakReq.value = rule.break_request
  draftBreakResp.value = rule.break_response
  draftStatusFilter.value = rule.status_filter ?? ''
  draftSortOrder.value = rule.sort_order || 1
}

function startNewRule(): void {
  formError.value = ''
  draftId.value = `bp-${Date.now()}`
  draftName.value = ''
  draftEnabled.value = true
  draftPattern.value = '*/api/*'
  draftIsRegex.value = false
  draftMethods.value = ''
  draftBreakReq.value = true
  draftBreakResp.value = false
  draftStatusFilter.value = ''
  draftSortOrder.value = capture.breakpoints.length + 1
}

watch(
  () => capture.breakpointRulesModalOpen,
  (open) => {
    if (open) {
      formError.value = ''
      const existing = draftId.value
        ? capture.breakpoints.find((r) => r.id === draftId.value)
        : undefined
      if (existing) {
        loadRule(existing)
      } else if (capture.breakpoints.length > 0) {
        loadRule(capture.breakpoints[0])
      } else {
        startNewRule()
      }
    }
  },
)

async function handleSave(): Promise<void> {
  formError.value = ''
  if (!draftBreakReq.value && !draftBreakResp.value) {
    formError.value = `${t('capture.breakpoint.ruleBreakReq')} / ${t('capture.breakpoint.ruleBreakResp')}`
    return
  }
  const sortOrder = Math.max(1, Math.round(Number(draftSortOrder.value) || 1))
  const rule: CaptureBreakpointRule = {
    id: draftId.value || `bp-${Date.now()}`,
    name: draftName.value.trim() || draftPattern.value.trim(),
    enabled: draftEnabled.value,
    url_pattern: draftPattern.value.trim(),
    is_regex: draftIsRegex.value,
    methods: draftMethods.value
      .split(',')
      .map((s) => s.trim().toUpperCase())
      .filter(Boolean),
    break_request: draftBreakReq.value,
    break_response: draftBreakResp.value,
    status_filter: draftStatusFilter.value.trim() || null,
    sort_order: sortOrder,
  }
  const ok = await capture.saveBreakpoint(rule)
  if (!ok && capture.lastError) {
    formError.value = formatHostError(capture.lastError, workbench.locale)
    return
  }
  draftId.value = rule.id
  draftSortOrder.value = sortOrder
  capture.setNotice('success', t('capture.toast.breakpointSaved'))
}

async function handleToggleEnabled(rule: CaptureBreakpointRule): Promise<void> {
  formError.value = ''
  const nextEnabled = !rule.enabled
  const ok = await capture.saveBreakpoint({ ...rule, enabled: nextEnabled })
  if (!ok) {
    if (capture.lastError) {
      formError.value = formatHostError(capture.lastError, workbench.locale)
    }
    return
  }
  if (draftId.value === rule.id) {
    draftEnabled.value = nextEnabled
  }
}

async function handleDelete(id: string): Promise<void> {
  formError.value = ''
  const ok = await capture.deleteBreakpoint(id)
  if (!ok) {
    if (capture.lastError) {
      formError.value = formatHostError(capture.lastError, workbench.locale)
    }
    return
  }
  if (draftId.value === id) {
    if (capture.breakpoints.length > 0) {
      loadRule(capture.breakpoints[0])
    } else {
      startNewRule()
    }
  }
}

function handleKeyDown(event: KeyboardEvent): void {
  if (capture.breakpointRulesModalOpen && event.key === 'Escape') {
    closeModal()
  }
}

onMounted(() => document.addEventListener('keydown', handleKeyDown))
onBeforeUnmount(() => document.removeEventListener('keydown', handleKeyDown))
</script>

<template>
  <Teleport to="body">
    <Transition name="sm-modal">
      <div
        v-if="capture.breakpointRulesModalOpen"
        class="sm-modal-backdrop"
        role="dialog"
        aria-modal="true"
        :aria-label="t('capture.breakpoint.rulesModalTitle')"
        @mousedown.self="closeModal"
      >
        <div class="sm-modal-card bp-rules-card">
          <header class="bp-modal-header">
            <div class="bp-header-copy">
              <h2 class="sm-modal-title">
                <PauseCircle :size="16" class="title-icon" aria-hidden="true" />
                <span>{{ t('capture.breakpoint.rulesModalTitle') }}</span>
              </h2>
              <p class="bp-header-subtitle truncate" :title="t('capture.breakpoint.rulesModalHint')">
                {{ t('capture.breakpoint.rulesModalHint') }}
              </p>
            </div>
            <button
              type="button"
              class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm"
              :aria-label="t('modals.cancel')"
              @click="closeModal"
            >
              <X :size="15" aria-hidden="true" />
            </button>
          </header>

          <div
            class="bp-scope-bar"
            :class="{ 'is-rules-only': capture.status.breakpoint_scope !== 'all' }"
          >
            <span class="bp-scope-dot" aria-hidden="true" />
            <span
              class="bp-scope-text truncate"
              :title="
                capture.status.breakpoint_scope === 'all'
                  ? t('capture.breakpoint.scopeBannerAll')
                  : t('capture.breakpoint.scopeBannerRules')
              "
            >
              {{
                capture.status.breakpoint_scope === 'all'
                  ? t('capture.breakpoint.scopeBannerAll')
                  : t('capture.breakpoint.scopeBannerRules')
              }}
            </span>
            <button
              type="button"
              class="sm-btn sm-btn--sm bp-scope-btn"
              @click="
                capture.setBreakpointScope(
                  capture.status.breakpoint_scope === 'all' ? 'rules_only' : 'all',
                )
              "
            >
              {{
                capture.status.breakpoint_scope === 'all'
                  ? t('capture.breakpoint.switchToRulesBtn')
                  : t('capture.breakpoint.switchToAllBtn')
              }}
            </button>
          </div>

          <div class="bp-rules-layout">
            <aside class="bp-rules-aside">
              <div class="bp-list-top">
                <button
                  type="button"
                  class="sm-btn sm-btn--sm bp-add-btn"
                  @click="startNewRule"
                >
                  <Plus :size="12" aria-hidden="true" />
                  <span>{{ t('capture.breakpoint.addRule') }}</span>
                </button>
              </div>

              <div class="bp-list-scroll sm-scroll">
                <div v-if="capture.breakpoints.length === 0" class="bp-empty">
                  {{ t('capture.breakpoint.rulesEmpty') }}
                </div>

                <div
                  v-for="rule in capture.breakpoints"
                  :key="rule.id"
                  v-rich-tooltip="breakpointRuleTooltip(rule)"
                  role="button"
                  tabindex="0"
                  class="bp-rule-item"
                  :class="{ 'is-active': rule.id === draftId }"
                  @click="loadRule(rule)"
                  @keydown.enter.self.prevent="loadRule(rule)"
                  @keydown.space.self.prevent="loadRule(rule)"
                >
                  <div class="bp-rule-line-top">
                    <button
                      type="button"
                      class="bp-rule-dot-btn"
                      :title="rule.enabled ? t('capture.rewrite.disableBtn') : t('capture.rewrite.enableBtn')"
                      @click.stop="handleToggleEnabled(rule)"
                    >
                      <span class="bp-rule-dot" :class="{ 'is-on': rule.enabled }" aria-hidden="true" />
                    </button>
                    <span class="bp-rule-item-name truncate">
                      {{ rule.name || rule.url_pattern }}
                    </span>
                    <span class="bp-rule-tags sm-mono">{{ phaseBadgeLabel(rule) }}</span>
                  </div>
                  <div class="bp-rule-line-sub">
                    <span
                      v-if="rule.methods.length > 0"
                      class="bp-rule-method sm-mono truncate"
                    >
                      {{ rule.methods.join(',') }}
                    </span>
                    <span class="bp-rule-pattern sm-mono truncate">
                      {{ rule.url_pattern }}
                    </span>
                  </div>
                </div>
              </div>
            </aside>

            <form class="bp-rules-form" @submit.prevent="handleSave">
              <div class="bp-form-body sm-scroll">
                <div v-if="formError" class="sm-alert sm-alert--danger" role="alert">
                  <span>{{ formError }}</span>
                </div>

                <div class="bp-row-name">
                  <label class="bp-field">
                    <span class="bp-label">{{ t('capture.breakpoint.ruleName') }}</span>
                    <input v-model="draftName" type="text" class="sm-input" />
                  </label>
                  <label class="bp-field">
                    <span class="bp-label">{{ t('capture.rewrite.sortOrder') }}</span>
                    <input
                      v-model.number="draftSortOrder"
                      type="number"
                      min="1"
                      max="999"
                      class="sm-input sm-mono"
                    />
                  </label>
                </div>

                <label class="bp-field">
                  <span class="bp-label">{{ t('capture.breakpoint.rulePattern') }}</span>
                  <input v-model="draftPattern" type="text" class="sm-input sm-mono" required />
                </label>

                <div class="bp-options-bar">
                  <label class="bp-check">
                    <input v-model="draftEnabled" type="checkbox" />
                    <span>{{ t('capture.rewrite.enabledLabel') }}</span>
                  </label>
                  <label class="bp-check">
                    <input v-model="draftBreakReq" type="checkbox" />
                    <span>{{ t('capture.breakpoint.ruleBreakReq') }}</span>
                  </label>
                  <label class="bp-check">
                    <input v-model="draftBreakResp" type="checkbox" />
                    <span>{{ t('capture.breakpoint.ruleBreakResp') }}</span>
                  </label>
                  <label class="bp-check">
                    <input v-model="draftIsRegex" type="checkbox" />
                    <span>{{ t('capture.breakpoint.ruleRegex') }}</span>
                  </label>
                </div>

                <div class="bp-row-2">
                  <label class="bp-field">
                    <span class="bp-label">{{ t('capture.breakpoint.ruleMethods') }}</span>
                    <input
                      v-model="draftMethods"
                      type="text"
                      class="sm-input sm-mono"
                      placeholder="GET,POST"
                    />
                  </label>
                  <label class="bp-field">
                    <span class="bp-label">{{ t('capture.breakpoint.ruleStatusFilter') }}</span>
                    <input
                      v-model="draftStatusFilter"
                      type="text"
                      class="sm-input sm-mono"
                      placeholder="2xx,500"
                    />
                  </label>
                </div>
              </div>

              <div class="bp-form-footer">
                <button
                  v-if="capture.breakpoints.some((r) => r.id === draftId)"
                  type="button"
                  class="sm-btn sm-btn--danger sm-btn--sm"
                  @click="handleDelete(draftId)"
                >
                  <Trash2 :size="12" aria-hidden="true" />
                  <span>{{ t('capture.breakpoint.ruleDelete') }}</span>
                </button>
                <button type="submit" class="sm-btn sm-btn--primary sm-btn--sm bp-save-btn">
                  <Save :size="12" aria-hidden="true" />
                  <span>{{ t('capture.breakpoint.ruleSave') }}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.bp-rules-card {
  width: min(920px, calc(100vw - 48px));
  max-width: none;
  height: min(600px, calc(100vh - 64px));
  max-height: calc(100vh - 64px);
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.bp-modal-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 14px 18px 12px;
  border-bottom: 1px solid var(--sm-wb-border);
  flex-shrink: 0;
}

.bp-header-copy {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  flex: 1 1 auto;
}

.bp-header-subtitle {
  margin: 0;
  font-size: 12px;
  line-height: 1.4;
  color: var(--sm-wb-text-secondary);
}

.title-icon {
  color: var(--sm-warning);
  flex-shrink: 0;
}

.bp-scope-bar {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 40px;
  padding: 0 18px;
  background: var(--sm-wb-panel-alt);
  border-bottom: 1px solid var(--sm-wb-border);
  flex-shrink: 0;
}

.bp-scope-bar.is-rules-only {
  background: var(--sm-wb-warning-soft);
}

.bp-scope-dot {
  width: 6px;
  height: 6px;
  border-radius: var(--sm-wb-radius-pill);
  background: var(--sm-wb-text-muted);
  flex-shrink: 0;
}

.bp-scope-bar.is-rules-only .bp-scope-dot {
  background: var(--sm-wb-warning);
}

.bp-scope-text {
  flex: 1 1 auto;
  min-width: 0;
  font-size: 12px;
  color: var(--sm-wb-text-regular);
}

.bp-scope-btn {
  flex-shrink: 0;
}

.bp-rules-layout {
  display: grid;
  grid-template-columns: 280px minmax(0, 1fr);
  flex: 1 1 auto;
  min-height: 0;
  overflow: hidden;
}

.bp-rules-aside {
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  border-right: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  overflow: hidden;
}

.bp-list-top {
  padding: 12px 12px 10px;
  border-bottom: 1px solid var(--sm-wb-border-subtle);
  flex-shrink: 0;
}

.bp-add-btn {
  width: 100%;
  justify-content: center;
}

.bp-list-scroll {
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px 12px;
  overflow-y: auto;
  overflow-x: hidden;
}

.bp-empty {
  padding: 28px 12px;
  font-size: 12px;
  line-height: 1.5;
  color: var(--sm-wb-text-muted);
  text-align: center;
}

.bp-rule-item {
  display: flex;
  flex-direction: column;
  gap: 4px;
  width: 100%;
  min-width: 0;
  padding: 8px 10px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel);
  color: var(--sm-wb-text-regular);
  font-size: 12px;
  cursor: pointer;
  transition: background var(--sm-wb-ease), border-color var(--sm-wb-ease), color var(--sm-wb-ease);
}

.bp-rule-item:hover {
  background: var(--sm-wb-hover);
  border-color: var(--sm-wb-border-strong);
}

.bp-rule-item:focus-visible {
  outline: 1px solid var(--sm-wb-accent-border);
  outline-offset: -1px;
}

.bp-rule-item.is-active {
  border-color: var(--sm-wb-accent-border);
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-text);
}

.bp-rule-line-top {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.bp-rule-dot-btn {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 2px;
  border: none;
  background: transparent;
  cursor: pointer;
}

.bp-rule-dot {
  width: 7px;
  height: 7px;
  border-radius: var(--sm-wb-radius-pill);
  background: var(--sm-wb-text-muted);
}

.bp-rule-dot.is-on {
  background: var(--sm-wb-success);
}

.bp-rule-item-name {
  flex: 1 1 auto;
  min-width: 0;
  font-size: 12px;
  font-weight: 500;
  line-height: 1.35;
}

.bp-rule-tags {
  flex-shrink: 0;
  padding: 2px 5px;
  border-radius: var(--sm-wb-radius-xs);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  color: var(--sm-wb-text-secondary);
  font-size: 10px;
  font-weight: 600;
  line-height: 1;
  text-box-trim: none;
}

.bp-rule-line-sub {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  padding-left: 17px;
}

.bp-rule-method {
  flex-shrink: 0;
  max-width: 68px;
  font-size: 10px;
  font-weight: 600;
  color: var(--sm-wb-accent);
  line-height: 1.2;
}

.bp-rule-pattern {
  flex: 1 1 auto;
  min-width: 0;
  font-size: 11px;
  line-height: 1.3;
  color: var(--sm-wb-text-muted);
}

.bp-rules-form {
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
  background: var(--sm-wb-panel);
}

.bp-form-body {
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 16px 20px;
  overflow-y: auto;
  overflow-x: hidden;
}

.bp-row-name {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 110px;
  gap: 12px;
  align-items: end;
}

.bp-row-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  align-items: end;
}

.bp-field {
  display: flex;
  flex-direction: column;
  gap: 5px;
  min-width: 0;
}

.bp-label {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--sm-wb-text-secondary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.bp-options-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px 20px;
  min-height: 38px;
  padding: 8px 12px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border-subtle);
  background: var(--sm-wb-panel-alt);
}

.bp-check {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--sm-wb-text-regular);
  white-space: nowrap;
  cursor: pointer;
}

.bp-form-footer {
  flex: 0 0 52px;
  height: 52px;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 0 20px;
  border-top: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.bp-save-btn {
  margin-left: auto;
}

.truncate {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
