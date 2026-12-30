<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { FolderOpen, Plus, Save, Shuffle, Trash2, X } from 'lucide-vue-next'
import SmSelect from '../common/SmSelect.vue'
import { hostClient } from '../../services/hostClient.ts'
import { useCaptureStore } from '../../stores/capture.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import type {
  CaptureRewriteRule,
  RewriteAction,
  RewriteRuleKind,
} from '../../types/host.ts'
import type { RichTooltipMetaItem, RichTooltipPayload } from '../../utils/globalTooltip.ts'
import { formatHostError } from '../../utils/hostError.ts'
import type { SmSelectOption } from '../../utils/selectMenu.ts'

const { t } = useI18n()
const capture = useCaptureStore()
const workbench = useWorkbenchStore()

const draftId = ref('')
const draftName = ref('')
const draftEnabled = ref(true)
const draftKind = ref<RewriteRuleKind>('map_local_mock')
const draftPattern = ref('*/api/*')
const draftIsRegex = ref(false)
const draftMethods = ref('')
const draftTargetUrl = ref('')
const draftLocalFilePath = ref('')
const draftMockPort = ref<string>('')
const draftMockPathOverride = ref('')
const draftActions = ref<RewriteAction[]>([])
const draftSortOrder = ref(1)
const formError = ref('')

const kindOptions = computed<SmSelectOption[]>(() => [
  { value: 'map_local_mock', label: t('capture.rewrite.kindMapLocalMock') },
  { value: 'map_local_file', label: t('capture.rewrite.kindMapLocalFile') },
  { value: 'map_remote', label: t('capture.rewrite.kindMapRemote') },
  { value: 'rewrite', label: t('capture.rewrite.kindRewrite') },
])

const actionTypeOptions = computed<SmSelectOption[]>(() => [
  { value: 'set_request_header', label: t('capture.rewrite.actSetReqHeader') },
  { value: 'remove_request_header', label: t('capture.rewrite.actRemoveReqHeader') },
  { value: 'set_query_param', label: t('capture.rewrite.actSetQuery') },
  { value: 'remove_query_param', label: t('capture.rewrite.actRemoveQuery') },
  { value: 'set_response_header', label: t('capture.rewrite.actSetRespHeader') },
  { value: 'remove_response_header', label: t('capture.rewrite.actRemoveRespHeader') },
  { value: 'replace_request_body', label: t('capture.rewrite.actReplaceReqBody') },
  { value: 'replace_response_body', label: t('capture.rewrite.actReplaceRespBody') },
  { value: 'set_response_status', label: t('capture.rewrite.actSetRespStatus') },
])

function kindShortLabel(kind: RewriteRuleKind): string {
  switch (kind) {
    case 'map_local_mock':
      return 'MOCK'
    case 'map_local_file':
      return 'FILE'
    case 'map_remote':
      return 'MAP'
    default:
      return 'RW'
  }
}

function kindFullLabel(kind: RewriteRuleKind): string {
  switch (kind) {
    case 'map_local_mock':
      return t('capture.rewrite.kindMapLocalMock')
    case 'map_local_file':
      return t('capture.rewrite.kindMapLocalFile')
    case 'map_remote':
      return t('capture.rewrite.kindMapRemote')
    default:
      return t('capture.rewrite.kindRewrite')
  }
}

function rewriteRuleTooltip(rule: CaptureRewriteRule): RichTooltipPayload {
  const meta: RichTooltipMetaItem[] = [
    {
      label: t('notifications.richTip.status'),
      value: rule.enabled ? t('notifications.richTip.enabled') : t('notifications.richTip.disabled'),
      tone: rule.enabled ? 'success' : 'default',
    },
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
  if (rule.kind === 'map_local_mock' && rule.mock_port) {
    meta.push({
      label: t('notifications.richTip.target'),
      value: `:${rule.mock_port}${rule.mock_path_override || ''}`,
      mono: true,
      tone: 'accent',
    })
  } else if (rule.kind === 'map_local_file' && rule.local_file_path) {
    meta.push({
      label: t('notifications.richTip.target'),
      value: rule.local_file_path,
      mono: true,
    })
  } else if (rule.kind === 'map_remote' && rule.target_url) {
    meta.push({
      label: t('notifications.richTip.target'),
      value: rule.target_url,
      mono: true,
      tone: 'accent',
    })
  } else if (rule.kind === 'rewrite') {
    meta.push({
      label: t('notifications.richTip.actions'),
      value: String(rule.actions.length),
      mono: true,
    })
  }
  return {
    badge: kindShortLabel(rule.kind),
    badgeTone: rule.enabled ? 'accent' : 'neutral',
    prefix: kindFullLabel(rule.kind),
    title: rule.name || rule.url_pattern,
    subtitle: rule.url_pattern,
    subtitleMono: true,
    meta,
  }
}

function closeModal(): void {
  capture.rewriteRulesModalOpen = false
}

function cloneAction(action: RewriteAction): RewriteAction {
  return { ...action }
}

function makeDefaultAction(type: RewriteAction['type']): RewriteAction {
  switch (type) {
    case 'set_request_header':
    case 'set_response_header':
      return { type, key: '', value: '' }
    case 'remove_request_header':
    case 'remove_response_header':
    case 'remove_query_param':
      return { type, key: '' }
    case 'set_query_param':
      return { type, key: '', value: '' }
    case 'replace_request_body':
    case 'replace_response_body':
      return { type, search: '', replacement: '', is_regex: false }
    case 'set_response_status':
      return { type, status_code: 200 }
  }
}

function loadRule(rule: CaptureRewriteRule): void {
  formError.value = ''
  draftId.value = rule.id
  draftName.value = rule.name
  draftEnabled.value = rule.enabled
  draftKind.value = rule.kind
  draftPattern.value = rule.url_pattern
  draftIsRegex.value = rule.is_regex
  draftMethods.value = rule.methods.join(',')
  draftTargetUrl.value = rule.target_url ?? ''
  draftLocalFilePath.value = rule.local_file_path ?? ''
  draftMockPort.value = rule.mock_port ? String(rule.mock_port) : ''
  draftMockPathOverride.value = rule.mock_path_override ?? ''
  draftActions.value = rule.actions.map(cloneAction)
  draftSortOrder.value = rule.sort_order || 1
}

function startNewRule(): void {
  formError.value = ''
  draftId.value = `rw-${Date.now()}`
  draftName.value = ''
  draftEnabled.value = true
  draftKind.value = 'map_local_mock'
  draftPattern.value = '*/api/*'
  draftIsRegex.value = false
  draftMethods.value = ''
  draftTargetUrl.value = ''
  draftLocalFilePath.value = ''
  draftMockPort.value = ''
  draftMockPathOverride.value = ''
  draftActions.value = [makeDefaultAction('set_response_header')]
  draftSortOrder.value = capture.rewriteRules.length + 1
}

function addAction(): void {
  draftActions.value.push(makeDefaultAction('set_response_header'))
}

function removeAction(idx: number): void {
  draftActions.value.splice(idx, 1)
}

function changeActionType(idx: number, nextType: string): void {
  draftActions.value[idx] = makeDefaultAction(nextType as RewriteAction['type'])
}

async function handlePickLocalFile(): Promise<void> {
  try {
    const picked = await hostClient.pickFile([
      { name: 'JSON / Text / Data', extensions: ['json', 'txt', 'xml', 'html', 'js', 'css'] },
    ])
    if (picked) {
      draftLocalFilePath.value = picked
    }
  } catch (err: unknown) {
    formError.value = formatHostError(
      { code: 'capture.file_pick_failed', message_zh: String(err), message_en: String(err) },
      workbench.locale,
    )
  }
}

watch(
  () => capture.rewriteRulesModalOpen,
  (open) => {
    if (open) {
      formError.value = ''
      const existing = draftId.value
        ? capture.rewriteRules.find((r) => r.id === draftId.value)
        : undefined
      if (existing) {
        loadRule(existing)
      } else if (capture.rewriteRules.length > 0) {
        loadRule(capture.rewriteRules[0])
      } else {
        startNewRule()
      }
    }
  },
)

async function handleSave(): Promise<void> {
  formError.value = ''
  let parsedPort: number | null = null
  if (draftKind.value === 'map_local_mock' && draftMockPort.value.trim()) {
    parsedPort = Number(draftMockPort.value.trim())
    if (!Number.isInteger(parsedPort) || parsedPort < 1024 || parsedPort > 65535) {
      formError.value = t('capture.toast.invalidPort')
      return
    }
  }
  const normalizedActions = draftKind.value === 'rewrite'
    ? draftActions.value.map((act) => {
        if (act.type === 'set_response_status') {
          const code = Math.round(Number(act.status_code))
          return { ...act, status_code: Number.isInteger(code) ? Math.min(599, Math.max(100, code)) : 200 }
        }
        return cloneAction(act)
      })
    : []
  const sortOrder = Math.max(1, Math.round(Number(draftSortOrder.value) || 1))

  const rule: CaptureRewriteRule = {
    id: draftId.value || `rw-${Date.now()}`,
    name: draftName.value.trim() || draftPattern.value.trim(),
    enabled: draftEnabled.value,
    kind: draftKind.value,
    url_pattern: draftPattern.value.trim(),
    is_regex: draftIsRegex.value,
    methods: draftMethods.value
      .split(',')
      .map((s) => s.trim().toUpperCase())
      .filter(Boolean),
    target_url: draftKind.value === 'map_remote' ? draftTargetUrl.value.trim() || null : null,
    local_file_path:
      draftKind.value === 'map_local_file' ? draftLocalFilePath.value.trim() || null : null,
    mock_port: draftKind.value === 'map_local_mock' ? parsedPort : null,
    mock_path_override:
      draftKind.value === 'map_local_mock' ? draftMockPathOverride.value.trim() || null : null,
    actions: normalizedActions,
    sort_order: sortOrder,
  }

  const ok = await capture.saveRewriteRule(rule)
  if (!ok && capture.lastError) {
    formError.value = formatHostError(capture.lastError, workbench.locale)
    return
  }
  draftId.value = rule.id
  draftSortOrder.value = sortOrder
  capture.setNotice('success', t('capture.toast.rewriteSaved'))
}

async function handleDelete(id: string): Promise<void> {
  formError.value = ''
  const ok = await capture.deleteRewriteRule(id)
  if (!ok) {
    if (capture.lastError) {
      formError.value = formatHostError(capture.lastError, workbench.locale)
    }
    return
  }
  if (draftId.value === id) {
    if (capture.rewriteRules.length > 0) {
      loadRule(capture.rewriteRules[0])
    } else {
      startNewRule()
    }
  }
}

async function handleToggleEnabled(rule: CaptureRewriteRule): Promise<void> {
  formError.value = ''
  const nextEnabled = !rule.enabled
  const ok = await capture.saveRewriteRule({ ...rule, enabled: nextEnabled })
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

function handleKeyDown(event: KeyboardEvent): void {
  if (capture.rewriteRulesModalOpen && event.key === 'Escape') {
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
        v-if="capture.rewriteRulesModalOpen"
        class="sm-modal-backdrop"
        role="dialog"
        aria-modal="true"
        :aria-label="t('capture.rewrite.modalTitle')"
        @mousedown.self="closeModal"
      >
        <div class="sm-modal-card rw-rules-card">
          <header class="rw-modal-header">
            <div class="rw-header-copy">
              <h2 class="sm-modal-title">
                <Shuffle :size="16" class="title-icon" aria-hidden="true" />
                <span>{{ t('capture.rewrite.modalTitle') }}</span>
              </h2>
              <p class="rw-header-subtitle truncate" :title="t('capture.rewrite.modalHint')">
                {{ t('capture.rewrite.modalHint') }}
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

          <div class="rw-rules-layout">
            <aside class="rw-rules-aside">
              <div class="rw-list-top">
                <button
                  type="button"
                  class="sm-btn sm-btn--sm rw-add-btn"
                  @click="startNewRule"
                >
                  <Plus :size="12" aria-hidden="true" />
                  <span>{{ t('capture.rewrite.addRule') }}</span>
                </button>
              </div>

              <div class="rw-list-scroll sm-scroll">
                <div v-if="capture.rewriteRules.length === 0" class="rw-empty">
                  {{ t('capture.rewrite.empty') }}
                </div>

                <div
                  v-for="rule in capture.rewriteRules"
                  :key="rule.id"
                  v-rich-tooltip="rewriteRuleTooltip(rule)"
                  role="button"
                  tabindex="0"
                  class="rw-rule-item"
                  :class="{ 'is-active': rule.id === draftId }"
                  @click="loadRule(rule)"
                  @keydown.enter.self.prevent="loadRule(rule)"
                  @keydown.space.self.prevent="loadRule(rule)"
                >
                  <div class="rw-rule-line-top">
                    <button
                      type="button"
                      class="rw-rule-dot-btn"
                      :title="rule.enabled ? t('capture.rewrite.disableBtn') : t('capture.rewrite.enableBtn')"
                      @click.stop="handleToggleEnabled(rule)"
                    >
                      <span class="rw-rule-dot" :class="{ 'is-on': rule.enabled }" aria-hidden="true" />
                    </button>
                    <span class="rw-rule-name truncate">
                      {{ rule.name || rule.url_pattern }}
                    </span>
                    <span class="rw-kind-tag sm-mono">{{ kindShortLabel(rule.kind) }}</span>
                  </div>
                  <div class="rw-rule-line-sub">
                    <span
                      v-if="rule.methods.length > 0"
                      class="rw-rule-method sm-mono truncate"
                    >
                      {{ rule.methods.join(',') }}
                    </span>
                    <span class="rw-rule-pattern sm-mono truncate">
                      {{ rule.url_pattern }}
                    </span>
                  </div>
                </div>
              </div>
            </aside>

            <form class="rw-rules-form" @submit.prevent="handleSave">
              <div class="rw-form-body sm-scroll">
                <div v-if="formError" class="sm-alert sm-alert--danger" role="alert">
                  <span>{{ formError }}</span>
                </div>

                <div class="rw-row-head">
                  <label class="rw-field">
                    <span class="rw-label">{{ t('capture.rewrite.ruleName') }}</span>
                    <input v-model="draftName" type="text" class="sm-input" />
                  </label>
                  <div class="rw-field">
                    <span class="rw-label">{{ t('capture.rewrite.ruleKind') }}</span>
                    <SmSelect
                      :model-value="draftKind"
                      :options="kindOptions"
                      :menu-min-width="240"
                      @change="draftKind = $event as RewriteRuleKind"
                    />
                  </div>
                </div>

                <label class="rw-field">
                  <span class="rw-label">{{ t('capture.rewrite.rulePattern') }}</span>
                  <input v-model="draftPattern" type="text" class="sm-input sm-mono" required />
                </label>

                <div class="rw-options-bar">
                  <label class="rw-check">
                    <input v-model="draftEnabled" type="checkbox" />
                    <span>{{ t('capture.rewrite.enabledLabel') }}</span>
                  </label>
                  <label class="rw-check">
                    <input v-model="draftIsRegex" type="checkbox" />
                    <span>{{ t('capture.breakpoint.ruleRegex') }}</span>
                  </label>
                  <label class="rw-field-inline">
                    <span class="rw-label">{{ t('capture.rewrite.sortOrder') }}</span>
                    <input
                      v-model.number="draftSortOrder"
                      type="number"
                      min="1"
                      max="999"
                      class="sm-input sm-mono sort-input"
                    />
                  </label>
                </div>

                <label class="rw-field">
                  <span class="rw-label">{{ t('capture.breakpoint.ruleMethods') }}</span>
                  <input
                    v-model="draftMethods"
                    type="text"
                    class="sm-input sm-mono"
                    placeholder="GET,POST"
                  />
                </label>

                <!-- MapLocalMock Fields -->
                <template v-if="draftKind === 'map_local_mock'">
                  <div class="rw-row-mock">
                    <label class="rw-field">
                      <span class="rw-label">{{ t('capture.rewrite.mockPortLabel') }}</span>
                      <input
                        v-model="draftMockPort"
                        type="text"
                        class="sm-input sm-mono"
                        placeholder="9000"
                      />
                    </label>
                    <label class="rw-field">
                      <span class="rw-label">{{ t('capture.rewrite.mockPathOverrideLabel') }}</span>
                      <input
                        v-model="draftMockPathOverride"
                        type="text"
                        class="sm-input sm-mono"
                        placeholder="/api/override"
                      />
                    </label>
                  </div>
                </template>

                <!-- MapLocalFile Fields -->
                <template v-else-if="draftKind === 'map_local_file'">
                  <div class="rw-field">
                    <span class="rw-label">{{ t('capture.rewrite.localFileLabel') }}</span>
                    <div class="file-row">
                      <input v-model="draftLocalFilePath" type="text" class="sm-input sm-mono grow-input" />
                      <button type="button" class="sm-btn sm-btn--sm" @click="handlePickLocalFile">
                        <FolderOpen :size="12" aria-hidden="true" />
                        <span>{{ t('capture.rewrite.pickFileBtn') }}</span>
                      </button>
                    </div>
                  </div>
                </template>

                <!-- MapRemote Fields -->
                <template v-else-if="draftKind === 'map_remote'">
                  <label class="rw-field">
                    <span class="rw-label">{{ t('capture.rewrite.targetUrlLabel') }}</span>
                    <input
                      v-model="draftTargetUrl"
                      type="text"
                      class="sm-input sm-mono"
                      placeholder="http://127.0.0.1:8080"
                    />
                  </label>
                </template>

                <!-- Rewrite Actions -->
                <template v-else>
                  <div class="actions-header">
                    <span class="rw-label">{{ t('capture.rewrite.actionsTitle') }}</span>
                    <button type="button" class="sm-btn sm-btn--sm" @click="addAction">
                      <Plus :size="12" aria-hidden="true" />
                      <span>{{ t('capture.rewrite.addAction') }}</span>
                    </button>
                  </div>
                  <div v-if="draftActions.length === 0" class="rw-empty-actions">
                    {{ t('capture.rewrite.actionsEmpty') }}
                  </div>
                  <div v-for="(act, idx) in draftActions" :key="idx" class="action-card">
                    <div class="action-top">
                      <SmSelect
                        class="action-select"
                        :model-value="act.type"
                        :options="actionTypeOptions"
                        :menu-min-width="220"
                        @change="changeActionType(idx, $event)"
                      />
                      <button
                        type="button"
                        class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm"
                        :aria-label="t('capture.breakpoint.ruleDelete')"
                        @click="removeAction(idx)"
                      >
                        <Trash2 :size="12" aria-hidden="true" />
                      </button>
                    </div>

                    <div
                      v-if="act.type === 'set_request_header' || act.type === 'set_response_header' || act.type === 'set_query_param'"
                      class="rw-row-2"
                    >
                      <input v-model="act.key" type="text" class="sm-input sm-mono" :placeholder="t('capture.rewrite.keyPlaceholder')" />
                      <input v-model="act.value" type="text" class="sm-input sm-mono" :placeholder="t('capture.rewrite.valuePlaceholder')" />
                    </div>
                    <div
                      v-else-if="act.type === 'remove_request_header' || act.type === 'remove_response_header' || act.type === 'remove_query_param'"
                      class="rw-field"
                    >
                      <input v-model="act.key" type="text" class="sm-input sm-mono" :placeholder="t('capture.rewrite.keyPlaceholder')" />
                    </div>
                    <div
                      v-else-if="act.type === 'replace_request_body' || act.type === 'replace_response_body'"
                      class="replace-grid"
                    >
                      <input v-model="act.search" type="text" class="sm-input sm-mono" :placeholder="t('capture.rewrite.searchPlaceholder')" />
                      <input v-model="act.replacement" type="text" class="sm-input sm-mono" :placeholder="t('capture.rewrite.replacementPlaceholder')" />
                      <label class="rw-check">
                        <input v-model="act.is_regex" type="checkbox" />
                        <span>{{ t('capture.breakpoint.ruleRegex') }}</span>
                      </label>
                    </div>
                    <div v-else-if="act.type === 'set_response_status'" class="rw-field">
                      <input v-model.number="act.status_code" type="number" min="100" max="599" class="sm-input sm-mono sort-input" />
                    </div>
                  </div>
                </template>
              </div>

              <div class="rw-form-footer">
                <button
                  v-if="capture.rewriteRules.some((r) => r.id === draftId)"
                  type="button"
                  class="sm-btn sm-btn--danger sm-btn--sm"
                  @click="handleDelete(draftId)"
                >
                  <Trash2 :size="12" aria-hidden="true" />
                  <span>{{ t('capture.breakpoint.ruleDelete') }}</span>
                </button>
                <button type="submit" class="sm-btn sm-btn--primary sm-btn--sm rw-save-btn">
                  <Save :size="12" aria-hidden="true" />
                  <span>{{ t('capture.rewrite.saveRule') }}</span>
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
.rw-rules-card {
  width: min(920px, calc(100vw - 48px));
  max-width: none;
  height: min(600px, calc(100vh - 64px));
  max-height: calc(100vh - 64px);
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.rw-modal-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 14px 18px 12px;
  border-bottom: 1px solid var(--sm-wb-border);
  flex-shrink: 0;
}

.rw-header-copy {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  flex: 1 1 auto;
}

.rw-header-subtitle {
  margin: 0;
  font-size: 12px;
  line-height: 1.4;
  color: var(--sm-wb-text-secondary);
}

.title-icon {
  color: var(--sm-wb-accent);
  flex-shrink: 0;
}

.rw-rules-layout {
  display: grid;
  grid-template-columns: 280px minmax(0, 1fr);
  flex: 1 1 auto;
  min-height: 0;
  overflow: hidden;
}

.rw-rules-aside {
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  border-right: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
  overflow: hidden;
}

.rw-list-top {
  padding: 12px 12px 10px;
  border-bottom: 1px solid var(--sm-wb-border-subtle);
  flex-shrink: 0;
}

.rw-add-btn {
  width: 100%;
  justify-content: center;
}

.rw-list-scroll {
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px 12px;
  overflow-y: auto;
  overflow-x: hidden;
}

.rw-empty,
.rw-empty-actions {
  padding: 28px 12px;
  font-size: 12px;
  line-height: 1.5;
  color: var(--sm-wb-text-muted);
  text-align: center;
}

.rw-empty-actions {
  padding: 16px 12px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px dashed var(--sm-wb-border);
}

.rw-rule-item {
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

.rw-rule-item:hover {
  background: var(--sm-wb-hover);
  border-color: var(--sm-wb-border-strong);
}

.rw-rule-item:focus-visible {
  outline: 1px solid var(--sm-wb-accent-border);
  outline-offset: -1px;
}

.rw-rule-item.is-active {
  border-color: var(--sm-wb-accent-border);
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-text);
}

.rw-rule-line-top {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.rw-rule-dot-btn {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 2px;
  border: none;
  background: transparent;
  cursor: pointer;
}

.rw-rule-dot {
  width: 7px;
  height: 7px;
  border-radius: var(--sm-wb-radius-pill);
  background: var(--sm-wb-text-muted);
}

.rw-rule-dot.is-on {
  background: var(--sm-wb-success);
}

.rw-rule-name {
  flex: 1 1 auto;
  min-width: 0;
  font-size: 12px;
  font-weight: 500;
  line-height: 1.35;
}

.rw-kind-tag {
  flex-shrink: 0;
  padding: 2px 5px;
  border-radius: var(--sm-wb-radius-xs);
  border: 1px solid var(--sm-wb-border);
  color: var(--sm-wb-text-secondary);
  background: var(--sm-wb-panel-alt);
  font-size: 10px;
  font-weight: 600;
  line-height: 1;
  text-box-trim: none;
}

.rw-rule-line-sub {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  padding-left: 17px;
}

.rw-rule-method {
  flex-shrink: 0;
  max-width: 68px;
  font-size: 10px;
  font-weight: 600;
  color: var(--sm-wb-accent);
  line-height: 1.2;
}

.rw-rule-pattern {
  flex: 1 1 auto;
  min-width: 0;
  font-size: 11px;
  line-height: 1.3;
  color: var(--sm-wb-text-muted);
}

.rw-rules-form {
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
  background: var(--sm-wb-panel);
}

.rw-form-body {
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 16px 20px;
  overflow-y: auto;
  overflow-x: hidden;
}

.rw-row-head {
  display: grid;
  grid-template-columns: minmax(0, 1.2fr) minmax(0, 1fr);
  gap: 12px;
  align-items: end;
}

.rw-row-mock {
  display: grid;
  grid-template-columns: 180px minmax(0, 1fr);
  gap: 12px;
  align-items: end;
}

.rw-row-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  align-items: end;
}

.rw-field {
  display: flex;
  flex-direction: column;
  gap: 5px;
  min-width: 0;
}

.rw-options-bar {
  display: flex;
  flex-wrap: nowrap;
  align-items: center;
  gap: 18px;
  min-height: 40px;
  padding: 6px 12px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border-subtle);
  background: var(--sm-wb-panel-alt);
}

.rw-field-inline {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  margin-left: auto;
  flex-shrink: 0;
}

.rw-label {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--sm-wb-text-secondary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.rw-check {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--sm-wb-text-regular);
  white-space: nowrap;
  cursor: pointer;
}

.sort-input {
  width: 82px;
}

.file-row {
  display: flex;
  gap: 8px;
  align-items: center;
}

.grow-input {
  flex: 1 1 auto;
  min-width: 0;
}

.actions-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding-top: 8px;
  border-top: 1px solid var(--sm-wb-border-subtle);
}

.action-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.action-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.action-select {
  flex: 1 1 auto;
  min-width: 0;
}

.replace-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) auto;
  gap: 8px;
  align-items: center;
}

.rw-form-footer {
  flex: 0 0 52px;
  height: 52px;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 0 20px;
  border-top: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.rw-save-btn {
  margin-left: auto;
}

.truncate {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
