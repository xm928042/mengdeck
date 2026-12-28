<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { AlertCircle, FolderPlus, Info, X } from 'lucide-vue-next'
import { useMockProjectsStore } from '../../stores/mockProjects.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import type { MockProjectSummary } from '../../types/host.ts'
import { formatHostError } from '../../utils/hostError.ts'
import {
  validateMockProjectCode,
  validateOptionalStandalonePort,
} from '../../utils/mockHub.ts'

const emit = defineEmits<{
  (event: 'created', project: MockProjectSummary): void
}>()

const { t } = useI18n()
const workbench = useWorkbenchStore()
const mockProjects = useMockProjectsStore()

const code = ref('')
const name = ref('')
const description = ref('')
const basePath = ref('')
const standalonePort = ref<string | number>('')
const standaloneKeepPrefix = ref(true)
const validationError = ref('')
const submitError = ref('')
const submitting = ref(false)

const normalizedCodePreview = computed(() => code.value.trim() || '{code}')

const standaloneHint = computed(() =>
  standaloneKeepPrefix.value
    ? t('mockHub.standalonePrefixOnlyHint', { code: normalizedCodePreview.value })
    : t('mockHub.standaloneDualMatchHint', { code: normalizedCodePreview.value }),
)

const displayError = computed(() => validationError.value || submitError.value)

function resetForm(): void {
  code.value = ''
  name.value = ''
  description.value = ''
  basePath.value = ''
  standalonePort.value = ''
  standaloneKeepPrefix.value = true
  validationError.value = ''
  submitError.value = ''
}

watch(
  () => workbench.createProjectModalOpen,
  (open) => {
    if (open) {
      resetForm()
    }
  },
)

function handleClose(): void {
  if (submitting.value) return
  workbench.closeCreateProjectModal()
}

function handleKeyDown(event: KeyboardEvent): void {
  if (workbench.createProjectModalOpen && event.key === 'Escape') {
    event.preventDefault()
    event.stopPropagation()
    handleClose()
  }
}

async function handleSubmit(): Promise<void> {
  if (submitting.value) return
  validationError.value = ''
  submitError.value = ''

  const trimmedCode = code.value.trim()
  if (!validateMockProjectCode(trimmedCode)) {
    validationError.value = t('mockHub.fieldCodeStrictInvalid')
    return
  }

  const portCheck = validateOptionalStandalonePort(standalonePort.value)
  if (!portCheck.valid) {
    validationError.value = t('mockHub.standalonePortInvalid')
    return
  }

  submitting.value = true
  try {
    const created = await mockProjects.createProject({
      code: trimmedCode,
      name: name.value.trim() || trimmedCode,
      description: description.value.trim() || null,
      basePath: basePath.value.trim() || null,
      standalonePort: portCheck.port,
      standaloneKeepPrefix: standaloneKeepPrefix.value,
    })
    if (!created) {
      submitError.value = mockProjects.lastError
        ? formatHostError(mockProjects.lastError, workbench.locale)
        : t('mockHub.fieldCodeInvalid')
      return
    }
    emit('created', created)
    workbench.closeCreateProjectModal()
  } finally {
    submitting.value = false
  }
}

onMounted(() => {
  document.addEventListener('keydown', handleKeyDown, true)
})

onBeforeUnmount(() => {
  document.removeEventListener('keydown', handleKeyDown, true)
})
</script>

<template>
  <Teleport to="body">
    <Transition name="sm-modal">
      <div
        v-if="workbench.createProjectModalOpen"
        class="sm-modal-backdrop"
        role="dialog"
        aria-modal="true"
        :aria-label="t('mockHub.createTitle')"
        data-testid="create-mock-project-modal"
        @mousedown.self="handleClose"
      >
        <div class="sm-modal-card create-proj-card">
          <div class="sm-modal-header">
            <h2 class="sm-modal-title">
              <FolderPlus :size="16" class="title-icon" />
              <span>{{ t('mockHub.createTitle') }}</span>
            </h2>
            <button
              type="button"
              class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm"
              :disabled="submitting"
              :aria-label="t('modals.cancel')"
              @click="handleClose"
            >
              <X :size="15" />
            </button>
          </div>

          <form class="sm-modal-body" @submit.prevent="handleSubmit">
            <p class="modal-desc">{{ t('mockHub.createDesc') }}</p>

            <div class="form-grid">
              <div class="form-field">
                <label class="field-label" for="sm-mock-proj-code">
                  {{ t('mockHub.fieldCode') }}
                </label>
                <input
                  id="sm-mock-proj-code"
                  v-model="code"
                  type="text"
                  class="sm-input sm-mono"
                  data-testid="create-proj-code-input"
                  :placeholder="t('mockHub.fieldCodePlaceholder')"
                  :disabled="submitting"
                  autocomplete="off"
                />
              </div>

              <div class="form-field">
                <label class="field-label" for="sm-mock-proj-name">
                  {{ t('mockHub.fieldName') }}
                </label>
                <input
                  id="sm-mock-proj-name"
                  v-model="name"
                  type="text"
                  class="sm-input"
                  data-testid="create-proj-name-input"
                  :placeholder="t('mockHub.fieldNamePlaceholder')"
                  :disabled="submitting"
                />
              </div>
            </div>

            <div class="form-field">
              <label class="field-label" for="sm-mock-proj-desc">
                {{ t('mockHub.fieldDesc') }}
              </label>
              <input
                id="sm-mock-proj-desc"
                v-model="description"
                type="text"
                class="sm-input"
                data-testid="create-proj-desc-input"
                :placeholder="t('mockHub.fieldDescPlaceholder')"
                :disabled="submitting"
              />
            </div>

            <div class="form-grid">
              <div class="form-field">
                <label class="field-label" for="sm-mock-proj-base-path">
                  {{ t('mockHub.fieldBasePath') }}
                </label>
                <input
                  id="sm-mock-proj-base-path"
                  v-model="basePath"
                  type="text"
                  class="sm-input sm-mono"
                  data-testid="create-proj-base-path-input"
                  :placeholder="t('mockHub.fieldBasePathPlaceholder')"
                  :disabled="submitting"
                />
              </div>

              <div class="form-field">
                <label class="field-label" for="sm-mock-proj-standalone-port">
                  {{ t('mockHub.fieldStandalonePort') }}
                </label>
                <input
                  id="sm-mock-proj-standalone-port"
                  v-model="standalonePort"
                  type="number"
                  min="1"
                  max="65535"
                  class="sm-input sm-mono"
                  data-testid="create-proj-standalone-port-input"
                  :placeholder="t('mockHub.fieldStandalonePortPlaceholder')"
                  :disabled="submitting"
                />
              </div>
            </div>

            <div class="standalone-option-box">
              <label class="sm-checkbox-label">
                <input
                  v-model="standaloneKeepPrefix"
                  type="checkbox"
                  class="sm-checkbox"
                  data-testid="create-proj-keep-prefix-checkbox"
                  :disabled="submitting"
                />
                <span>{{ t('mockHub.standaloneKeepPrefix', { code: normalizedCodePreview }) }}</span>
              </label>
              <p class="standalone-hint" data-testid="create-proj-standalone-hint">
                <Info :size="13" class="hint-icon" />
                <span>{{ standaloneHint }}</span>
              </p>
            </div>

            <div v-if="displayError" class="sm-alert sm-alert--danger" role="alert">
              <AlertCircle :size="15" class="alert-icon" />
              <span>{{ displayError }}</span>
            </div>

            <div class="sm-modal-footer create-proj-footer">
              <button
                type="button"
                class="sm-btn"
                :disabled="submitting"
                @click="handleClose"
              >
                {{ t('modals.cancel') }}
              </button>
              <button
                type="submit"
                class="sm-btn sm-btn--primary"
                data-testid="create-proj-submit-btn"
                :disabled="submitting"
              >
                {{ submitting ? t('mockHub.createSubmitting') : t('mockHub.createSubmit') }}
              </button>
            </div>
          </form>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.create-proj-card {
  max-width: 540px;
}

.title-icon {
  color: var(--sm-wb-accent);
  flex-shrink: 0;
}

.modal-desc {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--sm-wb-text-secondary);
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.form-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.field-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--sm-wb-text-regular);
}

.standalone-option-box {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.standalone-hint {
  margin: 0;
  display: flex;
  align-items: flex-start;
  gap: 6px;
  font-size: 11.5px;
  line-height: 1.45;
  color: var(--sm-wb-text-muted);
}

.hint-icon {
  flex-shrink: 0;
  margin-top: 2px;
  color: var(--sm-wb-accent);
}

.alert-icon {
  flex-shrink: 0;
}

.create-proj-footer {
  padding: 12px 0 0;
  border-top: 1px solid var(--sm-wb-border);
  background: transparent;
}

@media (max-width: 560px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
}
</style>
