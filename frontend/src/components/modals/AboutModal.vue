<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  CheckCircle2,
  Download,
  ExternalLink,
  FolderOpen,
  RefreshCw,
  SkipForward,
  X,
} from 'lucide-vue-next'
import { hostClient } from '../../services/hostClient.ts'
import { useNotificationsStore } from '../../stores/notifications.ts'
import { useUpdaterStore } from '../../stores/updater.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import { detectClientPlatform } from '../../utils/shortcut.ts'

const { t } = useI18n()
const workbench = useWorkbenchStore()
const updater = useUpdaterStore()

const platformOs = ref(detectClientPlatform())
const logsBusy = ref(false)
const logsError = ref('')
const notifications = useNotificationsStore()

watch(logsError, (msg) => {
  if (msg) notifications.notify({ level: 'error', source: 'system', title: msg })
})

const platformLabel = computed(() => {
  if (updater.targetPlatformLabel) return updater.targetPlatformLabel
  if (platformOs.value === 'macos') return 'macOS'
  if (platformOs.value === 'windows') return 'Windows'
  return 'Linux'
})

const lastCheckedText = computed(() => {
  const raw = updater.lastCheckedAt
  if (!raw) return t('about.neverChecked')
  try {
    const parsed = new Date(raw)
    if (Number.isNaN(parsed.getTime())) return raw
    return parsed.toLocaleString(workbench.locale)
  } catch {
    return raw
  }
})

const formattedPubDate = computed(() => {
  const raw = updater.pubDate
  if (!raw) return ''
  try {
    const parsed = new Date(raw)
    if (Number.isNaN(parsed.getTime())) return raw
    return parsed.toLocaleDateString(workbench.locale)
  } catch {
    return raw
  }
})

const downloadPercentText = computed(() => {
  const pct = updater.progress?.percent
  return typeof pct === 'number' ? `${pct}%` : ''
})

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

const downloadBytesText = computed(() => {
  const p = updater.progress
  if (!p || p.downloaded_bytes <= 0) return ''
  if (typeof p.total_bytes === 'number' && p.total_bytes > 0) {
    return `${formatBytes(p.downloaded_bytes)} / ${formatBytes(p.total_bytes)}`
  }
  return formatBytes(p.downloaded_bytes)
})

function closeModal(): void {
  workbench.setAboutModalOpen(false)
}

function handleKeyDown(event: KeyboardEvent): void {
  if (workbench.aboutModalOpen && event.key === 'Escape') {
    event.preventDefault()
    event.stopPropagation()
    closeModal()
  }
}

async function loadMetadata(): Promise<void> {
  logsError.value = ''
  await Promise.all([
    updater.loadVersionInfo(),
    (async () => {
      try {
        const info = await hostClient.getPlatformInfo()
        if (info.os) platformOs.value = info.os
      } catch {
        platformOs.value = detectClientPlatform()
      }
    })(),
  ])
}

async function handleCheckUpdates(): Promise<void> {
  await updater.checkForUpdates({ silent: false, forceIgnoreSkipped: true })
}

async function handleInstallUpdate(): Promise<void> {
  await updater.installUpdate()
}

async function handleSkipUpdate(): Promise<void> {
  await updater.skipCurrentUpdate()
}

async function handleOpenReleases(): Promise<void> {
  await updater.openReleasesPage()
}

async function handleOpenLogsDir(): Promise<void> {
  if (logsBusy.value) return
  logsBusy.value = true
  logsError.value = ''
  try {
    await hostClient.openLogsDir()
  } catch (err: unknown) {
    logsError.value = err instanceof Error ? err.message : String(err)
  } finally {
    logsBusy.value = false
  }
}

watch(
  () => workbench.aboutModalOpen,
  (open) => {
    if (open) {
      void loadMetadata()
    }
  },
)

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
        v-if="workbench.aboutModalOpen"
        class="sm-modal-backdrop"
        role="dialog"
        aria-modal="true"
        :aria-label="t('about.title')"
        data-testid="about-modal"
        @mousedown.self="closeModal"
      >
        <div class="sm-modal-card about-modal-card">
          <div class="sm-modal-header">
            <h2 class="sm-modal-title">{{ t('about.title') }}</h2>
            <button
              type="button"
              class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm"
              :aria-label="t('about.close')"
              @click="closeModal"
            >
              <X :size="15" />
            </button>
          </div>

          <div class="sm-modal-body about-modal-body">
            <div class="about-hero">
              <img src="/favicon.svg" alt="MengDeck" class="about-logo" />
              <div class="about-hero-text">
                <div class="about-name">MengDeck</div>
                <p class="about-desc">{{ t('about.description') }}</p>
              </div>
            </div>

            <div class="about-meta-list">
              <div class="about-meta-row">
                <span class="about-meta-k">{{ t('about.versionLabel') }}</span>
                <span class="about-meta-v sm-mono-num">v{{ updater.currentVersion }}</span>
              </div>
              <div class="about-meta-row">
                <span class="about-meta-k">{{ t('about.platformLabel') }}</span>
                <span class="about-meta-v">{{ platformLabel }}</span>
              </div>
              <div class="about-meta-row">
                <span class="about-meta-k">{{ t('about.engineLabel') }}</span>
                <span class="about-meta-v">{{ t('about.engineValue') }}</span>
              </div>
              <div class="about-meta-row">
                <span class="about-meta-k">{{ t('about.lastCheckedLabel') }}</span>
                <span class="about-meta-v sm-mono-num">{{ lastCheckedText }}</span>
              </div>
            </div>

            <section class="about-update-card" data-testid="about-update-section">
              <div class="about-update-header">
                <span class="about-update-title">{{ t('about.updateSectionTitle') }}</span>
                <span
                  v-if="updater.skippedVersion"
                  class="sm-pill-badge"
                >
                  {{ t('about.updateSkippedBadge', { version: `v${updater.skippedVersion}` }) }}
                </span>
              </div>

              <p v-if="updater.status === 'idle'" class="about-update-hint">
                {{ t('about.updateIdle') }}
              </p>

              <p v-else-if="updater.status === 'checking'" class="about-update-hint is-row">
                <RefreshCw :size="13" class="about-spin" aria-hidden="true" />
                <span>{{ t('about.updateChecking') }}</span>
              </p>

              <p v-else-if="updater.status === 'up_to_date'" class="about-update-hint is-ok is-row">
                <CheckCircle2 :size="13" aria-hidden="true" />
                <span>{{ t('about.updateUpToDate', { version: `v${updater.currentVersion}` }) }}</span>
              </p>

              <div v-else-if="updater.status === 'available' && updater.latestVersion" class="about-update-available">
                <div class="about-update-new-title">
                  {{ t('about.updateAvailableTitle', { version: `v${updater.latestVersion}` }) }}
                </div>
                <div v-if="formattedPubDate" class="about-update-date">
                  {{ t('about.updatePublishedAt', { date: formattedPubDate }) }}
                </div>
                <pre class="about-update-notes sm-scroll">{{ updater.releaseNotes || t('about.updateNoNotes') }}</pre>
                <div class="about-update-actions">
                  <button
                    type="button"
                    class="sm-btn sm-btn--primary sm-btn--sm"
                    data-testid="about-install-update-btn"
                    @click="handleInstallUpdate"
                  >
                    <Download :size="13" aria-hidden="true" />
                    <span>{{ t('about.updateInstallBtn') }}</span>
                  </button>
                  <button
                    type="button"
                    class="sm-btn sm-btn--sm"
                    data-testid="about-skip-update-btn"
                    @click="handleSkipUpdate"
                  >
                    <SkipForward :size="13" aria-hidden="true" />
                    <span>{{ t('about.updateSkipBtn') }}</span>
                  </button>
                </div>
              </div>

              <div
                v-else-if="updater.status === 'downloading' || updater.status === 'installing' || updater.status === 'restarting'"
                class="about-update-progress"
              >
                <div class="about-progress-label">
                  <span>
                    {{
                      updater.status === 'downloading'
                        ? t('about.updateDownloading', { percent: downloadPercentText })
                        : updater.status === 'installing'
                          ? t('about.updateInstalling')
                          : t('about.updateRestarting')
                    }}
                  </span>
                  <span v-if="downloadBytesText" class="sm-mono-num">{{ downloadBytesText }}</span>
                </div>
                <div class="about-progress-track">
                  <div
                    class="about-progress-fill"
                    :style="{ width: `${updater.progress?.percent ?? (updater.status === 'downloading' ? 12 : 100)}%` }"
                  />
                </div>
              </div>

              <p v-else-if="updater.status === 'error'" class="about-update-hint is-err">
                {{ updater.errorMessage }}
              </p>

              <div class="about-update-toolbar">
                <button
                  type="button"
                  class="sm-btn sm-btn--sm"
                  :disabled="updater.isBusy"
                  data-testid="about-check-updates-btn"
                  @click="handleCheckUpdates"
                >
                  <RefreshCw :size="13" :class="{ 'about-spin': updater.status === 'checking' }" aria-hidden="true" />
                  <span>{{ t('about.updateCheckBtn') }}</span>
                </button>
                <button
                  type="button"
                  class="sm-btn sm-btn--ghost sm-btn--sm"
                  data-testid="about-open-releases-btn"
                  @click="handleOpenReleases"
                >
                  <ExternalLink :size="13" aria-hidden="true" />
                  <span>{{ t('about.updateOpenReleasesBtn') }}</span>
                </button>
              </div>
            </section>
          </div>

          <div class="sm-modal-footer about-modal-footer">
            <button
              type="button"
              class="sm-btn"
              :disabled="logsBusy"
              data-testid="about-open-logs-btn"
              @click="handleOpenLogsDir"
            >
              <FolderOpen :size="14" />
              <span>{{ t('about.openLogsDir') }}</span>
            </button>
            <button
              type="button"
              class="sm-btn sm-btn--primary"
              data-testid="about-close-btn"
              @click="closeModal"
            >
              {{ t('about.close') }}
            </button>
          </div>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.about-modal-card {
  max-width: 480px;
}

.about-modal-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.about-hero {
  display: flex;
  align-items: flex-start;
  gap: 12px;
}

.about-logo {
  width: 44px;
  height: 44px;
  border-radius: var(--sm-wb-radius-lg);
  flex-shrink: 0;
}

.about-hero-text {
  min-width: 0;
}

.about-name {
  font-size: 14px;
  font-weight: 600;
  color: var(--sm-wb-text);
  margin-bottom: 4px;
}

.about-desc {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--sm-wb-text-secondary);
}

.about-meta-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.about-meta-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  font-size: 12px;
}

.about-meta-k {
  color: var(--sm-wb-text-secondary);
}

.about-meta-v {
  color: var(--sm-wb-text);
  font-weight: 500;
}

.about-update-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-panel-alt);
}

.about-update-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.about-update-title {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--sm-wb-text);
}

.about-update-hint {
  margin: 0;
  font-size: 12px;
  line-height: 1.5;
  color: var(--sm-wb-text-secondary);
}

.about-update-hint.is-row {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.about-update-hint.is-ok {
  color: var(--sm-wb-success);
}

.about-update-hint.is-err {
  color: var(--sm-wb-danger);
  word-break: break-word;
}

.about-update-available {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.about-update-new-title {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--sm-wb-accent);
}

.about-update-date {
  font-size: 11.5px;
  color: var(--sm-wb-text-muted);
}

.about-update-notes {
  margin: 0;
  max-height: 150px;
  overflow-y: auto;
  padding: 8px 10px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-bg);
  font-family: inherit;
  font-size: 11.5px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
  color: var(--sm-wb-text-regular);
}

.about-update-actions,
.about-update-toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.about-update-progress {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.about-progress-label {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
  color: var(--sm-wb-text-secondary);
}

.about-progress-track {
  width: 100%;
  height: 6px;
  border-radius: var(--sm-wb-radius-pill);
  background: var(--sm-wb-border);
  overflow: hidden;
}

.about-progress-fill {
  height: 100%;
  border-radius: var(--sm-wb-radius-pill);
  background: var(--sm-wb-accent);
  transition: width 160ms ease;
}

.about-spin {
  animation: about-spin-kf 1s linear infinite;
}

@keyframes about-spin-kf {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}

.about-modal-footer {
  justify-content: space-between;
}
</style>
