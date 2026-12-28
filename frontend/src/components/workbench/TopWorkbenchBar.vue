<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Cloud,
  CloudUpload,
  Copy,
  Play,
  RefreshCw,
  Search,
  Square,
  User,
  X,
} from 'lucide-vue-next'
import PersonalParseErrorsBanner from '../common/PersonalParseErrorsBanner.vue'
import { useDomainContextStore } from '../../stores/domainContext.ts'
import { useMockProjectsStore } from '../../stores/mockProjects.ts'
import { useStorageStore } from '../../stores/storage.ts'
import { useSyncStore } from '../../stores/sync.ts'
import { useWorkbenchStore } from '../../stores/workbench.ts'
import { useWorkspaceStore } from '../../stores/workspace.ts'
import type { EnvironmentSpec } from '../../types/host.ts'
import { formatHostError } from '../../utils/hostError.ts'
import {
  buildLocalMockUrl,
  resolveGatewayProjectErrors,
  validateOptionalStandalonePort,
} from '../../utils/mockHub.ts'
import { formatShortcut } from '../../utils/shortcut.ts'

const { t } = useI18n()
const workbench = useWorkbenchStore()
const workspace = useWorkspaceStore()
const domainContext = useDomainContextStore()
const storage = useStorageStore()
const mockProjects = useMockProjectsStore()
const sync = useSyncStore()

const gatewayPopoverOpen = ref(false)
const envMenuOpen = ref(false)
const portInput = ref<string | number>('')
const portError = ref('')
const actionError = ref('')

const gatewayDropdownRef = ref<HTMLElement | null>(null)
const envDropdownRef = ref<HTMLElement | null>(null)

const searchShortcut = computed(() => formatShortcut('K'))

const isGatewayRunning = computed(() => storage.isGatewayRunning)
const displayGatewayPort = computed(() => storage.gatewayPort)
const mountedProjects = computed(() => mockProjects.mountedProjects)
const standaloneProjects = computed(() => mockProjects.standaloneProjects)
const gatewayErrors = computed(() =>
  resolveGatewayProjectErrors(storage.gatewayStatus?.project_errors, mockProjects.projects),
)

const isPersonalDomain = computed(
  () => domainContext.isPersonal || !workspace.activeWorkspaceId,
)

const domainBadgeText = computed(() =>
  domainContext.formatBadgeLabel(workbench.locale === 'en-US' ? 'en-US' : 'zh-CN'),
)

const runtimeEnvs = computed<EnvironmentSpec[]>(() =>
  isPersonalDomain.value ? storage.personalEnvs : workspace.activeEnvironments,
)

const activeEnvSlug = computed<string | null>(() =>
  isPersonalDomain.value ? storage.activePersonalEnvSlug : workspace.activeEnvSlug,
)

async function handleCopyProjectUrl(port: number, slug: string): Promise<void> {
  const url = buildLocalMockUrl(port, slug)
  try {
    await navigator.clipboard.writeText(url)
    actionError.value = ''
  } catch {
    actionError.value = `${t('mockHub.copyFailedFallback')} ${url}`
  }
}

const activeEnv = computed<EnvironmentSpec | null>(() => {
  const slug = activeEnvSlug.value
  if (!slug) return null
  return runtimeEnvs.value.find((env) => env.slug === slug) ?? null
})

const localEnvs = computed(() => runtimeEnvs.value.filter((env) => env.scope === 'local'))
const serverEnvs = computed(() => runtimeEnvs.value.filter((env) => env.scope === 'server'))

const accountPillState = computed(() => {
  const profile = storage.activeServerProfile
  if (!profile) {
    return {
      tone: 'neutral' as const,
      icon: 'signed_out' as const,
      label: t('topbar.accountSignedOut'),
      tooltip: t('topbar.accountSignedOutTooltip'),
    }
  }
  const accountLabel = profile.display_name || profile.username || profile.name || profile.server_url
  const plan = sync.syncPlan
  if (plan) {
    if (!sync.isPlanCurrent) {
      return {
        tone: 'warning' as const,
        icon: 'warning' as const,
        label: `${accountLabel} · ${t('sync.topbarStale')}`,
        tooltip: t('topbar.accountSignedInTooltip', { server: profile.server_url }),
      }
    }
    if (plan.conflict_count > 0) {
      return {
        tone: 'danger' as const,
        icon: 'warning' as const,
        label: `${accountLabel} · ${t('sync.topbarConflicts', { n: plan.conflict_count })}`,
        tooltip: t('topbar.accountSignedInTooltip', { server: profile.server_url }),
      }
    }
    const pending = plan.pull_count + plan.push_count
    if (pending > 0) {
      return {
        tone: 'accent' as const,
        icon: 'pending' as const,
        label: `${accountLabel} · ${t('sync.topbarPending', { n: pending })}`,
        tooltip: t('topbar.accountSignedInTooltip', { server: profile.server_url }),
      }
    }
  }
  return {
    tone: 'success' as const,
    icon: 'cloud' as const,
    label: accountLabel,
    tooltip: t('topbar.accountSignedInTooltip', { server: profile.server_url }),
  }
})

function closeAllMenus(): void {
  gatewayPopoverOpen.value = false
  envMenuOpen.value = false
}

function handleDocumentClick(event: MouseEvent): void {
  const target = event.target as Node | null
  if (!target) return
  if (
    gatewayPopoverOpen.value &&
    gatewayDropdownRef.value &&
    !gatewayDropdownRef.value.contains(target)
  ) {
    gatewayPopoverOpen.value = false
  }
  if (envMenuOpen.value && envDropdownRef.value && !envDropdownRef.value.contains(target)) {
    envMenuOpen.value = false
  }
}

onMounted(() => {
  document.addEventListener('mousedown', handleDocumentClick)
})

onBeforeUnmount(() => {
  document.removeEventListener('mousedown', handleDocumentClick)
})

function toggleGatewayPopover(): void {
  const next = !gatewayPopoverOpen.value
  closeAllMenus()
  if (next) {
    portInput.value = String(displayGatewayPort.value)
    portError.value = ''
  }
  gatewayPopoverOpen.value = next
}

function toggleEnvMenu(): void {
  const next = !envMenuOpen.value
  closeAllMenus()
  envMenuOpen.value = next
}

async function handleToggleGateway(): Promise<void> {
  if (storage.gatewayBusy) return
  actionError.value = ''
  const result = isGatewayRunning.value
    ? await storage.stopGateway()
    : await storage.startGateway()
  if (!result && storage.gatewayError) {
    actionError.value = formatHostError(storage.gatewayError, workbench.locale)
    return
  }
  await mockProjects.refreshProjects()
}

async function handleSaveGatewayPort(): Promise<void> {
  portError.value = ''
  const check = validateOptionalStandalonePort(portInput.value)
  if (!check.valid || check.port === null) {
    portError.value = t('topbar.gatewayPortInvalid')
    return
  }
  const updated = await storage.setGatewayPort(check.port)
  if (!updated) {
    portError.value = storage.gatewayError
      ? formatHostError(storage.gatewayError, workbench.locale)
      : t('topbar.gatewayPortInvalid')
    return
  }
  await mockProjects.refreshProjects()
  gatewayPopoverOpen.value = false
}

function handleOpenMockHub(): void {
  gatewayPopoverOpen.value = false
  mockProjects.backToHub()
  workbench.setActiveModule('mock_service')
}

async function handleSelectEnv(slug: string | null): Promise<void> {
  envMenuOpen.value = false
  actionError.value = ''
  if (!isPersonalDomain.value && workspace.activeWorkspaceId) {
    const rec = await workspace.setActiveEnv(slug)
    if (!rec && workspace.lastError) {
      actionError.value = formatHostError(workspace.lastError, workbench.locale)
    }
    return
  }
  storage.setActivePersonalEnvSlug(slug)
}

function handleOpenEnvManager(): void {
  envMenuOpen.value = false
  workbench.setEnvManagerModalOpen(true)
}

function handleOpenAccountOrSync(): void {
  closeAllMenus()
  if (!storage.activeServerProfile || !storage.isServerSignedIn) {
    workbench.openSettingsModal('cloud')
    return
  }
  workbench.setActiveModule('sync')
}
</script>

<template>
  <header class="top-workbench-bar" data-tauri-drag-region="deep">
    <!-- Left Zone: Unified Mock Gateway Toggle + Port/Running Projects Popover -->
    <div class="bar-section bar-section--left">
      <div ref="gatewayDropdownRef" class="mock-control dropdown-anchor">
        <button
          type="button"
          class="mock-toggle-btn"
          :class="{ 'is-running': isGatewayRunning }"
          :disabled="storage.gatewayBusy"
          :title="isGatewayRunning ? t('topbar.gatewayStop') : t('topbar.gatewayStart')"
          data-testid="topbar-gateway-toggle"
          @click="handleToggleGateway"
        >
          <span
            class="sm-status-dot"
            :class="{ 'sm-status-dot--running': isGatewayRunning }"
          />
          <Square v-if="isGatewayRunning" :size="11" />
          <Play v-else :size="11" />
          <span class="gateway-label">{{ t('topbar.gatewayLabel') }}</span>
        </button>

        <button
          type="button"
          class="mock-port-btn sm-mono"
          :class="{ 'is-running': isGatewayRunning }"
          :title="t('topbar.gatewayPortTitle')"
          data-testid="topbar-gateway-port-btn"
          @click="toggleGatewayPopover"
        >
          <span>:{{ displayGatewayPort }}</span>
          <span
            v-if="mountedProjects.length > 0"
            class="gateway-count-pill"
          >
            {{ mountedProjects.length }}
          </span>
          <ChevronDown :size="12" class="ws-chevron" />
        </button>

        <Transition name="sm-popover">
          <div
            v-if="gatewayPopoverOpen"
            class="popover-menu popover-menu--gateway"
            data-testid="gateway-popover"
            data-tauri-drag-region="false"
          >
            <div class="popover-section-label">{{ t('topbar.gatewayPortTitle') }}</div>
            <p class="popover-hint">{{ t('topbar.gatewayPortHint', { code: '{code}' }) }}</p>
            <div class="port-edit-row">
              <input
                v-model="portInput"
                type="number"
                min="1"
                max="65535"
                class="sm-input sm-mono port-edit-input"
                data-testid="gateway-port-input"
                @keydown.enter.prevent="handleSaveGatewayPort"
              />
              <button
                type="button"
                class="sm-btn sm-btn--primary sm-btn--sm"
                data-testid="gateway-port-save-btn"
                :disabled="storage.gatewayBusy"
                @click="handleSaveGatewayPort"
              >
                {{ t('topbar.gatewayPortSave') }}
              </button>
            </div>
            <div v-if="portError" class="popover-error">{{ portError }}</div>

            <div class="popover-divider" />

            <div class="popover-section-label">
              {{ t('topbar.gatewayMountedTitle', { n: mountedProjects.length }) }}
            </div>
            <div v-if="mountedProjects.length === 0" class="popover-empty">
              {{ t('topbar.gatewayNoMounted') }}
            </div>
            <div v-else class="popover-list sm-scroll">
              <div
                v-for="proj in mountedProjects"
                :key="proj.record.id"
                class="popover-item popover-item--compact"
                @click="handleOpenMockHub"
              >
                <span class="sm-status-dot sm-status-dot--running" />
                <div class="popover-item-meta">
                  <div class="popover-item-title truncate">
                    {{ proj.record.name || proj.record.project_code }}
                  </div>
                  <div class="popover-item-sub sm-mono truncate">
                    {{ buildLocalMockUrl(proj.gateway_port ?? displayGatewayPort, proj.record.local_route_slug || proj.record.project_code) }}
                  </div>
                </div>
                <button
                  type="button"
                  class="sm-btn sm-btn--ghost sm-btn--icon sm-btn--sm"
                  :title="t('topbar.copyGatewayUrl')"
                  @click.stop="handleCopyProjectUrl(proj.gateway_port ?? displayGatewayPort, proj.record.local_route_slug || proj.record.project_code)"
                >
                  <Copy :size="11" />
                </button>
                <span v-if="proj.gateway_port !== null" class="port-tag sm-mono">
                  :{{ proj.gateway_port }}
                </span>
              </div>
            </div>

            <template v-if="standaloneProjects.length > 0">
              <div class="popover-divider" />
              <div class="popover-section-label">
                {{ t('topbar.gatewayStandaloneTitle', { n: standaloneProjects.length }) }}
              </div>
              <div class="popover-list sm-scroll">
                <div
                  v-for="proj in standaloneProjects"
                  :key="`sa-${proj.record.id}`"
                  class="popover-item popover-item--compact"
                  @click="handleOpenMockHub"
                >
                  <span class="sm-status-dot sm-status-dot--running" />
                  <div class="popover-item-meta">
                    <div class="popover-item-title truncate">
                      {{ proj.record.project_code }}
                    </div>
                    <div class="popover-item-sub truncate">
                      {{
                        proj.record.standalone_keep_prefix
                          ? t('topbar.gatewayPrefixKept')
                          : t('topbar.gatewayDualMatch')
                      }}
                    </div>
                  </div>
                  <span class="port-tag sm-mono">:{{ proj.standalone_bound_port }}</span>
                </div>
              </div>
            </template>

            <template v-if="gatewayErrors.length > 0">
              <div class="popover-divider" />
              <div class="popover-section-label">{{ t('topbar.gatewayProjectErrorsTitle') }}</div>
              <div v-for="item in gatewayErrors" :key="item.id" class="popover-error">
                <strong class="sm-mono">{{ item.code }}:</strong>
                {{ formatHostError(item.error, workbench.locale) }}
              </div>
            </template>

            <div class="popover-footer">
              <button
                type="button"
                class="sm-btn sm-btn--ghost sm-btn--sm popover-footer-btn"
                data-testid="gateway-open-hub-btn"
                @click="handleOpenMockHub"
              >
                <span>{{ t('topbar.gatewayOpenHub') }}</span>
              </button>
            </div>
          </div>
        </Transition>
      </div>
    </div>

    <!-- Center Zone: Global Command / Search Trigger -->
    <div class="bar-section bar-section--center">
      <button
        type="button"
        class="command-trigger"
        :title="t('workbench.commandSearch')"
        data-testid="topbar-command-trigger"
        @click="workbench.setCommandPaletteOpen(true)"
      >
        <Search :size="13" class="command-trigger-icon" />
        <span class="command-trigger-text truncate">{{ t('workbench.commandSearch') }}</span>
        <kbd class="sm-kbd">{{ searchShortcut }}</kbd>
      </button>
    </div>

    <!-- Right Zone: Domain Badge + Runtime Environment Switcher + Server Account / Sync Pill -->
    <div class="bar-section bar-section--right">
      <span
        class="sm-pill-badge"
        :class="isPersonalDomain ? 'sm-env-pill--local' : 'sm-env-pill--server'"
        data-testid="topbar-domain-badge"
      >
        {{ domainBadgeText }}
      </span>
      <div ref="envDropdownRef" class="dropdown-anchor">
        <button
          type="button"
          class="env-trigger"
          :title="t('debug.environment')"
          data-testid="topbar-env-trigger"
          @click="toggleEnvMenu"
        >
          <span
            v-if="activeEnv"
            class="sm-env-pill"
            :class="activeEnv.scope === 'server' ? 'sm-env-pill--server' : 'sm-env-pill--local'"
          >
            {{ activeEnv.scope === 'server' ? t('workbench.envScopeServer') : t('workbench.envScopeLocal') }}
          </span>
          <span class="env-trigger-name truncate">
            {{ activeEnv ? activeEnv.name : t('workbench.noEnvSelected') }}
          </span>
          <ChevronDown :size="13" class="ws-chevron" />
        </button>

        <Transition name="sm-popover">
          <div
            v-if="envMenuOpen"
            class="popover-menu popover-menu--env sm-scroll"
            role="menu"
            data-testid="topbar-env-menu"
            data-tauri-drag-region="false"
          >
            <div
              class="popover-item"
              :class="{ 'is-selected': activeEnvSlug === null }"
              role="menuitem"
              @click="handleSelectEnv(null)"
            >
              <span class="popover-item-title">{{ t('workbench.noEnvSelected') }}</span>
              <Check v-if="activeEnvSlug === null" :size="14" class="check-icon" />
            </div>

            <PersonalParseErrorsBanner
              v-if="isPersonalDomain"
              :errors="storage.personalEnvParseErrors"
              :locale="workbench.locale"
              compact
            />

            <template v-if="localEnvs.length > 0">
              <div class="popover-section-label">{{ t('workbench.syncLocalEnvs') }}</div>
              <div
                v-for="env in localEnvs"
                :key="env.slug"
                class="popover-item"
                :class="{ 'is-selected': activeEnvSlug === env.slug }"
                role="menuitem"
                @click="handleSelectEnv(env.slug)"
              >
                <span class="sm-env-pill sm-env-pill--local">{{ t('workbench.envScopeLocal') }}</span>
                <div class="popover-item-meta">
                  <div class="popover-item-title truncate">{{ env.name }}</div>
                  <div class="popover-item-sub sm-mono">{{ env.slug }} ({{ env.variables.length }})</div>
                </div>
                <Check v-if="activeEnvSlug === env.slug" :size="14" class="check-icon" />
              </div>
            </template>

            <template v-if="serverEnvs.length > 0">
              <div class="popover-section-label">{{ t('workbench.syncServerEnvs') }}</div>
              <div
                v-for="env in serverEnvs"
                :key="env.slug"
                class="popover-item"
                :class="{ 'is-selected': activeEnvSlug === env.slug }"
                role="menuitem"
                @click="handleSelectEnv(env.slug)"
              >
                <span class="sm-env-pill sm-env-pill--server">{{ t('workbench.envScopeServer') }}</span>
                <div class="popover-item-meta">
                  <div class="popover-item-title truncate">{{ env.name }}</div>
                  <div class="popover-item-sub sm-mono">{{ env.slug }} ({{ env.variables.length }})</div>
                </div>
                <Check v-if="activeEnvSlug === env.slug" :size="14" class="check-icon" />
              </div>
            </template>

            <div class="popover-footer">
              <button
                type="button"
                class="sm-btn sm-btn--ghost sm-btn--sm popover-footer-btn"
                data-testid="env-manage-btn"
                @click="handleOpenEnvManager"
              >
                <span>{{ t('envManager.manageAction') }}</span>
              </button>
            </div>
          </div>
        </Transition>
      </div>

      <button
        type="button"
        class="account-sync-pill"
        :class="[
          `account-sync-pill--${accountPillState.tone}`,
          { 'is-active': workbench.activeModule === 'sync' },
        ]"
        :title="accountPillState.tooltip"
        data-testid="topbar-server-account-pill"
        @click="handleOpenAccountOrSync"
      >
        <AlertTriangle v-if="accountPillState.icon === 'warning'" :size="12" />
        <Cloud v-else-if="accountPillState.icon === 'cloud'" :size="12" />
        <CloudUpload v-else-if="accountPillState.icon === 'pending'" :size="12" />
        <RefreshCw v-else-if="storage.profilesLoading" :size="12" />
        <User v-else :size="12" />
        <span class="btn-label truncate">{{ accountPillState.label }}</span>
      </button>
    </div>

    <div v-if="actionError" class="bar-error-toast" role="alert" data-tauri-drag-region="false">
      <span class="truncate">{{ actionError }}</span>
      <button type="button" class="item-close-btn" @click="actionError = ''">
        <X :size="12" />
      </button>
    </div>
  </header>
</template>

<style scoped>
.top-workbench-bar {
  position: relative;
  height: var(--sm-topbar-h);
  flex: 0 0 var(--sm-topbar-h);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 0 12px 0 var(--sm-topbar-left-inset, 12px);
  background: var(--sm-wb-panel);
  border-bottom: 1px solid var(--sm-wb-border);
  user-select: none;
}

.bar-section {
  height: 100%;
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.bar-section--left {
  flex: 1 1 0;
  min-width: 0;
}

.bar-section--center {
  flex: 0 1 320px;
  justify-content: center;
}

.bar-section--right {
  flex: 1 1 0;
  justify-content: flex-end;
}

.dropdown-anchor {
  position: relative;
  display: inline-flex;
  align-items: center;
}

.mock-control {
  display: inline-flex;
  align-items: stretch;
  height: 28px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-bg);
  overflow: visible;
}

.mock-toggle-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 0 10px;
  border: none;
  border-right: 1px solid var(--sm-wb-border);
  border-radius: var(--sm-wb-radius-sm) 0 0 var(--sm-wb-radius-sm);
  background: transparent;
  color: var(--sm-wb-text-regular);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}

.mock-toggle-btn:hover:not(:disabled) {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.mock-toggle-btn.is-running {
  background: var(--sm-wb-success-soft);
  color: var(--sm-wb-success);
}

.mock-port-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 0 8px;
  border: none;
  border-radius: 0 var(--sm-wb-radius-sm) var(--sm-wb-radius-sm) 0;
  background: transparent;
  color: var(--sm-wb-text-secondary);
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
}

.mock-port-btn:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.mock-port-btn.is-running {
  color: var(--sm-wb-success);
}

.gateway-count-pill {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 16px;
  height: 16px;
  padding: 0 4px;
  border-radius: var(--sm-wb-radius-pill);
  background: var(--sm-wb-success-soft);
  color: var(--sm-wb-success);
  font-size: 10px;
  font-weight: 700;
}

.command-trigger {
  width: 100%;
  max-width: 300px;
  height: 28px;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 0 10px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-bg);
  color: var(--sm-wb-text-muted);
  font-size: 12px;
  cursor: pointer;
  transition: border-color var(--sm-wb-ease), background var(--sm-wb-ease);
}

.command-trigger:hover {
  border-color: var(--sm-wb-border-strong);
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text-regular);
}

.command-trigger-icon {
  flex-shrink: 0;
}

.command-trigger-text {
  flex: 1 1 auto;
  text-align: left;
}

.env-trigger {
  height: 28px;
  max-width: 210px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 0 9px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-bg);
  color: var(--sm-wb-text-regular);
  font-size: 12px;
  cursor: pointer;
}

.env-trigger:hover {
  background: var(--sm-wb-hover);
  border-color: var(--sm-wb-border-strong);
}

.env-trigger-name {
  min-width: 0;
  font-weight: 500;
}

.ws-chevron {
  flex-shrink: 0;
  color: var(--sm-wb-text-muted);
}

.account-sync-pill {
  height: 28px;
  max-width: 220px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 0 10px;
  border-radius: var(--sm-wb-radius-pill);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-bg);
  color: var(--sm-wb-text-secondary);
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
}

.account-sync-pill:hover {
  background: var(--sm-wb-hover);
  color: var(--sm-wb-text);
}

.account-sync-pill.is-active {
  border-color: var(--sm-wb-accent);
}

.account-sync-pill--success {
  color: var(--sm-wb-success);
  border-color: var(--sm-wb-success-border);
  background: var(--sm-wb-success-soft);
}

.account-sync-pill--accent {
  color: var(--sm-wb-accent);
  background: var(--sm-wb-accent-soft);
}

.account-sync-pill--warning {
  color: var(--sm-wb-warning);
  background: var(--sm-wb-warning-soft);
}

.account-sync-pill--danger {
  color: var(--sm-wb-danger);
  background: var(--sm-wb-danger-soft);
}

.popover-menu {
  position: absolute;
  top: calc(100% + 6px);
  z-index: var(--sm-wb-z-popover);
  border-radius: var(--sm-wb-radius-md);
  border: 1px solid var(--sm-wb-border);
  background: var(--sm-wb-elevated);
  box-shadow: var(--sm-wb-shadow-popover);
  padding: 8px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.popover-menu--gateway {
  left: 0;
  width: 320px;
}

.popover-menu--env {
  right: 0;
  width: 260px;
  max-height: 360px;
  overflow-y: auto;
}

.popover-section-label {
  font-size: 11px;
  font-weight: 700;
  color: var(--sm-wb-text-muted);
  text-transform: uppercase;
  letter-spacing: 0.03em;
  padding: 2px 4px;
}

.popover-hint {
  margin: 0;
  padding: 0 4px;
  font-size: 11.5px;
  line-height: 1.4;
  color: var(--sm-wb-text-secondary);
}

.port-edit-row {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 0 4px;
}

.port-edit-input {
  flex: 1 1 auto;
  height: 28px;
  font-size: 12px;
}

.popover-error {
  padding: 4px 6px;
  border-radius: var(--sm-wb-radius-sm);
  background: var(--sm-wb-danger-soft);
  color: var(--sm-wb-danger);
  font-size: 11.5px;
  line-height: 1.4;
}

.popover-divider {
  height: 1px;
  background: var(--sm-wb-border);
  margin: 2px 0;
}

.popover-empty {
  padding: 8px 6px;
  font-size: 12px;
  color: var(--sm-wb-text-muted);
  text-align: center;
}

.popover-list {
  display: flex;
  flex-direction: column;
  gap: 2px;
  max-height: 180px;
  overflow-y: auto;
}

.popover-item {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 7px 8px;
  border-radius: var(--sm-wb-radius-sm);
  cursor: pointer;
  color: var(--sm-wb-text-regular);
  font-size: 12px;
}

.popover-item--compact {
  padding: 5px 8px;
}

.popover-item:hover {
  background: var(--sm-wb-hover);
}

.popover-item.is-selected {
  background: var(--sm-wb-accent-soft);
  color: var(--sm-wb-text);
}

.popover-item-meta {
  flex: 1 1 auto;
  min-width: 0;
}

.popover-item-title {
  font-weight: 600;
  color: var(--sm-wb-text);
}

.popover-item-sub {
  font-size: 11px;
  color: var(--sm-wb-text-muted);
}

.port-tag {
  font-size: 11px;
  color: var(--sm-wb-success);
  font-weight: 600;
  flex-shrink: 0;
}

.check-icon {
  color: var(--sm-wb-accent);
  flex-shrink: 0;
}

.popover-footer {
  padding-top: 4px;
  border-top: 1px solid var(--sm-wb-border);
}

.popover-footer-btn {
  width: 100%;
  justify-content: center;
}

.bar-error-toast {
  position: absolute;
  top: calc(100% + 6px);
  right: 12px;
  z-index: var(--sm-wb-z-popover);
  max-width: 420px;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 6px 10px;
  border-radius: var(--sm-wb-radius-sm);
  border: 1px solid var(--sm-wb-danger);
  background: var(--sm-wb-elevated);
  color: var(--sm-wb-danger);
  font-size: 12px;
  box-shadow: var(--sm-wb-shadow-popover);
}

.item-close-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 2px;
  border: none;
  border-radius: var(--sm-wb-radius-sm);
  background: transparent;
  color: inherit;
  cursor: pointer;
}

.btn-label {
  min-width: 0;
}

.truncate {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

@media (max-width: 900px) {
  .gateway-label {
    display: none;
  }
  .bar-section--center {
    flex: 0 1 200px;
  }
}
</style>
