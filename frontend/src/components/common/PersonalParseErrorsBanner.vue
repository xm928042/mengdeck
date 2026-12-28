<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { AlertTriangle } from 'lucide-vue-next'
import type { WorkspaceParseError } from '../../types/host.ts'
import { formatHostError, type HostErrorLocale } from '../../utils/hostError.ts'

const props = defineProps<{
  errors: WorkspaceParseError[]
  locale?: HostErrorLocale
  compact?: boolean
}>()

const { t, locale: i18nLocale } = useI18n()

const resolvedLocale = computed<HostErrorLocale>(() => {
  if (props.locale) return props.locale
  return i18nLocale.value === 'en-US' ? 'en-US' : 'zh-CN'
})

const detailsText = computed<string>(() =>
  props.errors
    .map((item) => {
      const parts = item.relative_path.split('/')
      const fileName = parts[parts.length - 1] || item.relative_path
      const summary = formatHostError(item.error, resolvedLocale.value)
      return `${fileName} — ${summary}`
    })
    .join('； '),
)
</script>

<template>
  <div
    v-if="errors.length > 0"
    class="sm-alert sm-alert--warning personal-quarantine-banner"
    :class="{ 'is-compact': compact }"
    role="alert"
    data-testid="personal-parse-error-banner"
  >
    <AlertTriangle :size="compact ? 13 : 15" class="quarantine-icon" />
    <span class="quarantine-text">
      {{ t('parseErrors.personalQuarantineBanner', { n: errors.length, details: detailsText }) }}
    </span>
  </div>
</template>

<style scoped>
.personal-quarantine-banner {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  font-size: 12px;
  line-height: 1.45;
  word-break: break-word;
}

.personal-quarantine-banner.is-compact {
  margin: 4px 6px;
  padding: 6px 8px;
  font-size: 11px;
}

.quarantine-icon {
  flex-shrink: 0;
  margin-top: 2px;
}

.quarantine-text {
  min-width: 0;
  flex: 1 1 auto;
}
</style>
