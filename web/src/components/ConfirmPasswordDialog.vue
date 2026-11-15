<script setup lang="ts">
import { toRef, useTemplateRef } from 'vue'
import { useT } from '@vault42/vue'
import type { VaultError } from '@vault42/vue'
import { friendlyError } from '../errorMessages'
import { useModalFocus } from '../composables/useModalFocus'

const props = defineProps<{
  open: boolean
  loading: boolean
  error: VaultError | null
}>()
const emit = defineEmits<{ confirm: []; cancel: [] }>()
const password = defineModel<string>('password', { required: true })

const { t } = useT()
const dialogRef = useTemplateRef('dialog')
useModalFocus(toRef(props, 'open'), () => emit('cancel'), dialogRef)
</script>

<template>
  <Teleport to="body">
    <div v-if="open" class="fixed inset-0 z-50 flex items-center justify-center bg-black/60 px-4">
      <div ref="dialog" class="vault42-card w-full max-w-sm space-y-4" role="dialog" aria-modal="true" aria-labelledby="confirm-dialog-title">
        <h3 id="confirm-dialog-title" class="text-lg font-semibold">{{ t('twoFactor.confirmPassword') }}</h3>
        <p class="text-sm text-vault42-muted">
          {{ t('twoFactor.confirmPasswordDesc') }}
        </p>
        <div v-if="error" class="vault42-alert-error text-sm" role="alert">
          {{ friendlyError(error.code) }}
        </div>
        <div>
          <label for="confirm-password" class="vault42-label">{{ t('twoFactor.enterPassword') }}</label>
          <input
            id="confirm-password"
            v-model="password"
            type="password"
            autocomplete="current-password"
            :aria-invalid="error ? 'true' : undefined"
            :placeholder="t('twoFactor.enterPassword')"
            class="vault42-input w-full"
            @keyup.enter="emit('confirm')"
          />
        </div>
        <div class="flex gap-3 justify-end">
          <button class="vault42-btn-outline vault42-btn-sm" @click="emit('cancel')">{{ t('common.cancel') }}</button>
          <button
            :disabled="loading || !password"
            class="vault42-btn vault42-btn-sm"
            @click="emit('confirm')"
          >
            <span v-if="loading" class="vault42-spinner mr-2"></span>
            {{ loading ? t('twoFactor.verifying') : t('common.confirm') }}
          </button>
        </div>
      </div>
    </div>
  </Teleport>
</template>
