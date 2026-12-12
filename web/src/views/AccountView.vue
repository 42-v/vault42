<script setup lang="ts">
import { onMounted, ref, useTemplateRef, watch } from 'vue'
import { useRouter } from 'vue-router'
import { useAccount, useAuth, VaultAuthGuard, useT } from '@vault42/vue'
import type { SocialAccount } from '@vault42/vue'
import { friendlyError } from '../errorMessages'
import { useModalFocus } from '../composables/useModalFocus'

const router = useRouter()
const { user, logout } = useAuth()
const {
  socialAccounts,
  isSaving,
  error,
  updateProfile,
  exportData,
  fetchSocialAccounts,
  unlinkSocialAccount,
  deleteAccount,
} = useAccount()
const { t, formatDate } = useT()

const displayName = ref('')
const profileSaved = ref(false)
const deletePassword = ref('')
const unlinking = ref<SocialAccount | null>(null)
const dialogRef = useTemplateRef('dialog')
useModalFocus(unlinking, () => { unlinking.value = null }, dialogRef)

// The session may still be loading the profile when this page opens.
watch(user, (current) => {
  if (current) displayName.value = current.display_name || ''
}, { immediate: true })

onMounted(() => fetchSocialAccounts())

async function handleSaveProfile() {
  profileSaved.value = false
  const updated = await updateProfile({ display_name: displayName.value })
  if (updated) {
    user.value = updated
    profileSaved.value = true
  }
}

async function handleExport() {
  const data = await exportData()
  if (!data) return

  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
  const a = document.createElement('a')
  a.href = url
  a.download = 'vault42-data-export.json'
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

async function handleUnlink() {
  const account = unlinking.value
  unlinking.value = null
  if (account) await unlinkSocialAccount(account.id)
}

async function handleDeleteAccount() {
  if (!deletePassword.value) return
  const deleted = await deleteAccount(deletePassword.value)
  deletePassword.value = ''
  if (!deleted) return
  await logout()
  router.replace({ path: '/login', query: { reason: 'account_deleted' } })
}
</script>

<template>
  <VaultAuthGuard>
    <template #default>
      <div class="max-w-3xl mx-auto px-4 sm:px-6 py-8 space-y-6">
        <h1 class="text-2xl font-bold">{{ t('account.title') }}</h1>

        <div v-if="error" class="vault42-alert-error" role="alert">{{ friendlyError(error.code) }}</div>
        <div v-if="profileSaved" class="vault42-alert-success" role="status">{{ t('account.profileSaved') }}</div>

        <!-- Profile -->
        <form class="vault42-card space-y-4" @submit.prevent="handleSaveProfile">
          <h2 class="text-sm font-semibold text-vault42-muted uppercase tracking-wider">{{ t('account.profileHeading') }}</h2>
          <div>
            <label for="account-display-name" class="vault42-label">{{ t('account.displayName') }}</label>
            <input id="account-display-name" v-model="displayName" type="text" class="vault42-input w-full" maxlength="100" autocomplete="name" />
          </div>
          <button type="submit" class="vault42-btn" :disabled="isSaving">{{ t('common.save') }}</button>
        </form>

        <!-- Data export -->
        <section class="vault42-card space-y-3">
          <h2 class="text-sm font-semibold text-vault42-muted uppercase tracking-wider">{{ t('account.exportHeading') }}</h2>
          <p class="text-sm text-vault42-muted">{{ t('account.exportDesc') }}</p>
          <button type="button" class="vault42-btn-outline" :disabled="isSaving" @click="handleExport">{{ t('account.exportButton') }}</button>
        </section>

        <!-- Linked sign-ins -->
        <section class="vault42-card space-y-3">
          <h2 class="text-sm font-semibold text-vault42-muted uppercase tracking-wider">{{ t('account.linkedHeading') }}</h2>
          <p v-if="socialAccounts.length === 0" class="text-sm text-vault42-muted">{{ t('account.linkedEmpty') }}</p>
          <ul v-else class="space-y-2">
            <li v-for="account in socialAccounts" :key="account.id" class="flex items-center justify-between gap-4">
              <div class="min-w-0">
                <p class="text-sm font-medium">{{ account.provider }}</p>
                <p class="text-xs text-vault42-muted truncate">
                  <span v-if="account.email">{{ account.email }} &middot; </span>{{ formatDate(new Date(account.created_at)) }}
                </p>
              </div>
              <button type="button" class="vault42-btn-outline vault42-btn-sm shrink-0" @click="unlinking = account">{{ t('account.unlink') }}</button>
            </li>
          </ul>
        </section>

        <!-- Erasure -->
        <form class="vault42-card space-y-3" @submit.prevent="handleDeleteAccount">
          <h2 class="text-sm font-semibold text-vault42-muted uppercase tracking-wider">{{ t('account.deleteHeading') }}</h2>
          <p class="text-sm text-vault42-muted">{{ t('account.deleteDesc') }}</p>
          <div>
            <label for="account-delete-password" class="vault42-label">{{ t('account.deletePassword') }}</label>
            <input id="account-delete-password" v-model="deletePassword" type="password" class="vault42-input w-full" autocomplete="current-password" />
          </div>
          <button type="button" class="vault42-btn-danger" :disabled="isSaving || !deletePassword" @click="handleDeleteAccount">{{ t('account.deleteButton') }}</button>
        </form>

        <!-- Unlink warning -->
        <Teleport to="body">
          <div v-if="unlinking" class="vault42-modal-overlay" @click.self="unlinking = null">
            <div ref="dialog" class="vault42-modal" role="dialog" aria-modal="true" aria-labelledby="unlink-dialog-title">
              <h3 id="unlink-dialog-title" class="text-lg font-semibold mb-2">{{ t('account.linkedHeading') }}</h3>
              <p class="text-sm text-vault42-muted mb-4">{{ t('account.unlinkConfirm') }}</p>
              <div class="flex gap-3">
                <button class="vault42-btn-danger" @click="handleUnlink">{{ t('account.unlink') }}</button>
                <button class="vault42-btn-outline" @click="unlinking = null">{{ t('common.cancel') }}</button>
              </div>
            </div>
          </div>
        </Teleport>
      </div>
    </template>

    <template #loading>
      <div class="flex justify-center py-20">
        <div class="vault42-spinner vault42-spinner-lg"></div>
      </div>
    </template>
  </VaultAuthGuard>
</template>
