<script setup lang="ts">
import { computed, ref } from 'vue'
import { VaultLoginForm, useOAuth, useAuth, useT } from '@vault42/vue'
import { useRouter, useRoute } from 'vue-router'
import { safeRedirect } from '../utils/safeRedirect'

const router = useRouter()
const route = useRoute()
const { authorize } = useOAuth()
const { user, oauthProviders } = useAuth()
const { t } = useT()
const oauthError = ref(false)

// authorize rejects before anything is sent when the browser refuses sessionStorage.
async function startOAuth(provider: string) {
  oauthError.value = false
  try {
    await authorize(provider)
  } catch {
    oauthError.value = true
  }
}

// VAULT_OIDC_PROVIDERS names its own: an operator's IdP has no logo here, only a name.
const WITH_A_LOGO = ['github', 'google', 'facebook']
const otherProviders = computed(() => oauthProviders.value.filter(name => !WITH_A_LOGO.includes(name)))
const providerLabel = (name: string) => name.charAt(0).toUpperCase() + name.slice(1)

function onSuccess() {
  // Redirect to MFA onboarding if MFA is required but user has no methods configured
  const profile = user.value as { mfa_enabled?: boolean; mfa_required?: boolean } | null
  if (profile && profile.mfa_required && !profile.mfa_enabled) {
    router.push('/mfa-onboarding')
    return
  }
  router.push(safeRedirect(route.query.redirect as string))
}

function onRegisterClick() {
  router.push('/register')
}

function onForgotPasswordClick() {
  router.push('/forgot-password')
}
</script>

<template>
  <div class="min-h-[80vh] flex items-center justify-center px-4">
    <div class="w-full max-w-sm">
      <div class="text-center mb-8">
        <div class="text-4xl mb-3">&#x1f510;</div>
        <h1 class="text-2xl font-bold">{{ t('login.title') }}</h1>
        <p class="text-sm text-vault42-muted mt-1">{{ t('login.subtitle') }}</p>
      </div>

      <div v-if="route.query.reason === 'password_changed'" class="vault42-alert-success mb-4" role="status">
        {{ t('password.changedPleaseLogin') }}
      </div>

      <div v-if="route.query.reason === 'account_deleted'" class="vault42-alert-success mb-4" role="status">
        {{ t('account.deleted') }}
      </div>

      <div class="vault42-card">
        <VaultLoginForm
          @success="onSuccess"
          @register-click="onRegisterClick"
          @forgot-password-click="onForgotPasswordClick"
        />

        <!-- OAuth divider + buttons, for the providers this server has configured -->
        <div v-if="oauthProviders.length > 0" class="mt-6 pt-6 border-t border-vault42-border">
          <p class="text-xs text-vault42-muted text-center mb-4">{{ t('login.orContinueWith') }}</p>
          <p v-if="oauthError" class="vault42-alert-error mb-4" role="alert">{{ t('error.oauth_failed') }}</p>
          <div class="flex flex-wrap gap-3">
            <button
              v-if="oauthProviders.includes('github')"
              class="vault42-btn-outline flex-1 flex items-center justify-center gap-2 text-sm"
              @click="startOAuth('github')"
            >
              <svg aria-hidden="true" class="w-4 h-4" viewBox="0 0 24 24" fill="currentColor">
                <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0024 12c0-6.63-5.37-12-12-12z" />
              </svg>
              {{ t('login.github') }}
            </button>
            <button
              v-if="oauthProviders.includes('google')"
              class="vault42-btn-outline flex-1 flex items-center justify-center gap-2 text-sm"
              @click="startOAuth('google')"
            >
              <svg aria-hidden="true" class="w-4 h-4" viewBox="0 0 24 24" fill="currentColor">
                <path d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 01-2.2 3.32v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.1z" fill="#4285F4" />
                <path d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" fill="#34A853" />
                <path d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z" fill="#FBBC05" />
                <path d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z" fill="#EA4335" />
              </svg>
              {{ t('login.google') }}
            </button>
            <button
              v-if="oauthProviders.includes('facebook')"
              class="vault42-btn-outline flex-1 flex items-center justify-center gap-2 text-sm"
              @click="startOAuth('facebook')"
            >
              <svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" class="w-4 h-4" viewBox="0 0 24 24" fill="currentColor">
                <path d="M24 12.073c0-6.627-5.373-12-12-12s-12 5.373-12 12c0 5.99 4.388 10.954 10.125 11.854v-8.385H7.078v-3.47h3.047V9.43c0-3.007 1.792-4.669 4.533-4.669 1.312 0 2.686.235 2.686.235v2.953H15.83c-1.491 0-1.956.925-1.956 1.874v2.25h3.328l-.532 3.47h-2.796v8.385C19.612 23.027 24 18.062 24 12.073z" />
              </svg>
              {{ t('login.facebook') }}
            </button>
            <button
              v-for="name in otherProviders"
              :key="name"
              class="vault42-btn-outline flex-1 flex items-center justify-center gap-2 text-sm"
              @click="startOAuth(name)"
            >
              {{ providerLabel(name) }}
            </button>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
