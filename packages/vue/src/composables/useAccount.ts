import { ref, type Ref } from 'vue'
import { useVaultClient } from '../plugin'
import type { DataExport, ProfileUpdate, SocialAccount, UserProfile, VaultError } from '../types'

/**
 * Self-service for the account itself: editing the profile, taking a copy of the data,
 * managing linked sign-ins and erasing the account.
 *
 * State here is per call. Nothing is shared between components, and `updateProfile` and
 * `deleteAccount` leave {@link useAuth}'s session refs alone: assign the returned profile
 * to `user`, and call `logout()` after an erasure, which also tells the other tabs.
 *
 * Calls `PUT /user/profile`, `GET /user/data-export`, `GET /user/social`,
 * `DELETE /user/social/{id}` and `DELETE /user/account`.
 *
 * @returns
 * - `socialAccounts`: what `fetchSocialAccounts` last read.
 * - `isLoading`: true while the linked accounts are being read.
 * - `isSaving`: true while a change is outstanding.
 * - `error`: the last `VaultError`, or null.
 * - `updateProfile(changes)`: resolves to the updated profile, or null on failure.
 * - `exportData()`: resolves to the export, or null on failure.
 * - `fetchSocialAccounts()`: loads the linked accounts.
 * - `unlinkSocialAccount(id)`: resolves to whether it worked. The server does not check
 *   that another way to sign in remains, so warn before calling it.
 * - `deleteAccount(password)`: resolves to whether it worked. Permanent.
 *
 * None of these throw; a failure lands in `error`.
 *
 * @throws Error if `createVaultPlugin` was never installed.
 */
export function useAccount() {
  const client = useVaultClient()
  const socialAccounts: Ref<SocialAccount[]> = ref([])
  const isLoading: Ref<boolean> = ref(false)
  const isSaving: Ref<boolean> = ref(false)
  const error: Ref<VaultError | null> = ref(null)

  async function saving<T>(call: () => Promise<T>): Promise<T | null> {
    isSaving.value = true
    error.value = null
    try {
      return await call()
    } catch (e: unknown) {
      error.value = e as VaultError
      return null
    } finally {
      isSaving.value = false
    }
  }

  async function updateProfile(changes: ProfileUpdate): Promise<UserProfile | null> {
    return saving(() => client.updateProfile(changes))
  }

  async function exportData(): Promise<DataExport | null> {
    return saving(() => client.exportData())
  }

  async function fetchSocialAccounts(): Promise<void> {
    isLoading.value = true
    error.value = null
    try {
      socialAccounts.value = await client.listSocialAccounts()
    } catch (e: unknown) {
      error.value = e as VaultError
    } finally {
      isLoading.value = false
    }
  }

  async function unlinkSocialAccount(id: string): Promise<boolean> {
    const done = await saving(async () => {
      await client.unlinkSocialAccount(id)
      return true
    })
    if (!done) return false
    socialAccounts.value = socialAccounts.value.filter(a => a.id !== id)
    return true
  }

  async function deleteAccount(password: string): Promise<boolean> {
    const done = await saving(async () => {
      await client.deleteAccount(password)
      return true
    })
    return done === true
  }

  return {
    socialAccounts,
    isLoading,
    isSaving,
    error,
    updateProfile,
    exportData,
    fetchSocialAccounts,
    unlinkSocialAccount,
    deleteAccount,
  }
}
