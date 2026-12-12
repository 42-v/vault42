import { ref, type Ref } from 'vue'
import { useConfirm } from '@vault42/vue'

/**
 * The password prompt in front of a route the server gates with
 * `requires_confirmation`, shared with {@link ../components/ConfirmPasswordDialog.vue}.
 *
 * - `withConfirmation(action)` prompts first unless this page has confirmed recently,
 *   for actions that are known to need it.
 * - `retryIfRefused(attempt)` tries first and prompts only when the attempt reports the
 *   server refused it. A confirmation outlives a page reload and the local timer does
 *   not, so the server is the one that knows.
 */
export function useConfirmGate() {
  const { isConfirmed, isLoading, error, confirm } = useConfirm()
  const isOpen = ref(false)
  const password = ref('')
  let pending: (() => Promise<void>) | null = null

  function ask(action: () => Promise<void>) {
    pending = action
    password.value = ''
    error.value = null
    isOpen.value = true
  }

  async function withConfirmation(action: () => Promise<void>) {
    if (isConfirmed()) {
      await action()
      return
    }
    ask(action)
  }

  /** @param attempt resolves true when the server asked for the password. */
  async function retryIfRefused(attempt: () => Promise<boolean>) {
    const run = async () => {
      if (await attempt()) ask(run)
    }
    await run()
  }

  async function submit() {
    if (!password.value) return
    const ok = await confirm(password.value)
    if (ok && pending) {
      const action = pending
      pending = null
      isOpen.value = false
      password.value = ''
      await action()
    }
  }

  function cancel() {
    isOpen.value = false
    pending = null
    password.value = ''
  }

  return {
    isOpen: isOpen as Ref<boolean>,
    password,
    isLoading,
    error,
    withConfirmation,
    retryIfRefused,
    submit,
    cancel,
  }
}
