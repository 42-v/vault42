// Bokmål and Nynorsk share one translation, shipped under the macrolanguage.
const LANGUAGE_ALIASES: Record<string, string> = { nb: 'no', nn: 'no' }

/**
 * What a browser's tag could match, best first. Expanding it supplies the script a bare
 * region implies, which is the only thing telling the two Chinese locales apart.
 */
function candidates(tag: string): string[] {
  const language = tag.split('-')[0]
  const found = [tag]
  try {
    const expanded = new Intl.Locale(tag).maximize()
    found.push(`${expanded.language}-${expanded.script}`, expanded.language)
  } catch {
    // Not a well-formed tag: only the text before the first hyphen is worth trying.
  }
  found.push(LANGUAGE_ALIASES[language] ?? language)
  return found
}

export function detectLocale(available: string[], fallback: string): string {
  // 1. Check localStorage override
  const stored = localStorage.getItem('vault42-locale')
  if (stored && available.includes(stored)) return stored

  // 2. Check navigator.languages
  for (const lang of navigator.languages ?? [navigator.language]) {
    const exact = candidates(lang).find(c => available.includes(c))
    if (exact) return exact
    const prefix = lang.split('-')[0]
    const partial = available.find(a => a === prefix || a.startsWith(prefix + '-'))
    if (partial) return partial
  }

  return fallback
}
