/**
 * Client-side security helpers for AngkorVault.
 * - Strict URL protocol allowlist (http/https only) to neutralize javascript:/data: XSS.
 * - Conditional clipboard auto-clear for copied secrets.
 * - Progressive backoff calculation for repeated failed unlock attempts.
 */

export const CLIPBOARD_CLEAR_MS = 30_000;
export const SECRET_REMASK_MS = 15_000;

export function sanitizeExternalUrl(raw: string | undefined | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

let activeClearTimer: number | null = null;

export async function copySecretWithAutoClear(
  value: string,
  clearAfterMs: number = CLIPBOARD_CLEAR_MS,
  onCleared?: () => void
): Promise<void> {
  await navigator.clipboard.writeText(value);
  if (activeClearTimer !== null) {
    window.clearTimeout(activeClearTimer);
  }
  activeClearTimer = window.setTimeout(async () => {
    activeClearTimer = null;
    try {
      // Only overwrite if clipboard still holds our copied secret
      const current = await navigator.clipboard.readText();
      if (current === value) {
        await navigator.clipboard.writeText('');
        onCleared?.();
      }
    } catch {
      // Some browsers restrict readText without focus/permission; fail silently rather than breaking UX.
    }
  }, clearAfterMs);
}

export function computeUnlockBackoffSeconds(failedAttempts: number): number {
  if (failedAttempts <= 1) return 0;
  if (failedAttempts === 2) return 2;
  if (failedAttempts === 3) return 4;
  if (failedAttempts === 4) return 8;
  return 15;
}
