/**
 * Client-side security helpers for Bonteay.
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
let pendingClearSecret: { value: string; expiresAt: number; onCleared?: () => void } | null = null;
let focusListenerAttached = false;

async function tryClearClipboardNow(): Promise<boolean> {
  if (!pendingClearSecret) return false;
  const { value, onCleared } = pendingClearSecret;
  try {
    // Only call readText when permission is already granted (avoids permission popups in Chrome).
    let canCompare = false;
    if (navigator.permissions?.query) {
      try {
        const perm = await navigator.permissions.query({
          name: 'clipboard-read' as PermissionName,
        });
        canCompare = perm.state === 'granted';
      } catch {
        canCompare = false;
      }
    }

    if (canCompare) {
      const current = await navigator.clipboard.readText();
      if (current !== value) {
        pendingClearSecret = null;
        return false;
      }
    }

    await navigator.clipboard.writeText('');
    pendingClearSecret = null;
    onCleared?.();
    return true;
  } catch {
    // Document may be unfocused; retry when tab regains focus.
    return false;
  }
}

export async function copySecretWithAutoClear(
  value: string,
  clearAfterMs: number = CLIPBOARD_CLEAR_MS,
  onCleared?: () => void
): Promise<void> {
  await navigator.clipboard.writeText(value);
  if (activeClearTimer !== null) {
    window.clearTimeout(activeClearTimer);
  }
  pendingClearSecret = {
    value,
    expiresAt: Date.now() + clearAfterMs,
    onCleared,
  };

  if (!focusListenerAttached && typeof window !== 'undefined') {
    focusListenerAttached = true;
    window.addEventListener('focus', () => {
      if (pendingClearSecret && Date.now() >= pendingClearSecret.expiresAt) {
        void tryClearClipboardNow();
      }
    });
  }

  activeClearTimer = window.setTimeout(() => {
    activeClearTimer = null;
    void tryClearClipboardNow();
  }, clearAfterMs);
}

export function computeUnlockBackoffSeconds(failedAttempts: number): number {
  if (failedAttempts <= 1) return 0;
  if (failedAttempts === 2) return 2;
  if (failedAttempts === 3) return 4;
  if (failedAttempts === 4) return 8;
  return 15;
}

export interface VaultSecurityPrefs {
  autoLockMinutes: number;
  hideOnTabBlur: boolean;
}

const PREFS_KEY = 'bonteay_security_prefs';
const LEGACY_PREFS_KEY = 'angkorvault_security_prefs';
export const DEFAULT_SECURITY_PREFS: VaultSecurityPrefs = {
  autoLockMinutes: 15,
  hideOnTabBlur: true,
};

export function loadSecurityPrefs(): VaultSecurityPrefs {
  if (typeof window === 'undefined') return DEFAULT_SECURITY_PREFS;
  try {
    const raw =
      window.localStorage.getItem(PREFS_KEY) ?? window.localStorage.getItem(LEGACY_PREFS_KEY);
    if (!raw) return DEFAULT_SECURITY_PREFS;
    const parsed = JSON.parse(raw) as Partial<VaultSecurityPrefs>;
    const mins = Number(parsed.autoLockMinutes);
    return {
      autoLockMinutes: [5, 10, 15, 30].includes(mins) ? mins : 15,
      hideOnTabBlur:
        typeof parsed.hideOnTabBlur === 'boolean' ? parsed.hideOnTabBlur : true,
    };
  } catch {
    return DEFAULT_SECURITY_PREFS;
  }
}

export function saveSecurityPrefs(prefs: VaultSecurityPrefs): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
  } catch {
    // Ignore storage restriction errors
  }
}
