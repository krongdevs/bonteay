'use client';

import * as React from 'react';
import Link from 'next/link';
import { ShieldCheck, Lock, Unlock } from 'lucide-react';
import { Dialog } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input, Label } from '@/components/ui/input';
import { api } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useVault } from '@/lib/vault';
import type { DecryptedVaultItem } from '@/lib/types';

export type SensitiveActionType = 'reveal' | 'copy' | 'share' | 'edit' | 'unlock';

const ACTION_LABELS: Record<SensitiveActionType, { verb: string; button: string }> = {
  reveal: { verb: 'view the secret for', button: 'Verify & Reveal' },
  copy: { verb: 'copy the secret for', button: 'Verify & Copy' },
  share: { verb: 'share', button: 'Verify & Share' },
  edit: { verb: 'edit', button: 'Verify & Edit' },
  unlock: { verb: 'unlock', button: 'Unlock for 60s' },
};

export function useStepUpVerifier() {
  const { session } = useAuth();
  const { profile, vault2faToken, setVault2faToken, markItemUnlocked, verifyMasterPassword } =
    useVault();

  const verifyForItem = React.useCallback(
    async (item: DecryptedVaultItem, secretInput: string) => {
      const token = session?.accessToken;
      if (!token) throw new Error('Sign in required.');
      const trimmed = secretInput.trim();

      if (item.itemTotpEnabled) {
        const res = await api.verifyItem2fa(token, item.id, trimmed, vault2faToken);
        markItemUnlocked(item.id, res.expiresAt);
        return;
      }

      if (profile?.totpEnabled) {
        const res = await api.verifyGlobal2fa(token, trimmed);
        if (res.vault2faToken) {
          setVault2faToken(res.vault2faToken);
        }
        markItemUnlocked(item.id, new Date(Date.now() + 60_000).toISOString());
        return;
      }

      const ok = await verifyMasterPassword(secretInput);
      if (!ok) {
        throw new Error('Incorrect Master Password.');
      }
      markItemUnlocked(item.id, new Date(Date.now() + 60_000).toISOString());
    },
    [session?.accessToken, profile?.totpEnabled, vault2faToken, setVault2faToken, markItemUnlocked, verifyMasterPassword]
  );

  return { verifyForItem };
}

export function StepUp2faForm({
  item,
  action,
  onSuccess,
  onCancel,
}: {
  item: DecryptedVaultItem;
  action: SensitiveActionType;
  onSuccess: () => void | Promise<void>;
  onCancel?: () => void;
}) {
  const { profile } = useVault();
  const { verifyForItem } = useStepUpVerifier();

  const [code, setCode] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    setCode('');
    setError(null);
  }, [item.id, action]);

  const usesItem2fa = Boolean(item.itemTotpEnabled);
  const usesGlobal2fa = !usesItem2fa && Boolean(profile?.totpEnabled);
  const usesTotp = usesItem2fa || usesGlobal2fa;
  const copy = ACTION_LABELS[action];

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await verifyForItem(item, code);
      setCode('');
      await onSuccess();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <div className="space-y-1.5">
        <Label htmlFor="stepup-2fa-input">
          {usesItem2fa
            ? 'Dedicated Item 2FA Code'
            : usesGlobal2fa
            ? 'Authenticator or Recovery Code'
            : 'Master Password'}
        </Label>
        <Input
          id="stepup-2fa-input"
          type={usesTotp ? 'text' : 'password'}
          inputMode={usesItem2fa ? 'numeric' : undefined}
          autoComplete={usesTotp ? 'one-time-code' : 'current-password'}
          placeholder={
            usesItem2fa
              ? '123456'
              : usesGlobal2fa
              ? '123456 or ABCD-EFGH'
              : 'Enter Master Password'
          }
          value={code}
          onChange={(e) => setCode(e.target.value)}
          className={
            usesItem2fa
              ? 'text-center font-mono text-lg tracking-[0.35em]'
              : usesGlobal2fa
              ? 'text-center font-mono text-lg tracking-[0.2em]'
              : 'font-mono'
          }
          autoFocus
          required
        />
      </div>

      {!usesTotp && (
        <div className="flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-800/60 dark:bg-amber-950/40 dark:text-amber-200">
          <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" />
          <span>
            Global Vault 2FA is not enabled yet.{' '}
            <Link href="/security" className="font-medium underline">
              Enable 2FA in Security Settings
            </Link>{' '}
            to require an authenticator code before revealing any secret.
          </span>
        </div>
      )}

      {error && (
        <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
          {error}
        </div>
      )}

      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] text-muted-foreground">
          Grants 60s access to {copy.verb} this item
        </span>
        <div className="flex items-center gap-2">
          {onCancel && (
            <Button type="button" variant="outline" onClick={onCancel}>
              Cancel
            </Button>
          )}
          <Button type="submit" disabled={busy}>
            {usesTotp ? <Lock className="h-4 w-4" /> : <Unlock className="h-4 w-4" />}
            <span>{busy ? 'Verifying...' : copy.button}</span>
          </Button>
        </div>
      </div>
    </form>
  );
}

export function StepUp2faDialog({
  item,
  action,
  onClose,
  onSuccess,
}: {
  item: DecryptedVaultItem | null;
  action: SensitiveActionType;
  onClose: () => void;
  onSuccess: (verifiedItem: DecryptedVaultItem) => void | Promise<void>;
}) {
  const { profile } = useVault();
  const usesItem2fa = Boolean(item?.itemTotpEnabled);
  const usesGlobal2fa = !usesItem2fa && Boolean(profile?.totpEnabled);
  const copy = ACTION_LABELS[action];

  return (
    <Dialog
      open={item !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={`Verify 2FA to ${copy.verb} "${item?.secret.title ?? ''}"`}
      description={
        usesItem2fa
          ? `Enter the dedicated 6-digit authenticator code for ${item?.itemTotpLabel || 'this item'}.`
          : usesGlobal2fa
          ? 'Enter your 6-digit Google Authenticator code or a single-use recovery code to access this sensitive data.'
          : 'Re-enter your Master Password to access this sensitive data.'
      }
    >
      {item && (
        <StepUp2faForm
          item={item}
          action={action}
          onCancel={onClose}
          onSuccess={() => onSuccess(item)}
        />
      )}
    </Dialog>
  );
}
