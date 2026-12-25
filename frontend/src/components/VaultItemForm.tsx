'use client';

import * as React from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { Eye, EyeOff, KeyRound, CreditCard, FileText, ShieldCheck, Save, Lock } from 'lucide-react';
import { useVault } from '@/lib/vault';
import type { DecryptedVaultItem, VaultCategory } from '@/lib/types';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input, Label, Textarea } from '@/components/ui/input';
import { Button, buttonClasses } from '@/components/ui/button';
import { useToast } from '@/components/ui/toast';
import {
  PasswordGeneratorPanel,
  PasswordStrengthMeter,
} from '@/components/PasswordGeneratorPanel';
import { cn } from '@/lib/utils';
import { sanitizeExternalUrl } from '@/lib/security';

const CATEGORIES: Array<{ value: VaultCategory; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { value: 'login', label: 'Login', icon: KeyRound },
  { value: 'card', label: 'Card', icon: CreditCard },
  { value: 'note', label: 'Secure Note', icon: FileText },
];

export function VaultItemForm({
  mode,
  initialItem,
  defaultFolderId = null,
}: {
  mode: 'create' | 'edit';
  initialItem?: DecryptedVaultItem;
  defaultFolderId?: string | null;
}) {
  const router = useRouter();
  const { folders, createItem, updateItem } = useVault();
  const { notify } = useToast();

  const [category, setCategory] = React.useState<VaultCategory>(initialItem?.category ?? 'login');
  const [folderId, setFolderId] = React.useState<string>(
    initialItem?.folderId ?? defaultFolderId ?? ''
  );
  const [title, setTitle] = React.useState(initialItem?.secret.title ?? '');
  const [url, setUrl] = React.useState(initialItem?.secret.url ?? '');
  const [username, setUsername] = React.useState(initialItem?.secret.username ?? '');
  const [password, setPassword] = React.useState(initialItem?.secret.password ?? '');
  const [notes, setNotes] = React.useState(initialItem?.secret.notes ?? '');
  const [isRestricted, setIsRestricted] = React.useState(initialItem?.isRestricted ?? false);
  const [showPassword, setShowPassword] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!title.trim()) {
      setError('Title is required.');
      return;
    }
    const trimmedUrl = url.trim();
    if (trimmedUrl && !sanitizeExternalUrl(trimmedUrl)) {
      setError('Website URL must start with http:// or https://.');
      return;
    }

    setSubmitting(true);
    try {
      const secret = {
        title: title.trim(),
        url: url.trim(),
        username: username.trim(),
        password,
        notes,
      };
      if (mode === 'create') {
        await createItem(category, secret, isRestricted, folderId || null);
        notify('Encrypted item saved to vault', 'success');
      } else if (initialItem) {
        await updateItem(
          initialItem.id,
          category,
          secret,
          initialItem.itemTotpEnabled ? true : isRestricted,
          folderId || null
        );
        notify('Item re-encrypted with a fresh IV and saved', 'success');
      }
      router.push('/vault');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save encrypted item.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="grid grid-cols-1 gap-5 xl:grid-cols-3">
      <div className="space-y-5 xl:col-span-2">
        <Card>
          <CardHeader>
            <CardTitle>Item Details</CardTitle>
            <CardDescription>
              All fields below are encrypted locally with AES-256-GCM before leaving your browser.
              Only the category metadata is sent in plaintext.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label>Category</Label>
              <div className="grid grid-cols-3 gap-2">
                {CATEGORIES.map(({ value, label, icon: Icon }) => (
                  <button
                    key={value}
                    type="button"
                    onClick={() => setCategory(value)}
                    className={cn(
                      'flex cursor-pointer items-center justify-center gap-2 rounded-md border px-3 py-2 text-sm font-medium transition-colors',
                      category === value
                        ? 'border-primary bg-primary/12 text-primary'
                        : 'border-border bg-background text-muted-foreground hover:bg-muted/50 hover:text-foreground'
                    )}
                  >
                    <Icon className="h-4 w-4" />
                    <span>{label}</span>
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-1.5 sm:col-span-2">
                <Label htmlFor="item-title">Title *</Label>
                <Input
                  id="item-title"
                  placeholder="e.g., GitHub Production, AWS Console, Corporate Visa"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  required
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="item-username">Username / Email / Cardholder</Label>
                <Input
                  id="item-username"
                  placeholder="name@company.com"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoComplete="off"
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="item-url">Website URL</Label>
                <Input
                  id="item-url"
                  type="url"
                  placeholder="https://example.com"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  autoComplete="off"
                />
              </div>

              <div className="space-y-1.5 sm:col-span-2">
                <Label htmlFor="item-password">
                  {category === 'card' ? 'Card Number / Secret' : 'Password / Secret'}
                </Label>
                <div className="relative">
                  <Input
                    id="item-password"
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter or generate a strong secret"
                    className="pr-10 font-mono"
                    autoComplete="new-password"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Hide secret' : 'Show secret'}
                    className="absolute top-1/2 right-2.5 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
                <PasswordStrengthMeter password={password} />
              </div>

              <div className="space-y-1.5 sm:col-span-2">
                <Label htmlFor="item-folder">Folder (Optional)</Label>
                <select
                  id="item-folder"
                  value={folderId}
                  onChange={(e) => setFolderId(e.target.value)}
                  className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1.5 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <option value="">No folder (Root / Unfiled)</option>
                  {folders.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.isShared ? 'Shared: ' : ''}
                      {f.name}
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-1.5 sm:col-span-2">
                <Label htmlFor="item-notes">Notes (Encrypted)</Label>
                <Textarea
                  id="item-notes"
                  placeholder="Recovery codes, CVV, security questions, or internal instructions..."
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                />
              </div>

              <div className="sm:col-span-2">
                <label className="flex cursor-pointer items-start gap-3 rounded-md border border-border bg-muted/25 p-3">
                  <input
                    type="checkbox"
                    checked={initialItem?.itemTotpEnabled ? true : isRestricted}
                    disabled={Boolean(initialItem?.itemTotpEnabled)}
                    onChange={(e) => setIsRestricted(e.target.checked)}
                    className="mt-0.5 h-4 w-4 accent-primary"
                  />
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-1.5 text-sm font-medium text-foreground">
                      <Lock className="h-3.5 w-3.5 text-amber-500" />
                      <span>Restrict this item (Require step-up verification)</span>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {initialItem?.itemTotpEnabled
                        ? 'Dedicated per-item 2FA is active. Remove it from the Vault shield menu to unrestrict.'
                        : 'Keeps secret locked even when vault is open. After saving, you can also attach a dedicated per-item 2FA authenticator.'}
                    </p>
                  </div>
                </label>
              </div>
            </div>

            {error && (
              <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
                {error}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
              <Link href="/vault" className={buttonClasses({ variant: 'outline' })}>
                Cancel
              </Link>
              <Button type="submit" disabled={submitting}>
                <Save className="h-4 w-4" />
                <span>
                  {submitting
                    ? 'Encrypting...'
                    : mode === 'create'
                    ? 'Encrypt & Save'
                    : 'Re-Encrypt & Save'}
                </span>
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="space-y-5">
        <Card>
          <CardHeader>
            <CardTitle>Password Generator</CardTitle>
            <CardDescription>
              Uses native CSPRNG (<code>crypto.getRandomValues</code>) with zero modulo bias.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <PasswordGeneratorPanel
              onApply={(val) => {
                setPassword(val);
                setShowPassword(true);
              }}
            />
          </CardContent>
        </Card>

        <Card>
          <CardContent className="pt-5">
            <div className="flex items-start gap-2.5 text-xs text-muted-foreground">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-primary" />
              <p className="leading-relaxed">
                Every create or update generates a brand-new random{' '}
                <strong className="text-foreground">12-byte IV</strong> for AES-256-GCM. The server
                only receives opaque Base64 ciphertext.
              </p>
            </div>
          </CardContent>
        </Card>
      </div>
    </form>
  );
}
