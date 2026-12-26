'use client';

import * as React from 'react';
import Link from 'next/link';
import {
  ShieldCheck,
  ShieldAlert,
  Lock,
  KeyRound,
  Download,
  Clock,
  EyeOff,
  ArrowRight,
} from 'lucide-react';
import { AppShell } from '@/components/layout/AppShell';
import { PageShell, PageHeader, KpiGrid, KpiCard } from '@/components/layout/PageShell';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button, buttonClasses } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input, Label } from '@/components/ui/input';
import { Dialog } from '@/components/ui/dialog';
import { useToast } from '@/components/ui/toast';
import { TotpSetupDialog } from '@/components/security/TotpSetupModal';
import { api } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useVault } from '@/lib/vault';
import type { TotpSetupDto } from '@/lib/types';

export default function SecuritySettingsPage() {
  const { session } = useAuth();
  const {
    profile,
    items,
    securityPrefs,
    updateSecurityPrefs,
    setVault2faToken,
    refreshProfile,
    exportEncryptedBackup,
  } = useVault();
  const { notify } = useToast();
  const token = session?.accessToken ?? null;

  const [setupModalOpen, setSetupModalOpen] = React.useState(false);
  const [setupData, setSetupData] = React.useState<TotpSetupDto | null>(null);
  const [recoveryCodes, setRecoveryCodes] = React.useState<string[] | null>(null);
  const [setupBusy, setSetupBusy] = React.useState(false);
  const [setupError, setSetupError] = React.useState<string | null>(null);

  const [disableOpen, setDisableOpen] = React.useState(false);
  const [disableCode, setDisableCode] = React.useState('');
  const [disabling, setDisabling] = React.useState(false);
  const [disableError, setDisableError] = React.useState<string | null>(null);

  const [exporting, setExporting] = React.useState(false);

  const restrictedItems = React.useMemo(
    () => items.filter((item) => item.isRestricted),
    [items]
  );
  const dedicated2faItems = React.useMemo(
    () => items.filter((item) => item.itemTotpEnabled),
    [items]
  );

  const handleStartGlobalSetup = async () => {
    if (!token) return;
    setSetupBusy(true);
    setSetupError(null);
    setRecoveryCodes(null);
    try {
      const setup = await api.setupGlobal2fa(token);
      setSetupData(setup);
      setSetupModalOpen(true);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to start 2FA setup', 'error');
    } finally {
      setSetupBusy(false);
    }
  };

  const handleVerifyGlobalEnable = async (code: string) => {
    if (!token) return;
    setSetupBusy(true);
    setSetupError(null);
    try {
      const res = await api.enableGlobal2fa(token, code);
      setVault2faToken(res.vault2faToken);
      setRecoveryCodes(res.recoveryCodes);
      await refreshProfile();
      notify('Global Vault 2FA enabled across all items', 'success');
    } catch (err) {
      setSetupError(err instanceof Error ? err.message : 'Invalid verification code');
    } finally {
      setSetupBusy(false);
    }
  };

  const handleDisableGlobal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token) return;
    setDisabling(true);
    setDisableError(null);
    try {
      await api.disableGlobal2fa(token, disableCode.trim());
      setVault2faToken(null);
      await refreshProfile();
      setDisableOpen(false);
      setDisableCode('');
      notify('Global Vault 2FA disabled', 'default');
    } catch (err) {
      setDisableError(err instanceof Error ? err.message : 'Invalid code');
    } finally {
      setDisabling(false);
    }
  };

  const handleExportBackup = async () => {
    setExporting(true);
    try {
      const json = await exportEncryptedBackup();
      const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `angkorvault-encrypted-backup-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      notify('Encrypted JSON backup downloaded (zero plaintext)', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to export backup', 'error');
    } finally {
      setExporting(false);
    }
  };

  return (
    <AppShell>
      <PageShell tier="workspace">
        <PageHeader
          title="Security & 2FA"
          subtitle="Dual-layer Zero-Knowledge protection: Global Vault 2FA protects every item, and Restricted items can add their own dedicated 2FA."
          icon={<ShieldCheck className="h-6 w-6" />}
          badges={
            profile?.totpEnabled ? (
              <Badge variant="success">Global 2FA Active</Badge>
            ) : (
              <Badge variant="warning">Global 2FA Off</Badge>
            )
          }
        />

        <KpiGrid cols={4}>
          <KpiCard
            label="Global Vault 2FA"
            value={profile?.totpEnabled ? 'ON' : 'OFF'}
            meta="Protects entire vault on unlock"
            valueClassName={
              profile?.totpEnabled
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'text-amber-600 dark:text-amber-400'
            }
            icon={<ShieldCheck className="h-4 w-4 text-primary" />}
          />
          <KpiCard
            label="Recovery Codes Left"
            value={profile?.totpEnabled ? profile.recoveryCodesRemaining : 0}
            meta="Single-use backup codes"
            icon={<KeyRound className="h-4 w-4 text-primary" />}
          />
          <KpiCard
            label="Restricted Items"
            value={restrictedItems.length}
            meta={`${dedicated2faItems.length} with dedicated item 2FA`}
            icon={<Lock className="h-4 w-4 text-amber-500" />}
          />
          <KpiCard
            label="Auto-Lock Timer"
            value={`${securityPrefs.autoLockMinutes}m`}
            meta={securityPrefs.hideOnTabBlur ? 'Tab-blur lock ON' : 'Tab-blur lock OFF'}
            icon={<Clock className="h-4 w-4 text-primary" />}
          />
        </KpiGrid>

        {/* Layer 1: Global Vault 2FA */}
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <CardTitle className="flex items-center gap-2">
                  <ShieldCheck className="h-5 w-5 text-primary" />
                  <span>Layer 1: Global Vault 2FA (Setup Once for All Items)</span>
                </CardTitle>
                <CardDescription className="mt-1">
                  Require a 6-digit RFC 6238 Authenticator code (or single-use recovery code) every time you unlock your vault. Enforced server-side with replay protection and brute-force lockout.
                </CardDescription>
              </div>
              {profile?.totpEnabled ? (
                <Badge variant="success">ENABLED</Badge>
              ) : (
                <Badge variant="outline">NOT CONFIGURED</Badge>
              )}
            </div>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-muted-foreground leading-relaxed max-w-2xl">
              {profile?.totpEnabled
                ? `Global 2FA is protecting all ${items.length} encrypted vault items. You have ${profile.recoveryCodesRemaining} single-use recovery code(s) remaining.`
                : 'Enable Global Vault 2FA using Google Authenticator, Authy, 1Password, or Apple Passwords. Your TOTP secret is encrypted at rest with AES-256-GCM.'}
            </p>
            {profile?.totpEnabled ? (
              <Button variant="outline" onClick={() => setDisableOpen(true)}>
                Disable Global 2FA
              </Button>
            ) : (
              <Button onClick={handleStartGlobalSetup} disabled={setupBusy}>
                <ShieldCheck className="h-4 w-4" />
                <span>{setupBusy ? 'Preparing...' : 'Enable Global 2FA'}</span>
              </Button>
            )}
          </CardContent>
        </Card>

        {/* Layer 2: Restricted Items & Per-Item Dedicated 2FA */}
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <CardTitle className="flex items-center gap-2">
                  <Lock className="h-5 w-5 text-amber-500" />
                  <span>Layer 2: Restricted Items &amp; Dedicated Per-Item 2FA</span>
                </CardTitle>
                <CardDescription className="mt-1">
                  Mark high-value items as <strong>Restricted</strong> in your vault. Each restricted item stays locked even after unlocking the vault — and you can attach its own separate 2FA authenticator secret.
                </CardDescription>
              </div>
              <Link href="/vault" className={buttonClasses({ variant: 'outline', size: 'sm' })}>
                <span>Manage in Vault</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </div>
          </CardHeader>
          <CardContent>
            {restrictedItems.length === 0 ? (
              <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-border py-8 text-center">
                <ShieldAlert className="h-7 w-7 text-muted-foreground/60" />
                <p className="text-sm font-medium text-foreground">No restricted items yet</p>
                <p className="max-w-md text-xs text-muted-foreground">
                  Open your Vault and click the shield icon on any sensitive login, card, or note to restrict it and optionally add a dedicated 2FA code.
                </p>
              </div>
            ) : (
              <div className="divide-y divide-border rounded-lg border border-border">
                {restrictedItems.map((item) => (
                  <div
                    key={item.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-foreground">{item.secret.title}</span>
                        <Badge variant="warning">Restricted</Badge>
                        {item.itemTotpEnabled ? (
                          <Badge variant="success">
                            Dedicated 2FA{item.itemTotpLabel ? `: ${item.itemTotpLabel}` : ''}
                          </Badge>
                        ) : (
                          <Badge variant="outline">Step-Up Protected</Badge>
                        )}
                      </div>
                      <p className="mt-0.5 text-xs text-muted-foreground">
                        {item.itemTotpEnabled
                          ? 'Requires its own separate 6-digit authenticator code (60s unlock window).'
                          : profile?.totpEnabled
                          ? 'Requires Global 2FA re-verification before reveal, copy, or edit.'
                          : 'Requires Master Password re-verification before reveal, copy, or edit.'}
                      </p>
                    </div>
                    <Link
                      href="/vault"
                      className={buttonClasses({ variant: 'ghost', size: 'sm' })}
                    >
                      Configure →
                    </Link>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Additional Hardening Controls */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <EyeOff className="h-5 w-5 text-primary" />
              <span>Extra Security Hardening</span>
            </CardTitle>
            <CardDescription>
              Protect against shoulder-surfing, idle unlocked terminals, and catastrophic data loss.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div className="space-y-2 rounded-lg border border-border bg-muted/20 p-4">
              <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                <Clock className="h-4 w-4 text-primary" />
                <span>Inactivity Auto-Lock</span>
              </div>
              <p className="text-xs text-muted-foreground">
                Purges AES-256-GCM Master Key &amp; 2FA tokens from memory when idle.
              </p>
              <div className="flex flex-wrap gap-1.5 pt-1">
                {[5, 10, 15, 30].map((mins) => (
                  <Button
                    key={mins}
                    type="button"
                    size="sm"
                    variant={securityPrefs.autoLockMinutes === mins ? 'default' : 'outline'}
                    onClick={() => {
                      updateSecurityPrefs({ autoLockMinutes: mins });
                      notify(`Auto-lock set to ${mins} minutes`, 'success');
                    }}
                  >
                    {mins}m
                  </Button>
                ))}
              </div>
            </div>

            <div className="space-y-2 rounded-lg border border-border bg-muted/20 p-4">
              <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                <EyeOff className="h-4 w-4 text-primary" />
                <span>Auto-Lock on Tab Switch</span>
              </div>
              <p className="text-xs text-muted-foreground">
                Re-locks restricted items and hides revealed secrets when you switch browser tabs.
              </p>
              <Button
                type="button"
                size="sm"
                variant={securityPrefs.hideOnTabBlur ? 'default' : 'outline'}
                onClick={() => {
                  const next = !securityPrefs.hideOnTabBlur;
                  updateSecurityPrefs({ hideOnTabBlur: next });
                  notify(
                    next ? 'Auto-hide on tab switch enabled' : 'Auto-hide on tab switch disabled',
                    'default'
                  );
                }}
              >
                {securityPrefs.hideOnTabBlur ? 'Enabled' : 'Disabled'}
              </Button>
            </div>

            <div className="space-y-2 rounded-lg border border-border bg-muted/20 p-4">
              <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                <Download className="h-4 w-4 text-primary" />
                <span>Encrypted Vault Backup</span>
              </div>
              <p className="text-xs text-muted-foreground">
                Export pure AES-256-GCM ciphertext JSON + KDF metadata (zero plaintext leaves your vault).
              </p>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={exporting}
                onClick={handleExportBackup}
              >
                <Download className="h-3.5 w-3.5" />
                <span>{exporting ? 'Exporting...' : 'Export Encrypted JSON'}</span>
              </Button>
            </div>
          </CardContent>
        </Card>

        <TotpSetupDialog
          open={setupModalOpen}
          onOpenChange={(open) => {
            setSetupModalOpen(open);
            if (!open) {
              setSetupData(null);
              setRecoveryCodes(null);
              setSetupError(null);
            }
          }}
          title="Enable Global Vault 2FA"
          description="Scan this QR code once to protect all items in your AngkorVault."
          setup={setupData}
          recoveryCodes={recoveryCodes}
          verifying={setupBusy}
          error={setupError}
          onVerify={handleVerifyGlobalEnable}
          onDone={() => {
            setSetupModalOpen(false);
            setSetupData(null);
            setRecoveryCodes(null);
          }}
        />

        <Dialog
          open={disableOpen}
          onOpenChange={(open) => {
            setDisableOpen(open);
            if (!open) {
              setDisableCode('');
              setDisableError(null);
            }
          }}
          title="Disable Global Vault 2FA"
          description="Verify your current 6-digit authenticator code (or recovery code) to turn off Global 2FA."
        >
          <form onSubmit={handleDisableGlobal} className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="disable-2fa-code">Authenticator or Recovery Code</Label>
              <Input
                id="disable-2fa-code"
                value={disableCode}
                onChange={(e) => setDisableCode(e.target.value)}
                placeholder="123456 or ABCD-EFGH"
                className="font-mono"
                required
              />
            </div>
            {disableError && (
              <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
                {disableError}
              </div>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setDisableOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="destructive" disabled={disabling}>
                {disabling ? 'Disabling...' : 'Disable 2FA'}
              </Button>
            </div>
          </form>
        </Dialog>
      </PageShell>
    </AppShell>
  );
}
