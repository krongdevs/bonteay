'use client';

import * as React from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { ShieldCheck } from 'lucide-react';
import { AppShell } from '@/components/layout/AppShell';
import { PageShell, PageHeader } from '@/components/layout/PageShell';
import { VaultItemForm } from '@/components/vault/VaultItemForm';
import { StepUp2faForm } from '@/components/security/StepUp2faDialog';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { buttonClasses } from '@/components/ui/button';
import { useVault } from '@/lib/vault';

export default function EditVaultItemPage() {
  const params = useParams<{ id: string }>();
  const { items, profile, isItemUnlocked } = useVault();
  const item = items.find((it) => it.id === params.id);

  const requiresStepUp = Boolean(
    item && (item.isRestricted || item.itemTotpEnabled || profile?.totpEnabled) && !isItemUnlocked(item.id)
  );

  return (
    <AppShell>
      <PageShell tier="form">
        <PageHeader
          title={item ? `Edit: ${item.secret.title}` : 'Edit Vault Item'}
          subtitle="Saving always re-encrypts the payload with a fresh random 12-byte IV."
          backHref="/vault"
          backLabel="Back to Vault"
        />
        {!item ? (
          <Card>
            <CardContent className="flex flex-col items-center gap-3 py-10 text-center">
              <p className="text-sm text-muted-foreground">
                Vault item not found or vault has not finished loading.
              </p>
              <Link href="/vault" className={buttonClasses({ variant: 'outline' })}>
                Return to Vault
              </Link>
            </CardContent>
          </Card>
        ) : item.accessRole === 'READ' ? (
          <Card>
            <CardContent className="flex flex-col items-center gap-3 py-10 text-center">
              <p className="text-sm text-muted-foreground">
                You have read-only access to this shared folder item.
              </p>
              <Link href="/vault" className={buttonClasses({ variant: 'outline' })}>
                Return to Vault
              </Link>
            </CardContent>
          </Card>
        ) : requiresStepUp ? (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-primary" />
                <span>2FA Verification Required</span>
              </CardTitle>
              <CardDescription>
                Verify your {item.itemTotpEnabled ? 'dedicated item 2FA code' : 'Google Authenticator or recovery code'} before viewing or editing sensitive fields for{' '}
                <strong className="text-foreground">{item.secret.title}</strong>.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <StepUp2faForm
                  item={item}
                  action="edit"
                  onSuccess={() => {
                    // markItemUnlocked inside StepUp2faForm unlocks the form immediately
                  }}
                />
              </div>
            </CardContent>
          </Card>
        ) : (
          <VaultItemForm mode="edit" initialItem={item} />
        )}
      </PageShell>
    </AppShell>
  );
}
