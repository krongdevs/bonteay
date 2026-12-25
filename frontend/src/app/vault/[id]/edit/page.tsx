'use client';

import * as React from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { AppShell } from '@/components/AppShell';
import { PageShell, PageHeader } from '@/components/PageShell';
import { VaultItemForm } from '@/components/VaultItemForm';
import { Card, CardContent } from '@/components/ui/card';
import { buttonClasses } from '@/components/ui/button';
import { useVault } from '@/lib/vault';

export default function EditVaultItemPage() {
  const params = useParams<{ id: string }>();
  const { items } = useVault();
  const item = items.find((it) => it.id === params.id);

  return (
    <AppShell>
      <PageShell tier="form">
        <PageHeader
          title={item ? `Edit: ${item.secret.title}` : 'Edit Vault Item'}
          subtitle="Saving always re-encrypts the payload with a fresh random 12-byte IV."
          backHref="/vault"
          backLabel="Back to Vault"
        />
        {item ? (
          <VaultItemForm mode="edit" initialItem={item} />
        ) : (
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
        )}
      </PageShell>
    </AppShell>
  );
}
