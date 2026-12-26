'use client';

import * as React from 'react';
import { useSearchParams } from 'next/navigation';
import { AppShell } from '@/components/layout/AppShell';
import { PageShell, PageHeader } from '@/components/layout/PageShell';
import { VaultItemForm } from '@/components/vault/VaultItemForm';

function NewVaultItemInner() {
  const searchParams = useSearchParams();
  const folderId = searchParams.get('folderId');

  return (
    <AppShell>
      <PageShell tier="form">
        <PageHeader
          title="New Vault Item"
          subtitle="Encrypt a login, card, or secure note client-side before saving."
          backHref="/vault"
          backLabel="Back to Vault"
        />
        <VaultItemForm mode="create" defaultFolderId={folderId} />
      </PageShell>
    </AppShell>
  );
}

export default function NewVaultItemPage() {
  return (
    <React.Suspense fallback={null}>
      <NewVaultItemInner />
    </React.Suspense>
  );
}
