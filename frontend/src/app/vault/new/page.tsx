'use client';

import * as React from 'react';
import { AppShell } from '@/components/AppShell';
import { PageShell, PageHeader } from '@/components/PageShell';
import { VaultItemForm } from '@/components/VaultItemForm';

export default function NewVaultItemPage() {
  return (
    <AppShell>
      <PageShell tier="form">
        <PageHeader
          title="New Vault Item"
          subtitle="Encrypt a login, card, or secure note client-side before saving."
          backHref="/vault"
          backLabel="Back to Vault"
        />
        <VaultItemForm mode="create" />
      </PageShell>
    </AppShell>
  );
}
