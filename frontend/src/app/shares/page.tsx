'use client';

import * as React from 'react';
import Link from 'next/link';
import { Share2, Trash2, RefreshCw, ShieldAlert } from 'lucide-react';
import { AppShell } from '@/components/layout/AppShell';
import { PageShell, PageHeader, KpiGrid, KpiCard, TableCard } from '@/components/layout/PageShell';
import { Button, buttonClasses } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { useAuth } from '@/lib/auth';
import { api } from '@/lib/api';
import { useToast } from '@/components/ui/toast';
import type { ShareSummaryDto } from '@/lib/types';
import { formatDateTime, formatRelativeTime } from '@/lib/utils';

export default function ActiveSharesPage() {
  const { session } = useAuth();
  const { notify } = useToast();
  const [shares, setShares] = React.useState<ShareSummaryDto[]>([]);
  const [loading, setLoading] = React.useState(true);

  const loadShares = React.useCallback(async () => {
    if (!session?.accessToken) return;
    setLoading(true);
    try {
      const data = await api.listMyShares(session.accessToken);
      setShares(data);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to load shares', 'error');
    } finally {
      setLoading(false);
    }
  }, [session?.accessToken, notify]);

  React.useEffect(() => {
    loadShares();
  }, [loadShares]);

  const handleRevoke = async (id: string) => {
    if (!session?.accessToken) return;
    try {
      await api.revokeShare(session.accessToken, id);
      setShares((prev) => prev.filter((s) => s.id !== id));
      notify('Share link revoked and destroyed', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to revoke share link', 'error');
    }
  };

  const remainingTotal = shares.reduce(
    (sum, s) => sum + Math.max(0, s.maxViews - s.viewCount),
    0
  );

  return (
    <AppShell>
      <PageShell tier="workspace">
        <PageHeader
          title="Active One-Time Shares"
          subtitle="Monitor and revoke encrypted share links. Ephemeral decryption keys are never stored on the server."
          actions={
            <Button variant="outline" onClick={loadShares} disabled={loading}>
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </Button>
          }
        />

        <KpiGrid cols={3}>
          <KpiCard
            label="Active Share Links"
            value={shares.length}
            icon={<Share2 className="h-4 w-4 text-primary" />}
          />
          <KpiCard
            label="Remaining Views"
            value={remainingTotal}
            meta="Across all unexpired links"
          />
          <KpiCard
            label="Key Storage"
            value="URL #hash"
            meta="Server holds ciphertext only"
            valueClassName="text-emerald-600 dark:text-emerald-400"
          />
        </KpiGrid>

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-200 bg-amber-50/70 px-4 py-3 text-xs text-amber-900 dark:border-amber-800/60 dark:bg-amber-950/30 dark:text-amber-100">
          <div className="flex items-start gap-2.5">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
            <div>
              <strong>Enterprise Policy — Rotate Shared Passwords:</strong> Once a recipient opens
              a static shared password, treat that credential as exposed. Revoke unused links and
              rotate the password in your vault when their task ends or they leave the team. Prefer{' '}
              <strong>AngkorGate SSO / RBAC</strong> whenever available.
            </div>
          </div>
          <Link href="/vault" className={buttonClasses({ variant: 'outline', size: 'sm' })}>
            Go to Vault to Rotate
          </Link>
        </div>

        <TableCard>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Share ID</TableHead>
                <TableHead>Views</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-8 text-center text-sm text-muted-foreground">
                    Loading active share links...
                  </TableCell>
                </TableRow>
              ) : shares.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-8 text-center text-sm text-muted-foreground">
                    No active share links. Use the Share icon on any vault item to create one.
                  </TableCell>
                </TableRow>
              ) : (
                shares.map((s) => {
                  const remaining = Math.max(0, s.maxViews - s.viewCount);
                  return (
                    <TableRow key={s.id}>
                      <TableCell className="font-mono text-xs text-foreground">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span>{s.id}</span>
                          {s.storedFileId && (
                            <Badge variant="default">File Store</Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge variant={remaining === 1 ? 'warning' : 'success'}>
                            {s.viewCount} / {s.maxViews} used
                          </Badge>
                          {s.viewCount > 0 && (
                            <Badge variant="destructive">Rotate Recommended</Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        <div>{formatDateTime(s.expiresAt)}</div>
                        <div className="text-[11px]">{formatRelativeTime(s.expiresAt)}</div>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {formatDateTime(s.createdAt)}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => handleRevoke(s.id)}
                        >
                          <Trash2 className="h-3.5 w-3.5 text-destructive" />
                          <span>Revoke</span>
                        </Button>
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </TableCard>
      </PageShell>
    </AppShell>
  );
}
