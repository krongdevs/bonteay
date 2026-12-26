'use client';

import * as React from 'react';
import { RefreshCw, ShieldCheck } from 'lucide-react';
import { AppShell } from '@/components/layout/AppShell';
import {
  PageShell,
  PageHeader,
  FilterBarCard,
  TableCard,
  PaginationBar,
} from '@/components/layout/PageShell';
import { Button } from '@/components/ui/button';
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
import type { AuditAction, AuditLogDto } from '@/lib/types';
import { formatDateTime } from '@/lib/utils';

const ACTION_FILTERS: Array<{ value: AuditAction | ''; label: string }> = [
  { value: '', label: 'All Actions' },
  { value: 'INIT_VAULT', label: 'Init Vault' },
  { value: 'CREATE_ITEM', label: 'Create Item' },
  { value: 'UPDATE_ITEM', label: 'Update Item' },
  { value: 'DELETE_ITEM', label: 'Delete Item' },
  { value: 'CREATE_SHARE', label: 'Create Share' },
  { value: 'CONSUME_SHARE', label: 'Consume Share' },
  { value: 'REVOKE_SHARE', label: 'Revoke Share' },
  { value: 'CREATE_FOLDER', label: 'Create Folder' },
  { value: 'SHARE_FOLDER', label: 'Share Folder' },
  { value: 'IMPORT_ITEMS', label: 'Import Items' },
  { value: 'SCAN_FILE', label: 'Scan File' },
  { value: 'UPLOAD_FILE', label: 'Upload File' },
  { value: 'DOWNLOAD_FILE', label: 'Download File' },
  { value: 'DELETE_FILE', label: 'Delete File' },
  { value: 'EXPIRE_FILE', label: 'Expire File' },
];

const PAGE_SIZE = 15;

function ActionBadge({ action }: { action: AuditAction }) {
  const variant =
    action === 'DELETE_ITEM' ||
    action === 'REVOKE_SHARE' ||
    action === 'DELETE_FOLDER' ||
    action === 'DELETE_FILE' ||
    action === 'EXPIRE_FILE'
      ? 'destructive'
      : action === 'CREATE_SHARE' || action === 'CONSUME_SHARE' || action === 'SHARE_FOLDER'
      ? 'warning'
      : action === 'INIT_VAULT' ||
        action === 'IMPORT_ITEMS' ||
        action === 'SCAN_FILE' ||
        action === 'UPLOAD_FILE'
      ? 'success'
      : 'default';
  return <Badge variant={variant}>{action}</Badge>;
}

export default function AuditLogsPage() {
  const { session, isAdmin } = useAuth();
  const { notify } = useToast();

  const [scope, setScope] = React.useState<'mine' | 'admin'>('mine');
  const [actionFilter, setActionFilter] = React.useState<AuditAction | ''>('');
  const [page, setPage] = React.useState(1);
  const [logs, setLogs] = React.useState<AuditLogDto[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(true);

  const fetchLogs = React.useCallback(async () => {
    if (!session?.accessToken) return;
    setLoading(true);
    try {
      const res =
        scope === 'admin' && isAdmin
          ? await api.getAdminAuditLogs(session.accessToken, { page: page - 1, size: PAGE_SIZE })
          : await api.getAuditLogs(session.accessToken, {
              page: page - 1,
              size: PAGE_SIZE,
              action: actionFilter,
            });
      setLogs(res.content);
      setTotal(res.totalElements);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to load audit logs', 'error');
    } finally {
      setLoading(false);
    }
  }, [session?.accessToken, scope, isAdmin, page, actionFilter, notify]);

  React.useEffect(() => {
    fetchLogs();
  }, [fetchLogs]);

  React.useEffect(() => {
    setPage(1);
  }, [actionFilter, scope]);

  return (
    <AppShell>
      <PageShell tier="workspace">
        <PageHeader
          title="Security & Audit Logs"
          subtitle="Immutable chronological history of vault operations. Plaintext secrets and keys are never recorded."
          actions={
            <>
              {isAdmin && (
                <div className="flex items-center gap-1 rounded-md border border-border bg-muted/40 p-1">
                  <Button
                    size="sm"
                    variant={scope === 'mine' ? 'default' : 'ghost'}
                    onClick={() => setScope('mine')}
                  >
                    My Activity
                  </Button>
                  <Button
                    size="sm"
                    variant={scope === 'admin' ? 'default' : 'ghost'}
                    onClick={() => setScope('admin')}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    All Users (Admin)
                  </Button>
                </div>
              )}
              <Button variant="outline" onClick={fetchLogs} disabled={loading}>
                <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
                <span>Refresh</span>
              </Button>
            </>
          }
        />

        {scope === 'mine' && (
          <FilterBarCard>
            <div className="flex flex-wrap items-center gap-1.5">
              {ACTION_FILTERS.map((f) => (
                <Button
                  key={f.value || 'all'}
                  size="sm"
                  variant={actionFilter === f.value ? 'default' : 'outline'}
                  onClick={() => setActionFilter(f.value)}
                >
                  {f.label}
                </Button>
              ))}
            </div>
          </FilterBarCard>
        )}

        <TableCard>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Timestamp</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>IP Address</TableHead>
                <TableHead>User Agent</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading ? (
                <TableRow>
                  <TableCell colSpan={4} className="py-8 text-center text-sm text-muted-foreground">
                    Loading audit logs...
                  </TableCell>
                </TableRow>
              ) : logs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={4} className="py-8 text-center text-sm text-muted-foreground">
                    No audit events recorded yet.
                  </TableCell>
                </TableRow>
              ) : (
                logs.map((entry) => (
                  <TableRow key={entry.id}>
                    <TableCell className="text-xs text-muted-foreground whitespace-nowrap">
                      {formatDateTime(entry.createdAt)}
                    </TableCell>
                    <TableCell>
                      <ActionBadge action={entry.action} />
                    </TableCell>
                    <TableCell className="font-mono text-xs text-foreground">
                      {entry.ipAddress || '—'}
                    </TableCell>
                    <TableCell className="max-w-md truncate text-xs text-muted-foreground">
                      {entry.userAgent || '—'}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            page={page}
            pageSize={PAGE_SIZE}
            total={total}
            onPageChange={setPage}
          />
        </TableCard>
      </PageShell>
    </AppShell>
  );
}
