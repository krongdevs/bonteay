'use client';

import * as React from 'react';
import Link from 'next/link';
import {
  Plus,
  Search,
  Eye,
  EyeOff,
  Copy,
  Edit3,
  Trash2,
  Share2,
  KeyRound,
  CreditCard,
  FileText,
  ShieldAlert,
  ShieldCheck,
  Repeat,
  ExternalLink,
  RefreshCw,
  Check,
} from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import {
  PageShell,
  PageHeader,
  KpiGrid,
  KpiCard,
  FilterBarCard,
  TableCard,
  PaginationBar,
} from '@/components/PageShell';
import { Button, buttonClasses } from '@/components/ui/button';
import { Input, Label } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Dialog } from '@/components/ui/dialog';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { useToast } from '@/components/ui/toast';
import { useVault } from '@/lib/vault';
import { computeVaultHealth } from '@/lib/crypto';
import {
  CLIPBOARD_CLEAR_MS,
  SECRET_REMASK_MS,
  copySecretWithAutoClear,
  sanitizeExternalUrl,
} from '@/lib/security';
import type { DecryptedVaultItem, VaultCategory } from '@/lib/types';
import { formatDateTime } from '@/lib/utils';

type HealthFilter = 'all' | 'weak' | 'reused';
const PAGE_SIZE = 10;

function CategoryBadge({ category }: { category: VaultCategory }) {
  if (category === 'card') {
    return (
      <Badge variant="secondary">
        <CreditCard className="h-3 w-3" />
        Card
      </Badge>
    );
  }
  if (category === 'note') {
    return (
      <Badge variant="outline">
        <FileText className="h-3 w-3" />
        Note
      </Badge>
    );
  }
  return (
    <Badge variant="default">
      <KeyRound className="h-3 w-3" />
      Login
    </Badge>
  );
}

export default function VaultDashboardPage() {
  const { items, loadingItems, refreshItems, deleteItem, createShareLink } = useVault();
  const { notify } = useToast();

  const [query, setQuery] = React.useState('');
  const [categoryFilter, setCategoryFilter] = React.useState<VaultCategory | 'all'>('all');
  const [healthFilter, setHealthFilter] = React.useState<HealthFilter>('all');
  const [page, setPage] = React.useState(1);
  const [revealedIds, setRevealedIds] = React.useState<Set<string>>(new Set());

  // Delete confirmation dialog state
  const [deleteTarget, setDeleteTarget] = React.useState<DecryptedVaultItem | null>(null);
  const [deleting, setDeleting] = React.useState(false);

  // Quick One-Time Share dialog state
  const [shareTarget, setShareTarget] = React.useState<DecryptedVaultItem | null>(null);
  const [shareHours, setShareHours] = React.useState(24);
  const [shareMaxViews, setShareMaxViews] = React.useState(1);
  const [creatingShare, setCreatingShare] = React.useState(false);
  const [generatedShareUrl, setGeneratedShareUrl] = React.useState<string | null>(null);
  const [copiedShare, setCopiedShare] = React.useState(false);

  const health = React.useMemo(() => computeVaultHealth(items), [items]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (categoryFilter !== 'all' && item.category !== categoryFilter) return false;
      if (healthFilter === 'weak' && !health.weakIds.has(item.id)) return false;
      if (healthFilter === 'reused' && !health.reusedIds.has(item.id)) return false;
      if (!q) return true;
      return (
        item.secret.title.toLowerCase().includes(q) ||
        item.secret.username.toLowerCase().includes(q) ||
        item.secret.url.toLowerCase().includes(q) ||
        item.secret.notes.toLowerCase().includes(q)
      );
    });
  }, [items, query, categoryFilter, healthFilter, health]);

  React.useEffect(() => {
    setPage(1);
  }, [query, categoryFilter, healthFilter]);

  const pageItems = React.useMemo(() => {
    const start = (page - 1) * PAGE_SIZE;
    return filtered.slice(start, start + PAGE_SIZE);
  }, [filtered, page]);

  const revealTimersRef = React.useRef<Map<string, number>>(new Map());

  React.useEffect(() => {
    const timers = revealTimersRef.current;
    return () => {
      timers.forEach((timerId) => window.clearTimeout(timerId));
      timers.clear();
    };
  }, []);

  const toggleReveal = (id: string) => {
    setRevealedIds((prev) => {
      const next = new Set(prev);
      const existingTimer = revealTimersRef.current.get(id);
      if (existingTimer !== undefined) {
        window.clearTimeout(existingTimer);
        revealTimersRef.current.delete(id);
      }

      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
        // Auto-re-mask revealed secrets so passwords don't remain exposed on screen
        const timerId = window.setTimeout(() => {
          setRevealedIds((curr) => {
            if (!curr.has(id)) return curr;
            const updated = new Set(curr);
            updated.delete(id);
            return updated;
          });
          revealTimersRef.current.delete(id);
        }, SECRET_REMASK_MS);
        revealTimersRef.current.set(id, timerId);
      }
      return next;
    });
  };

  const handleCopy = async (value: string, label: string, sensitive = false) => {
    if (!value) return;
    if (sensitive) {
      await copySecretWithAutoClear(value, CLIPBOARD_CLEAR_MS, () => {
        notify(`${label} cleared from clipboard`, 'default');
      });
      notify(`${label} copied (auto-clears in 30s)`, 'success');
    } else {
      await navigator.clipboard.writeText(value);
      notify(`${label} copied to clipboard`, 'success');
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await deleteItem(deleteTarget.id);
      notify('Item permanently deleted', 'success');
      setDeleteTarget(null);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to delete item', 'error');
    } finally {
      setDeleting(false);
    }
  };

  const openShareDialog = (item: DecryptedVaultItem) => {
    setShareTarget(item);
    setShareHours(24);
    setShareMaxViews(1);
    setGeneratedShareUrl(null);
    setCopiedShare(false);
  };

  const handleCreateShare = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!shareTarget) return;
    setCreatingShare(true);
    try {
      const res = await createShareLink(shareTarget.secret, shareHours, shareMaxViews);
      setGeneratedShareUrl(res.url);
      notify('Encrypted one-time share link created', 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to create share link', 'error');
    } finally {
      setCreatingShare(false);
    }
  };

  const copyShareUrl = async () => {
    if (!generatedShareUrl) return;
    await navigator.clipboard.writeText(generatedShareUrl);
    setCopiedShare(true);
    notify('Share URL copied — #key fragment never hits server', 'success');
    window.setTimeout(() => setCopiedShare(false), 2000);
  };

  return (
    <AppShell>
      <PageShell tier="workspace">
        <PageHeader
          title="Encrypted Vault"
          subtitle="All records are decrypted locally in browser memory. Search and health checks never touch the server."
          actions={
            <>
              <Button
                variant="outline"
                onClick={() => refreshItems().catch((err) => notify(err.message, 'error'))}
                disabled={loadingItems}
              >
                <RefreshCw className={`h-4 w-4 ${loadingItems ? 'animate-spin' : ''}`} />
                <span>Refresh</span>
              </Button>
              <Link href="/vault/new" className={buttonClasses()}>
                <Plus className="h-4 w-4" />
                <span>New Item</span>
              </Link>
            </>
          }
        />

        <KpiGrid cols={4}>
          <KpiCard
            label="Total Vault Items"
            value={health.total}
            meta={`${health.withPasswordCount} with password/secret`}
            icon={<KeyRound className="h-4 w-4 text-primary" />}
            onClick={() => {
              setCategoryFilter('all');
              setHealthFilter('all');
            }}
          />
          <KpiCard
            label="Strong Secrets"
            value={health.strongCount}
            meta="High entropy client-side score"
            valueClassName="text-emerald-600 dark:text-emerald-400"
            icon={<ShieldCheck className="h-4 w-4 text-emerald-500" />}
            onClick={() => setHealthFilter('all')}
          />
          <KpiCard
            label="Weak Passwords"
            value={health.weakIds.size}
            meta="Click to filter weak items"
            valueClassName={
              health.weakIds.size > 0 ? 'text-rose-600 dark:text-rose-400' : undefined
            }
            icon={<ShieldAlert className="h-4 w-4 text-rose-500" />}
            onClick={() => setHealthFilter(healthFilter === 'weak' ? 'all' : 'weak')}
          />
          <KpiCard
            label="Reused Passwords"
            value={health.reusedIds.size}
            meta="Click to filter duplicates"
            valueClassName={
              health.reusedIds.size > 0 ? 'text-amber-600 dark:text-amber-400' : undefined
            }
            icon={<Repeat className="h-4 w-4 text-amber-500" />}
            onClick={() => setHealthFilter(healthFilter === 'reused' ? 'all' : 'reused')}
          />
        </KpiGrid>

        <FilterBarCard>
          <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search decrypted titles, usernames, URLs, or notes..."
                className="pl-9"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {(['all', 'login', 'card', 'note'] as const).map((cat) => (
                <Button
                  key={cat}
                  size="sm"
                  variant={categoryFilter === cat ? 'default' : 'outline'}
                  onClick={() => setCategoryFilter(cat)}
                >
                  {cat === 'all' ? 'All' : cat.charAt(0).toUpperCase() + cat.slice(1)}
                </Button>
              ))}
              {healthFilter !== 'all' && (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => setHealthFilter('all')}
                >
                  Clear filter: {healthFilter}
                </Button>
              )}
            </div>
          </div>
        </FilterBarCard>

        <TableCard>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Title</TableHead>
                <TableHead>Category</TableHead>
                <TableHead>Username</TableHead>
                <TableHead>Secret</TableHead>
                <TableHead>Updated</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loadingItems ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-8 text-center text-sm text-muted-foreground">
                    Decrypting vault items locally...
                  </TableCell>
                </TableRow>
              ) : pageItems.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-8 text-center text-sm text-muted-foreground">
                    {items.length === 0
                      ? 'Your vault is empty. Click "New Item" to encrypt your first secret.'
                      : 'No vault items match your current search or filters.'}
                  </TableCell>
                </TableRow>
              ) : (
                pageItems.map((item) => {
                  const revealed = revealedIds.has(item.id);
                  const isWeak = health.weakIds.has(item.id);
                  const isReused = health.reusedIds.has(item.id);

                  return (
                    <TableRow key={item.id}>
                      <TableCell>
                        <div className="flex flex-col gap-0.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-medium text-foreground">
                              {item.secret.title}
                            </span>
                            {isWeak && <Badge variant="destructive">Weak</Badge>}
                            {isReused && <Badge variant="warning">Reused</Badge>}
                            {item.decryptionError && (
                              <Badge variant="destructive">Decrypt Error</Badge>
                            )}
                          </div>
                          {(() => {
                            const safeUrl = sanitizeExternalUrl(item.secret.url);
                            if (!safeUrl) return null;
                            return (
                              <a
                                href={safeUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-primary"
                              >
                                <span className="truncate">{safeUrl}</span>
                                <ExternalLink className="h-3 w-3 shrink-0" />
                              </a>
                            );
                          })()}
                        </div>
                      </TableCell>
                      <TableCell>
                        <CategoryBadge category={item.category} />
                      </TableCell>
                      <TableCell>
                        {item.secret.username ? (
                          <div className="flex items-center gap-1.5">
                            <span className="text-sm text-foreground">{item.secret.username}</span>
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-7 w-7"
                              onClick={() => handleCopy(item.secret.username, 'Username')}
                              title="Copy username"
                            >
                              <Copy className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell>
                        {item.secret.password ? (
                          <div className="flex items-center gap-1.5">
                            <code className="rounded bg-muted px-2 py-0.5 font-mono text-xs text-foreground">
                              {revealed ? item.secret.password : '••••••••••••'}
                            </code>
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-7 w-7"
                              onClick={() => toggleReveal(item.id)}
                              title={revealed ? 'Hide secret' : 'Show secret'}
                            >
                              {revealed ? (
                                <EyeOff className="h-3.5 w-3.5" />
                              ) : (
                                <Eye className="h-3.5 w-3.5" />
                              )}
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-7 w-7"
                              onClick={() => handleCopy(item.secret.password, 'Password', true)}
                              title="Copy secret (auto-clears in 30s)"
                            >
                              <Copy className="h-3.5 w-3.5" />
                            </Button>
                          </div>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground whitespace-nowrap">
                        {formatDateTime(item.updatedAt)}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center justify-end gap-1">
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-8 w-8"
                            onClick={() => openShareDialog(item)}
                            title="Create one-time share link"
                            disabled={item.decryptionError}
                          >
                            <Share2 className="h-4 w-4" />
                          </Button>
                          <Link
                            href={`/vault/${item.id}/edit`}
                            className={buttonClasses({
                              variant: 'ghost',
                              size: 'icon',
                              className: 'h-8 w-8',
                            })}
                            title="Edit item"
                          >
                            <Edit3 className="h-4 w-4" />
                          </Link>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-8 w-8 text-destructive hover:bg-destructive/10 hover:text-destructive"
                            onClick={() => setDeleteTarget(item)}
                            title="Delete item"
                          >
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
          <PaginationBar
            page={page}
            pageSize={PAGE_SIZE}
            total={filtered.length}
            onPageChange={setPage}
          />
        </TableCard>

        {/* Delete confirmation dialog */}
        <Dialog
          open={deleteTarget !== null}
          onOpenChange={(open) => {
            if (!open) setDeleteTarget(null);
          }}
          title="Delete Vault Item"
          description="This permanently removes the encrypted ciphertext from the server and cannot be undone."
        >
          <div className="space-y-4">
            <p className="text-sm text-foreground">
              Are you sure you want to delete{' '}
              <strong>{deleteTarget?.secret.title}</strong>?
            </p>
            <div className="flex justify-end gap-2">
              <Button variant="outline" onClick={() => setDeleteTarget(null)}>
                Cancel
              </Button>
              <Button variant="destructive" onClick={confirmDelete} disabled={deleting}>
                {deleting ? 'Deleting...' : 'Delete Permanently'}
              </Button>
            </div>
          </div>
        </Dialog>

        {/* One-time secure share dialog */}
        <Dialog
          open={shareTarget !== null}
          onOpenChange={(open) => {
            if (!open) setShareTarget(null);
          }}
          title="Create One-Time Secure Share"
          description="Encrypts a copy with a fresh ephemeral AES-256-GCM key placed solely inside the URL #fragment."
        >
          {generatedShareUrl ? (
            <div className="space-y-4">
              <div className="rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900 dark:border-emerald-800/70 dark:bg-emerald-950/40 dark:text-emerald-100">
                Link created! The decryption key after <code>#</code> never leaves your browser
                and is not stored by AngkorVault.
              </div>
              <div className="flex items-center gap-2 rounded-md border border-border bg-muted/40 p-2.5">
                <code className="flex-1 break-all font-mono text-xs text-foreground">
                  {generatedShareUrl}
                </code>
                <Button variant="outline" size="sm" onClick={copyShareUrl}>
                  {copiedShare ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-500" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      Copy
                    </>
                  )}
                </Button>
              </div>
              <div className="flex justify-end gap-2">
                <Link href="/shares" className={buttonClasses({ variant: 'outline' })}>
                  Manage Shares
                </Link>
                <Button onClick={() => setShareTarget(null)}>Done</Button>
              </div>
            </div>
          ) : (
            <form onSubmit={handleCreateShare} className="space-y-4">
              <div className="rounded-md border border-border bg-muted/40 px-3 py-2 text-sm">
                Sharing: <strong>{shareTarget?.secret.title}</strong>
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <Label htmlFor="share-expiry">Expiration</Label>
                  <select
                    id="share-expiry"
                    value={shareHours}
                    onChange={(e) => setShareHours(Number(e.target.value))}
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1.5 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <option value={1}>1 hour</option>
                    <option value={24}>24 hours</option>
                    <option value={168}>7 days</option>
                  </select>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="share-max-views">Max Views</Label>
                  <Input
                    id="share-max-views"
                    type="number"
                    min={1}
                    max={100}
                    value={shareMaxViews}
                    onChange={(e) => setShareMaxViews(Number(e.target.value))}
                    required
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => setShareTarget(null)}
                >
                  Cancel
                </Button>
                <Button type="submit" disabled={creatingShare}>
                  <Share2 className="h-4 w-4" />
                  <span>{creatingShare ? 'Encrypting...' : 'Generate Share Link'}</span>
                </Button>
              </div>
            </form>
          )}
        </Dialog>
      </PageShell>
    </AppShell>
  );
}
