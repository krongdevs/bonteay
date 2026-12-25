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
  Shield,
  Lock,
  Unlock,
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
import { TotpSetupDialog } from '@/components/TotpSetupModal';
import { api } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useVault } from '@/lib/vault';
import { computeVaultHealth } from '@/lib/crypto';
import {
  CLIPBOARD_CLEAR_MS,
  SECRET_REMASK_MS,
  copySecretWithAutoClear,
  sanitizeExternalUrl,
} from '@/lib/security';
import type { DecryptedVaultItem, TotpSetupDto, VaultCategory } from '@/lib/types';
import { formatDateTime } from '@/lib/utils';

type HealthFilter = 'all' | 'weak' | 'reused' | 'restricted';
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
  const { session } = useAuth();
  const token = session?.accessToken ?? null;
  const {
    profile,
    vault2faToken,
    items,
    loadingItems,
    securityPrefs,
    isItemUnlocked,
    markItemUnlocked,
    patchItemFlags,
    verifyMasterPassword,
    refreshItems,
    deleteItem,
    createShareLink,
  } = useVault();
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

  // Restricted Item Unlock dialog
  const [unlockTarget, setUnlockTarget] = React.useState<DecryptedVaultItem | null>(null);
  const [unlockSecretInput, setUnlockSecretInput] = React.useState('');
  const [unlockBusy, setUnlockBusy] = React.useState(false);
  const [unlockError, setUnlockError] = React.useState<string | null>(null);

  // Per-Item Restriction & Dedicated 2FA Management dialog
  const [securityTarget, setSecurityTarget] = React.useState<DecryptedVaultItem | null>(null);
  const [itemLabelInput, setItemLabelInput] = React.useState('');
  const [securityBusy, setSecurityBusy] = React.useState(false);
  const [securityError, setSecurityError] = React.useState<string | null>(null);
  const [disableItemCode, setDisableItemCode] = React.useState('');

  // Per-Item TOTP Setup QR modal
  const [itemSetupOpen, setItemSetupOpen] = React.useState(false);
  const [itemSetupData, setItemSetupData] = React.useState<TotpSetupDto | null>(null);
  const [itemSetupBusy, setItemSetupBusy] = React.useState(false);
  const [itemSetupError, setItemSetupError] = React.useState<string | null>(null);

  const health = React.useMemo(() => computeVaultHealth(items), [items]);
  const restrictedCount = React.useMemo(
    () => items.filter((item) => item.isRestricted).length,
    [items]
  );

  // Auto-hide revealed secrets whenever switching browser tabs
  React.useEffect(() => {
    if (!securityPrefs.hideOnTabBlur) return;
    const handleVisibility = () => {
      if (document.visibilityState === 'hidden') {
        setRevealedIds(new Set());
      }
    };
    document.addEventListener('visibilitychange', handleVisibility);
    return () => document.removeEventListener('visibilitychange', handleVisibility);
  }, [securityPrefs.hideOnTabBlur]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (categoryFilter !== 'all' && item.category !== categoryFilter) return false;
      if (healthFilter === 'weak' && !health.weakIds.has(item.id)) return false;
      if (healthFilter === 'reused' && !health.reusedIds.has(item.id)) return false;
      if (healthFilter === 'restricted' && !item.isRestricted) return false;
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

  // --- Restricted Item Unlock ---
  const openUnlockDialog = (item: DecryptedVaultItem) => {
    setUnlockTarget(item);
    setUnlockSecretInput('');
    setUnlockError(null);
  };

  const handleUnlockRestrictedSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!unlockTarget || !token) return;
    setUnlockBusy(true);
    setUnlockError(null);
    try {
      if (unlockTarget.itemTotpEnabled) {
        const res = await api.verifyItem2fa(
          token,
          unlockTarget.id,
          unlockSecretInput.trim(),
          vault2faToken
        );
        markItemUnlocked(unlockTarget.id, res.expiresAt);
      } else if (profile?.totpEnabled) {
        await api.verifyGlobal2fa(token, unlockSecretInput.trim());
        markItemUnlocked(unlockTarget.id, new Date(Date.now() + 60_000).toISOString());
      } else {
        const ok = await verifyMasterPassword(unlockSecretInput);
        if (!ok) {
          throw new Error('Incorrect Master Password.');
        }
        markItemUnlocked(unlockTarget.id, new Date(Date.now() + 60_000).toISOString());
      }
      notify(`"${unlockTarget.secret.title}" unlocked for 60 seconds`, 'success');
      setUnlockTarget(null);
      setUnlockSecretInput('');
    } catch (err) {
      setUnlockError(err instanceof Error ? err.message : 'Verification failed.');
    } finally {
      setUnlockBusy(false);
    }
  };

  // --- Per-Item Restriction & Dedicated 2FA Controls ---
  const openSecurityDialog = (item: DecryptedVaultItem) => {
    setSecurityTarget(item);
    setItemLabelInput(item.itemTotpLabel || item.secret.title.slice(0, 48));
    setDisableItemCode('');
    setSecurityError(null);
  };

  const handleToggleRestriction = async (nextRestricted: boolean) => {
    if (!securityTarget || !token) return;
    setSecurityBusy(true);
    setSecurityError(null);
    try {
      const res = await api.updateItemRestriction(
        token,
        securityTarget.id,
        { restricted: nextRestricted, code: disableItemCode.trim() || undefined },
        vault2faToken
      );
      patchItemFlags(securityTarget.id, {
        isRestricted: res.isRestricted,
        itemTotpEnabled: res.itemTotpEnabled,
        itemTotpLabel: res.itemTotpLabel,
      });
      setSecurityTarget((prev) =>
        prev
          ? {
              ...prev,
              isRestricted: res.isRestricted,
              itemTotpEnabled: res.itemTotpEnabled,
              itemTotpLabel: res.itemTotpLabel,
            }
          : null
      );
      notify(
        nextRestricted
          ? 'Item marked as Restricted'
          : 'Restriction removed from item',
        'success'
      );
      setDisableItemCode('');
    } catch (err) {
      setSecurityError(err instanceof Error ? err.message : 'Failed to update restriction.');
    } finally {
      setSecurityBusy(false);
    }
  };

  const handleStartItem2faSetup = async () => {
    if (!securityTarget || !token) return;
    setItemSetupBusy(true);
    setItemSetupError(null);
    try {
      const setup = await api.setupItem2fa(
        token,
        securityTarget.id,
        itemLabelInput.trim() || securityTarget.secret.title,
        vault2faToken
      );
      setItemSetupData(setup);
      setItemSetupOpen(true);
    } catch (err) {
      setSecurityError(err instanceof Error ? err.message : 'Failed to start item 2FA setup.');
    } finally {
      setItemSetupBusy(false);
    }
  };

  const handleVerifyItem2faEnable = async (code: string) => {
    if (!securityTarget || !token) return;
    setItemSetupBusy(true);
    setItemSetupError(null);
    try {
      const res = await api.enableItem2fa(token, securityTarget.id, code, vault2faToken);
      patchItemFlags(securityTarget.id, {
        isRestricted: res.isRestricted,
        itemTotpEnabled: res.itemTotpEnabled,
        itemTotpLabel: res.itemTotpLabel,
      });
      markItemUnlocked(securityTarget.id, res.expiresAt);
      setSecurityTarget((prev) =>
        prev
          ? {
              ...prev,
              isRestricted: res.isRestricted,
              itemTotpEnabled: res.itemTotpEnabled,
              itemTotpLabel: res.itemTotpLabel,
            }
          : null
      );
      setItemSetupOpen(false);
      setItemSetupData(null);
      notify('Dedicated per-item 2FA enabled!', 'success');
    } catch (err) {
      setItemSetupError(err instanceof Error ? err.message : 'Invalid verification code.');
    } finally {
      setItemSetupBusy(false);
    }
  };

  const handleDisableItem2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!securityTarget || !token) return;
    setSecurityBusy(true);
    setSecurityError(null);
    try {
      const res = await api.disableItem2fa(
        token,
        securityTarget.id,
        disableItemCode.trim(),
        vault2faToken
      );
      patchItemFlags(securityTarget.id, {
        isRestricted: res.isRestricted,
        itemTotpEnabled: res.itemTotpEnabled,
        itemTotpLabel: res.itemTotpLabel,
      });
      setSecurityTarget((prev) =>
        prev
          ? {
              ...prev,
              isRestricted: res.isRestricted,
              itemTotpEnabled: res.itemTotpEnabled,
              itemTotpLabel: res.itemTotpLabel,
            }
          : null
      );
      setDisableItemCode('');
      notify('Dedicated per-item 2FA removed', 'default');
    } catch (err) {
      setSecurityError(err instanceof Error ? err.message : 'Invalid 6-digit code.');
    } finally {
      setSecurityBusy(false);
    }
  };

  return (
    <AppShell>
      <PageShell tier="workspace">
        <PageHeader
          title="Encrypted Vault"
          subtitle="All records are decrypted locally in browser memory. Search and health checks never touch the server."
          badges={
            profile?.totpEnabled ? (
              <Badge variant="success">Global 2FA</Badge>
            ) : undefined
          }
          actions={
            <>
              <Link
                href="/security"
                className={buttonClasses({ variant: 'outline' })}
              >
                <ShieldCheck className="h-4 w-4" />
                <span>Security &amp; 2FA</span>
              </Link>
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
            label="Restricted Items"
            value={restrictedCount}
            meta="Click to filter locked items"
            valueClassName={
              restrictedCount > 0 ? 'text-amber-600 dark:text-amber-400' : undefined
            }
            icon={<Lock className="h-4 w-4 text-amber-500" />}
            onClick={() => setHealthFilter(healthFilter === 'restricted' ? 'all' : 'restricted')}
          />
          <KpiCard
            label="Weak / Reused"
            value={health.weakIds.size + health.reusedIds.size}
            meta={`${health.weakIds.size} weak · ${health.reusedIds.size} reused`}
            valueClassName={
              health.weakIds.size > 0
                ? 'text-rose-600 dark:text-rose-400'
                : health.reusedIds.size > 0
                ? 'text-amber-600 dark:text-amber-400'
                : undefined
            }
            icon={
              health.weakIds.size > 0 ? (
                <ShieldAlert className="h-4 w-4 text-rose-500" />
              ) : (
                <Repeat className="h-4 w-4 text-amber-500" />
              )
            }
            onClick={() =>
              setHealthFilter(
                healthFilter === 'weak'
                  ? 'reused'
                  : healthFilter === 'reused'
                  ? 'all'
                  : 'weak'
              )
            }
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
                  const isLockedRestricted = item.isRestricted && !isItemUnlocked(item.id);

                  return (
                    <TableRow key={item.id}>
                      <TableCell>
                        <div className="flex flex-col gap-0.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-medium text-foreground">
                              {item.secret.title}
                            </span>
                            {item.isRestricted && (
                              <Badge variant={isLockedRestricted ? 'warning' : 'success'}>
                                {isLockedRestricted ? (
                                  <Lock className="h-3 w-3" />
                                ) : (
                                  <Unlock className="h-3 w-3" />
                                )}
                                {isLockedRestricted ? 'Restricted' : 'Unlocked'}
                              </Badge>
                            )}
                            {item.itemTotpEnabled && (
                              <Badge variant="default">Item 2FA</Badge>
                            )}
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
                        {isLockedRestricted ? (
                          <span className="font-mono text-xs text-muted-foreground">••••••</span>
                        ) : item.secret.username ? (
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
                        {isLockedRestricted ? (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => openUnlockDialog(item)}
                          >
                            <Lock className="h-3.5 w-3.5 text-amber-500" />
                            <span>
                              {item.itemTotpEnabled ? 'Unlock w/ Item 2FA' : 'Unlock'}
                            </span>
                          </Button>
                        ) : item.secret.password ? (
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
                            onClick={() => openSecurityDialog(item)}
                            title="Restrict item & dedicated 2FA"
                          >
                            <Shield
                              className={`h-4 w-4 ${
                                item.itemTotpEnabled
                                  ? 'text-emerald-500'
                                  : item.isRestricted
                                  ? 'text-amber-500'
                                  : ''
                              }`}
                            />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="h-8 w-8"
                            onClick={() => openShareDialog(item)}
                            title="Create one-time share link"
                            disabled={item.decryptionError || isLockedRestricted}
                          >
                            <Share2 className="h-4 w-4" />
                          </Button>
                          {isLockedRestricted ? (
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-8 w-8"
                              disabled
                              title="Unlock item before editing"
                            >
                              <Edit3 className="h-4 w-4" />
                            </Button>
                          ) : (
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
                          )}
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

        {/* Unlock Restricted Item dialog */}
        <Dialog
          open={unlockTarget !== null}
          onOpenChange={(open) => {
            if (!open) {
              setUnlockTarget(null);
              setUnlockSecretInput('');
              setUnlockError(null);
            }
          }}
          title={`Unlock "${unlockTarget?.secret.title ?? ''}"`}
          description={
            unlockTarget?.itemTotpEnabled
              ? `Enter the dedicated 6-digit 2FA code for ${unlockTarget.itemTotpLabel || 'this restricted item'}.`
              : profile?.totpEnabled
              ? 'This item is restricted. Enter your Global Vault 2FA code to unlock for 60 seconds.'
              : 'This item is restricted. Re-enter your Master Password to unlock for 60 seconds.'
          }
        >
          <form onSubmit={handleUnlockRestrictedSubmit} className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="unlock-restricted-input">
                {unlockTarget?.itemTotpEnabled
                  ? 'Dedicated Item 2FA Code'
                  : profile?.totpEnabled
                  ? 'Global Vault 2FA or Recovery Code'
                  : 'Master Password'}
              </Label>
              <Input
                id="unlock-restricted-input"
                type={
                  !unlockTarget?.itemTotpEnabled && !profile?.totpEnabled
                    ? 'password'
                    : 'text'
                }
                inputMode={unlockTarget?.itemTotpEnabled ? 'numeric' : undefined}
                autoComplete={
                  unlockTarget?.itemTotpEnabled || profile?.totpEnabled
                    ? 'one-time-code'
                    : 'current-password'
                }
                placeholder={
                  unlockTarget?.itemTotpEnabled
                    ? '123456'
                    : profile?.totpEnabled
                    ? '123456 or ABCD-EFGH'
                    : 'Enter Master Password'
                }
                value={unlockSecretInput}
                onChange={(e) => setUnlockSecretInput(e.target.value)}
                className={
                  unlockTarget?.itemTotpEnabled
                    ? 'text-center font-mono text-lg tracking-[0.35em]'
                    : 'font-mono'
                }
                autoFocus
                required
              />
            </div>
            {unlockError && (
              <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
                {unlockError}
              </div>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setUnlockTarget(null)}>
                Cancel
              </Button>
              <Button type="submit" disabled={unlockBusy}>
                <Unlock className="h-4 w-4" />
                <span>{unlockBusy ? 'Verifying...' : 'Unlock for 60s'}</span>
              </Button>
            </div>
          </form>
        </Dialog>

        {/* Item Restriction & Dedicated 2FA Management dialog */}
        <Dialog
          open={securityTarget !== null}
          onOpenChange={(open) => {
            if (!open) {
              setSecurityTarget(null);
              setSecurityError(null);
              setDisableItemCode('');
            }
          }}
          title="Item Protection & Dedicated 2FA"
          description={`Configure extra restriction and an optional separate 2FA authenticator just for "${securityTarget?.secret.title ?? ''}".`}
        >
          {securityTarget && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-muted/30 p-3">
                <div className="space-y-0.5">
                  <div className="text-sm font-medium text-foreground">
                    Restriction Status
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {securityTarget.isRestricted
                      ? 'Locked behind step-up verification even while vault is open.'
                      : 'Protected by Global Vault 2FA only (standard item).'}
                  </p>
                </div>
                <Badge variant={securityTarget.isRestricted ? 'warning' : 'outline'}>
                  {securityTarget.isRestricted ? 'Restricted' : 'Standard'}
                </Badge>
              </div>

              {securityTarget.itemTotpEnabled ? (
                <form onSubmit={handleDisableItem2fa} className="space-y-3 rounded-md border border-emerald-200 bg-emerald-50/60 p-3.5 dark:border-emerald-800/60 dark:bg-emerald-950/30">
                  <div className="flex items-center gap-2 text-sm font-medium text-emerald-800 dark:text-emerald-200">
                    <ShieldCheck className="h-4 w-4" />
                    <span>
                      Dedicated 2FA Active
                      {securityTarget.itemTotpLabel ? ` (${securityTarget.itemTotpLabel})` : ''}
                    </span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    To remove dedicated 2FA (or unrestrict this item), verify its current 6-digit code:
                  </p>
                  <Input
                    inputMode="numeric"
                    placeholder="123456"
                    value={disableItemCode}
                    onChange={(e) =>
                      setDisableItemCode(e.target.value.replace(/\D/g, '').slice(0, 6))
                    }
                    className="font-mono text-center tracking-[0.3em]"
                    required
                  />
                  <div className="flex flex-wrap gap-2">
                    <Button
                      type="submit"
                      variant="outline"
                      size="sm"
                      disabled={securityBusy || disableItemCode.length !== 6}
                    >
                      Remove Item 2FA
                    </Button>
                    <Button
                      type="button"
                      variant="destructive"
                      size="sm"
                      disabled={securityBusy || disableItemCode.length !== 6}
                      onClick={() => void handleToggleRestriction(false)}
                    >
                      Remove 2FA &amp; Unrestrict
                    </Button>
                  </div>
                </form>
              ) : (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs text-muted-foreground">
                      Toggle restriction without a separate 2FA secret:
                    </span>
                    <Button
                      type="button"
                      size="sm"
                      variant={securityTarget.isRestricted ? 'outline' : 'default'}
                      disabled={securityBusy}
                      onClick={() => void handleToggleRestriction(!securityTarget.isRestricted)}
                    >
                      <Lock className="h-3.5 w-3.5" />
                      <span>
                        {securityTarget.isRestricted ? 'Unrestrict Item' : 'Mark as Restricted'}
                      </span>
                    </Button>
                  </div>

                  <div className="space-y-2 rounded-md border border-border bg-muted/20 p-3.5">
                    <div className="text-sm font-medium text-foreground">
                      Add Dedicated Per-Item 2FA (Optional)
                    </div>
                    <p className="text-xs text-muted-foreground">
                      Generates a completely separate TOTP authenticator key just for this item and automatically marks it as Restricted.
                    </p>
                    <div className="space-y-1.5">
                      <Label htmlFor="item-totp-label">Authenticator Label</Label>
                      <Input
                        id="item-totp-label"
                        value={itemLabelInput}
                        onChange={(e) => setItemLabelInput(e.target.value)}
                        placeholder="e.g. Prod Root SSH"
                        maxLength={64}
                      />
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      disabled={itemSetupBusy}
                      onClick={() => void handleStartItem2faSetup()}
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      <span>{itemSetupBusy ? 'Generating...' : 'Setup Dedicated Item 2FA'}</span>
                    </Button>
                  </div>
                </div>
              )}

              {securityError && (
                <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
                  {securityError}
                </div>
              )}
            </div>
          )}
        </Dialog>

        <TotpSetupDialog
          open={itemSetupOpen}
          onOpenChange={(open) => {
            setItemSetupOpen(open);
            if (!open) {
              setItemSetupData(null);
              setItemSetupError(null);
            }
          }}
          title="Setup Dedicated Item 2FA"
          description="Scan this separate QR code to protect only this restricted vault item."
          setup={itemSetupData}
          verifying={itemSetupBusy}
          error={itemSetupError}
          onVerify={handleVerifyItem2faEnable}
          onDone={() => {
            setItemSetupOpen(false);
            setItemSetupData(null);
          }}
        />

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
