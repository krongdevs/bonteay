'use client';

import * as React from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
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
  Folder,
  FolderOpen,
  FolderPlus,
  Users,
  Upload,
  Dices,
} from 'lucide-react';
import { AppShell } from '@/components/layout/AppShell';
import {
  PageShell,
  PageHeader,
  KpiGrid,
  KpiCard,
  FilterBarCard,
  TableCard,
  PaginationBar,
} from '@/components/layout/PageShell';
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
import { TotpSetupDialog } from '@/components/security/TotpSetupModal';
import { StepUp2faDialog, type SensitiveActionType } from '@/components/security/StepUp2faDialog';
import { CreateNewMenu } from '@/components/layout/CreateNewMenu';
import {
  FolderFormDialog,
  SharedFolderMembersDialog,
} from '@/components/vault/FolderManagerDialogs';
import { ImportPasswordsDialog } from '@/components/vault/ImportPasswordsDialog';
import { PasswordGeneratorPanel } from '@/components/vault/PasswordGeneratorPanel';
import { TotpCodeWidget } from '@/components/security/TotpCodeWidget';
import { api } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useVault } from '@/lib/vault';
import { computeVaultHealth, generatePassword } from '@/lib/crypto';
import {
  RECORD_TYPES,
  downloadAttachment,
  formatBytes,
  getPrimarySummary,
  getRecordTypeDef,
} from '@/lib/recordTypes';
import {
  CLIPBOARD_CLEAR_MS,
  SECRET_REMASK_MS,
  copySecretWithAutoClear,
  sanitizeExternalUrl,
} from '@/lib/security';
import type { DecryptedFolder, DecryptedVaultItem, TotpSetupDto, VaultCategory } from '@/lib/types';
import { formatDateTime } from '@/lib/utils';

type HealthFilter = 'all' | 'weak' | 'reused' | 'restricted';
const PAGE_SIZE = 10;

function CategoryBadge({ category }: { category: VaultCategory }) {
  const def = getRecordTypeDef(category);
  const Icon = def.icon;
  return (
    <Badge variant="outline">
      <Icon className={`h-3 w-3 ${def.colorClass}`} />
      <span>{def.label}</span>
    </Badge>
  );
}

export default function VaultDashboardPage() {
  const router = useRouter();
  const { session } = useAuth();
  const token = session?.accessToken ?? null;
  const {
    profile,
    vault2faToken,
    items,
    folders,
    loadingItems,
    securityPrefs,
    isItemUnlocked,
    markItemUnlocked,
    patchItemFlags,
    refreshItems,
    deleteItem,
    deleteFolder,
    createShareLink,
  } = useVault();
  const { notify } = useToast();

  const [query, setQuery] = React.useState('');
  const [categoryFilter, setCategoryFilter] = React.useState<VaultCategory | 'all'>('all');
  const [healthFilter, setHealthFilter] = React.useState<HealthFilter>('all');
  // 'all' | 'unfiled' | <folderId>
  const [selectedFolder, setSelectedFolder] = React.useState<string>('all');
  const [page, setPage] = React.useState(1);
  const [revealedIds, setRevealedIds] = React.useState<Set<string>>(new Set());

  // Folders, Shared Folders, Import & Quick Password Generator state
  const [folderDialog, setFolderDialog] = React.useState<{
    mode: 'create' | 'rename';
    isShared: boolean;
    parentId: string | null;
    editing: DecryptedFolder | null;
  } | null>(null);
  const [membersFolder, setMembersFolder] = React.useState<DecryptedFolder | null>(null);
  const [deleteFolderTarget, setDeleteFolderTarget] = React.useState<DecryptedFolder | null>(null);
  const [deletingFolder, setDeletingFolder] = React.useState(false);
  const [importOpen, setImportOpen] = React.useState(false);
  const [genOpen, setGenOpen] = React.useState(false);

  // Delete confirmation dialog state
  const [deleteTarget, setDeleteTarget] = React.useState<DecryptedVaultItem | null>(null);
  const [deleting, setDeleting] = React.useState(false);

  // Quick One-Time Share dialog state
  const [shareTarget, setShareTarget] = React.useState<DecryptedVaultItem | null>(null);
  const [shareHours, setShareHours] = React.useState(24);
  const [shareMaxViews, setShareMaxViews] = React.useState(1);
  const [shareAllowReveal, setShareAllowReveal] = React.useState(false); // Enterprise default: Copy-Only
  const [sharePasscode, setSharePasscode] = React.useState('');
  const [creatingShare, setCreatingShare] = React.useState(false);
  const [generatedShareUrl, setGeneratedShareUrl] = React.useState<string | null>(null);
  const [generatedPasscode, setGeneratedPasscode] = React.useState<string | null>(null);
  const [copiedShare, setCopiedShare] = React.useState(false);
  const [copiedPasscode, setCopiedPasscode] = React.useState(false);

  // Step-Up 2FA Gate dialog (protects revealing, copying, sharing, editing, and unlocking secrets)
  const [stepUpState, setStepUpState] = React.useState<{
    item: DecryptedVaultItem;
    action: SensitiveActionType;
  } | null>(null);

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
      if (selectedFolder === 'unfiled' && item.folderId) return false;
      if (
        selectedFolder !== 'all' &&
        selectedFolder !== 'unfiled' &&
        item.folderId !== selectedFolder
      ) {
        return false;
      }
      if (categoryFilter !== 'all' && item.category !== categoryFilter) return false;
      if (healthFilter === 'weak' && !health.weakIds.has(item.id)) return false;
      if (healthFilter === 'reused' && !health.reusedIds.has(item.id)) return false;
      if (healthFilter === 'restricted' && !item.isRestricted) return false;
      if (!q) return true;
      const fieldsText = item.secret.fields
        ? Object.values(item.secret.fields).join(' ').toLowerCase()
        : '';
      const attachmentText = item.secret.attachment?.name.toLowerCase() ?? '';
      return (
        item.secret.title.toLowerCase().includes(q) ||
        item.secret.username.toLowerCase().includes(q) ||
        item.secret.url.toLowerCase().includes(q) ||
        item.secret.notes.toLowerCase().includes(q) ||
        fieldsText.includes(q) ||
        attachmentText.includes(q) ||
        getRecordTypeDef(item.category).label.toLowerCase().includes(q)
      );
    });
  }, [items, query, selectedFolder, categoryFilter, healthFilter, health]);

  // Build hierarchical folder list with nesting depth
  const orderedFolders = React.useMemo(() => {
    const byParent = new Map<string | null, DecryptedFolder[]>();
    for (const f of folders) {
      const key = f.parentId && folders.some((p) => p.id === f.parentId) ? f.parentId : null;
      const list = byParent.get(key) ?? [];
      list.push(f);
      byParent.set(key, list);
    }
    const flat: Array<{ folder: DecryptedFolder; depth: number; count: number }> = [];
    const countMap = new Map<string, number>();
    for (const it of items) {
      if (it.folderId) countMap.set(it.folderId, (countMap.get(it.folderId) ?? 0) + 1);
    }
    const walk = (parentId: string | null, depth: number) => {
      for (const f of byParent.get(parentId) ?? []) {
        flat.push({ folder: f, depth, count: countMap.get(f.id) ?? 0 });
        walk(f.id, Math.min(depth + 1, 4));
      }
    };
    walk(null, 0);
    return flat;
  }, [folders, items]);

  const unfiledCount = React.useMemo(
    () => items.filter((it) => !it.folderId).length,
    [items]
  );

  const activeFolderObj = React.useMemo(
    () =>
      selectedFolder !== 'all' && selectedFolder !== 'unfiled'
        ? folders.find((f) => f.id === selectedFolder) ?? null
        : null,
    [selectedFolder, folders]
  );

  const confirmDeleteFolder = async () => {
    if (!deleteFolderTarget) return;
    setDeletingFolder(true);
    try {
      await deleteFolder(deleteFolderTarget.id);
      if (selectedFolder === deleteFolderTarget.id) {
        setSelectedFolder('all');
      }
      notify(`Folder "${deleteFolderTarget.name}" deleted (records kept in Unfiled)`, 'success');
      setDeleteFolderTarget(null);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to delete folder', 'error');
    } finally {
      setDeletingFolder(false);
    }
  };

  React.useEffect(() => {
    setPage(1);
  }, [query, selectedFolder, categoryFilter, healthFilter]);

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

  // Check whether an item requires step-up 2FA before exposing its secret
  const needsStepUpForSecret = React.useCallback(
    (item: DecryptedVaultItem) => {
      if (isItemUnlocked(item.id)) return false;
      return Boolean(item.isRestricted || item.itemTotpEnabled || profile?.totpEnabled);
    },
    [isItemUnlocked, profile?.totpEnabled]
  );

  // Auto-re-mask revealed secrets whenever a 60s unlock grant expires
  React.useEffect(() => {
    setRevealedIds((prev) => {
      if (prev.size === 0) return prev;
      let changed = false;
      const next = new Set<string>();
      for (const id of prev) {
        const item = items.find((it) => it.id === id);
        if (item && !needsStepUpForSecret(item)) {
          next.add(id);
        } else {
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [items, needsStepUpForSecret]);

  const revealSecretNow = (id: string) => {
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

  const toggleReveal = (item: DecryptedVaultItem) => {
    if (revealedIds.has(item.id)) {
      revealSecretNow(item.id);
      return;
    }
    if (needsStepUpForSecret(item)) {
      setStepUpState({ item, action: 'reveal' });
      return;
    }
    revealSecretNow(item.id);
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

  const handleCopySecret = (item: DecryptedVaultItem) => {
    if (needsStepUpForSecret(item)) {
      setStepUpState({ item, action: 'copy' });
      return;
    }
    void handleCopy(item.secret.password, 'Password', true);
  };

  const handleEditClick = (item: DecryptedVaultItem) => {
    if (needsStepUpForSecret(item)) {
      setStepUpState({ item, action: 'edit' });
      return;
    }
    router.push(`/vault/${item.id}/edit`);
  };

  const handleStepUpSuccess = async (verifiedItem: DecryptedVaultItem, action: SensitiveActionType) => {
    setStepUpState(null);
    if (action === 'reveal') {
      if (verifiedItem.secret.attachment) {
        downloadAttachment(verifiedItem.secret.attachment);
        notify(`Verified & downloaded "${verifiedItem.secret.attachment.name}"`, 'success');
        return;
      }
      revealSecretNow(verifiedItem.id);
      notify(`"${verifiedItem.secret.title}" verified & revealed (auto-hides in 15s)`, 'success');
    } else if (action === 'copy') {
      await handleCopy(verifiedItem.secret.password, 'Password', true);
    } else if (action === 'share') {
      openShareDialogNow(verifiedItem);
    } else if (action === 'edit') {
      router.push(`/vault/${verifiedItem.id}/edit`);
    } else {
      notify(`"${verifiedItem.secret.title}" unlocked for 60 seconds`, 'success');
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

  const openShareDialogNow = (item: DecryptedVaultItem) => {
    setShareTarget(item);
    setShareHours(24);
    setShareMaxViews(1);
    setShareAllowReveal(false);
    setSharePasscode('');
    setGeneratedShareUrl(null);
    setGeneratedPasscode(null);
    setCopiedShare(false);
    setCopiedPasscode(false);
  };

  const openShareDialog = (item: DecryptedVaultItem) => {
    if (needsStepUpForSecret(item)) {
      setStepUpState({ item, action: 'share' });
      return;
    }
    openShareDialogNow(item);
  };

  const handleCreateShare = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!shareTarget) return;
    setCreatingShare(true);
    try {
      const trimmedPasscode = sharePasscode.trim();
      const res = await createShareLink(shareTarget.secret, shareHours, shareMaxViews, {
        allowReveal: shareAllowReveal,
        passcode: trimmedPasscode || undefined,
        autoWipeSeconds: 300,
      });
      setGeneratedShareUrl(res.url);
      setGeneratedPasscode(trimmedPasscode || null);
      notify(
        trimmedPasscode
          ? 'Double-encrypted share link created (passcode protected)'
          : 'Encrypted one-time share link created',
        'success'
      );
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to create share link', 'error');
    } finally {
      setCreatingShare(false);
    }
  };

  const copySharePasscode = async () => {
    if (!generatedPasscode) return;
    await copySecretWithAutoClear(generatedPasscode, CLIPBOARD_CLEAR_MS, () => {
      notify('Share passcode cleared from clipboard', 'default');
    });
    setCopiedPasscode(true);
    notify('Passcode copied — send over a SEPARATE channel (auto-clears in 30s)', 'success');
    window.setTimeout(() => setCopiedPasscode(false), 2000);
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
    setStepUpState({ item, action: 'unlock' });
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
              <Button variant="outline" onClick={() => setImportOpen(true)}>
                <Upload className="h-4 w-4" />
                <span>Import</span>
              </Button>
              <CreateNewMenu
                onNewRecord={() =>
                  router.push(
                    activeFolderObj && activeFolderObj.accessRole !== 'READ' && !activeFolderObj.pendingKeyDecryption
                      ? `/vault/new?folderId=${encodeURIComponent(activeFolderObj.id)}`
                      : '/vault/new'
                  )
                }
                onNewFolder={() =>
                  setFolderDialog({
                    mode: 'create',
                    isShared: false,
                    parentId: activeFolderObj?.id ?? null,
                    editing: null,
                  })
                }
                onNewSharedFolder={() =>
                  setFolderDialog({
                    mode: 'create',
                    isShared: true,
                    parentId: null,
                    editing: null,
                  })
                }
                onGeneratePassword={() => setGenOpen(true)}
                onImportPasswords={() => setImportOpen(true)}
              />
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

        {/* Folders & Subfolders Strip */}
        <FilterBarCard>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
              <Folder className="h-4 w-4 text-primary" />
              <span>Folders &amp; Subfolders</span>
              <Badge variant="outline">{folders.length}</Badge>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                size="sm"
                variant="outline"
                onClick={() =>
                  setFolderDialog({
                    mode: 'create',
                    isShared: false,
                    parentId: activeFolderObj?.id ?? null,
                    editing: null,
                  })
                }
              >
                <FolderPlus className="h-3.5 w-3.5" />
                <span>New Folder</span>
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() =>
                  setFolderDialog({
                    mode: 'create',
                    isShared: true,
                    parentId: null,
                    editing: null,
                  })
                }
              >
                <Users className="h-3.5 w-3.5" />
                <span>Shared Folder</span>
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setImportOpen(true)}>
                <Upload className="h-3.5 w-3.5" />
                <span>Import My Passwords</span>
              </Button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              size="sm"
              variant={selectedFolder === 'all' ? 'default' : 'outline'}
              onClick={() => setSelectedFolder('all')}
            >
              <span>All Records</span>
              <span className="font-mono opacity-80">({items.length})</span>
            </Button>
            <Button
              size="sm"
              variant={selectedFolder === 'unfiled' ? 'default' : 'outline'}
              onClick={() => setSelectedFolder('unfiled')}
            >
              <span>Unfiled</span>
              <span className="font-mono opacity-80">({unfiledCount})</span>
            </Button>
            {orderedFolders.map(({ folder, depth, count }) => {
              const active = selectedFolder === folder.id;
              return (
                <div
                  key={folder.id}
                  className="inline-flex items-center rounded-md border border-border bg-background"
                  style={{ marginLeft: depth > 0 ? `${depth * 6}px` : undefined }}
                >
                  <Button
                    size="sm"
                    variant={active ? 'default' : 'ghost'}
                    className="rounded-r-none border-0"
                    onClick={() => setSelectedFolder(folder.id)}
                  >
                    {folder.isShared ? (
                      <Users className="h-3.5 w-3.5 text-emerald-500" />
                    ) : active ? (
                      <FolderOpen className="h-3.5 w-3.5" />
                    ) : (
                      <Folder className="h-3.5 w-3.5 text-amber-500" />
                    )}
                    <span>{depth > 0 ? `↳ ${folder.name}` : folder.name}</span>
                    {folder.accessRole !== 'OWNER' && (
                      <span className="rounded bg-emerald-500/15 px-1 py-0.5 font-mono text-[10px] font-semibold uppercase text-emerald-700 dark:text-emerald-300">
                        {folder.accessRole}
                      </span>
                    )}
                    <span className="font-mono opacity-75">({count})</span>
                  </Button>
                  {active && (
                    <div className="flex items-center gap-0.5 border-l border-border px-1">
                      {folder.accessRole === 'OWNER' && (
                        <button
                          type="button"
                          onClick={() =>
                            setFolderDialog({
                              mode: 'create',
                              isShared: false,
                              parentId: folder.id,
                              editing: null,
                            })
                          }
                          title="Add subfolder"
                          className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
                        >
                          <FolderPlus className="h-3.5 w-3.5" />
                        </button>
                      )}
                      {folder.isShared && (
                        <button
                          type="button"
                          onClick={() => setMembersFolder(folder)}
                          title={
                            folder.accessRole === 'OWNER' || folder.accessRole === 'MANAGE'
                              ? 'Manage shared folder members'
                              : 'View shared folder members'
                          }
                          className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
                        >
                          <Users className="h-3.5 w-3.5" />
                        </button>
                      )}
                      {(folder.accessRole === 'OWNER' || folder.accessRole === 'MANAGE') &&
                        !folder.pendingKeyDecryption && (
                          <button
                            type="button"
                            onClick={() =>
                              setFolderDialog({
                                mode: 'rename',
                                isShared: folder.isShared,
                                parentId: folder.parentId,
                                editing: folder,
                              })
                            }
                            title="Rename or move folder"
                            className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      {folder.accessRole === 'OWNER' && (
                        <button
                          type="button"
                          onClick={() => setDeleteFolderTarget(folder)}
                          title="Delete folder"
                          className="rounded p-1 text-destructive hover:bg-destructive/10"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </FilterBarCard>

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
                  {cat === 'all' ? 'All' : getRecordTypeDef(cat).label}
                </Button>
              ))}
              <select
                aria-label="Filter by record type"
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value as VaultCategory | 'all')}
                className="h-8 rounded-md border border-border bg-background px-2.5 font-mono text-xs text-foreground focus-visible:border-primary focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary"
              >
                <option value="all">All 20 Record Types...</option>
                {RECORD_TYPES.map((rt) => (
                  <option key={rt.id} value={rt.id}>
                    {rt.label}
                  </option>
                ))}
              </select>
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
                      <TableCell className="max-w-[260px]">
                        <div className="flex min-w-0 flex-col gap-0.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="truncate font-medium text-foreground">
                              {item.secret.title}
                            </span>
                            {item.accessRole !== 'OWNER' && (
                              <Badge
                                variant={item.accessRole === 'READ' ? 'outline' : 'success'}
                                title={
                                  item.ownerEmail
                                    ? `Shared by ${item.ownerEmail}`
                                    : 'Shared folder record'
                                }
                              >
                                <Users className="h-3 w-3" />
                                {item.accessRole}
                              </Badge>
                            )}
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
                            {item.secret.totp?.secret && (
                              <Badge variant="success">TOTP</Badge>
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
                            let displayUrl = safeUrl;
                            try {
                              const parsed = new URL(safeUrl);
                              displayUrl = parsed.hostname + (parsed.pathname !== '/' ? parsed.pathname : '');
                            } catch {
                              // keep safeUrl
                            }
                            return (
                              <a
                                href={safeUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                title={safeUrl}
                                className="inline-flex max-w-full items-center gap-1 text-xs text-muted-foreground hover:text-primary"
                              >
                                <span className="truncate">{displayUrl}</span>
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
                        {(() => {
                          if (isLockedRestricted) {
                            return <span className="font-mono text-xs text-muted-foreground">••••••</span>;
                          }
                          const summary = getPrimarySummary(item.category, item.secret);
                          if (!summary) return <span className="text-muted-foreground">—</span>;
                          return (
                            <div className="flex items-center gap-1.5">
                              <span className="truncate text-sm text-foreground">{summary}</span>
                              {item.secret.username && !item.secret.attachment && (
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="h-7 w-7 shrink-0"
                                  onClick={() => handleCopy(item.secret.username, 'Username')}
                                  title="Copy username"
                                >
                                  <Copy className="h-3.5 w-3.5" />
                                </Button>
                              )}
                            </div>
                          );
                        })()}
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
                        ) : item.secret.attachment ? (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              if (needsStepUpForSecret(item)) {
                                setStepUpState({ item, action: 'reveal' });
                                return;
                              }
                              downloadAttachment(item.secret.attachment!);
                              notify(`Decrypted & downloaded "${item.secret.attachment!.name}"`, 'success');
                            }}
                          >
                            <span>Download ({formatBytes(item.secret.attachment.size)})</span>
                          </Button>
                        ) : item.secret.password || item.secret.totp?.secret ? (
                          <div className="flex flex-col items-start gap-1.5">
                            {item.secret.password && (
                              <div className="flex items-center gap-1.5">
                                <code className="rounded bg-muted px-2 py-0.5 font-mono text-xs text-foreground">
                                  {revealed ? item.secret.password : '••••••••••••'}
                                </code>
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="h-7 w-7"
                                  onClick={() => toggleReveal(item)}
                                  title={
                                    revealed
                                      ? 'Hide secret'
                                      : needsStepUpForSecret(item)
                                      ? 'Verify 2FA to reveal secret'
                                      : 'Show secret'
                                  }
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
                                  onClick={() => handleCopySecret(item)}
                                  title={
                                    needsStepUpForSecret(item)
                                      ? 'Verify 2FA to copy secret'
                                      : 'Copy secret (auto-clears in 30s)'
                                  }
                                >
                                  <Copy className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            )}
                            {item.secret.totp?.secret && (
                              <TotpCodeWidget
                                config={item.secret.totp}
                                compact
                                masked={needsStepUpForSecret(item)}
                                onRequestUnlock={() => setStepUpState({ item, action: 'reveal' })}
                                label={`${item.secret.title} 2FA Code`}
                              />
                            )}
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
                          {item.accessRole === 'OWNER' && (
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
                          )}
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
                          {item.accessRole === 'READ' ? (
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-8 w-8"
                              disabled
                              title="Read-only shared item"
                            >
                              <Lock className="h-3.5 w-3.5 text-muted-foreground" />
                            </Button>
                          ) : item.isRestricted && isLockedRestricted ? (
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-8 w-8"
                              disabled
                              title="Unlock restricted item before editing"
                            >
                              <Edit3 className="h-4 w-4" />
                            </Button>
                          ) : (
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-8 w-8"
                              onClick={() => handleEditClick(item)}
                              title={
                                needsStepUpForSecret(item)
                                  ? 'Verify 2FA to edit item'
                                  : 'Edit item'
                              }
                            >
                              <Edit3 className="h-4 w-4" />
                            </Button>
                          )}
                          {item.accessRole !== 'READ' && (
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-8 w-8 text-destructive hover:bg-destructive/10 hover:text-destructive"
                              onClick={() => setDeleteTarget(item)}
                              title="Delete item"
                            >
                              <Trash2 className="h-4 w-4" />
                            </Button>
                          )}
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

        {/* Folder Create / Rename Dialog */}
        <FolderFormDialog
          open={folderDialog !== null}
          onOpenChange={(open) => {
            if (!open) setFolderDialog(null);
          }}
          mode={folderDialog?.mode ?? 'create'}
          isSharedDefault={folderDialog?.isShared ?? false}
          parentIdDefault={folderDialog?.parentId ?? null}
          editingFolder={folderDialog?.editing ?? null}
        />

        {/* Shared Folder Members Dialog */}
        <SharedFolderMembersDialog
          folder={membersFolder}
          onClose={() => setMembersFolder(null)}
        />

        {/* Delete Folder Confirmation Dialog */}
        <Dialog
          open={deleteFolderTarget !== null}
          onOpenChange={(open) => {
            if (!open) setDeleteFolderTarget(null);
          }}
          title="Delete Folder"
          description="Records inside this folder (and any subfolders) will NOT be deleted — they will safely move to Unfiled."
        >
          <div className="space-y-4">
            <p className="text-sm text-foreground">
              Delete folder <strong>{deleteFolderTarget?.name}</strong>?
            </p>
            <div className="flex justify-end gap-2">
              <Button variant="outline" onClick={() => setDeleteFolderTarget(null)}>
                Cancel
              </Button>
              <Button variant="destructive" onClick={confirmDeleteFolder} disabled={deletingFolder}>
                {deletingFolder ? 'Deleting...' : 'Delete Folder'}
              </Button>
            </div>
          </div>
        </Dialog>

        {/* Import Passwords CSV Dialog */}
        <ImportPasswordsDialog
          open={importOpen}
          onOpenChange={setImportOpen}
          defaultFolderId={
            activeFolderObj && activeFolderObj.accessRole !== 'READ' && !activeFolderObj.pendingKeyDecryption
              ? activeFolderObj.id
              : null
          }
        />

        {/* Quick Password Generator Dialog */}
        <Dialog
          open={genOpen}
          onOpenChange={setGenOpen}
          title="Generate Strong Password"
          description="Uses native CSPRNG (crypto.getRandomValues) inside your browser."
        >
          <div className="space-y-4">
            <PasswordGeneratorPanel
              onApply={(val) => {
                void navigator.clipboard.writeText(val);
                notify('Generated password copied to clipboard', 'success');
                setGenOpen(false);
              }}
            />
            <div className="flex justify-end">
              <Button variant="outline" onClick={() => setGenOpen(false)}>
                <Dices className="h-4 w-4" />
                <span>Close</span>
              </Button>
            </div>
          </div>
        </Dialog>

        {/* Step-Up 2FA verification dialog */}
        <StepUp2faDialog
          item={stepUpState?.item ?? null}
          action={stepUpState?.action ?? 'unlock'}
          onClose={() => setStepUpState(null)}
          onSuccess={(verifiedItem) =>
            handleStepUpSuccess(verifiedItem, stepUpState?.action ?? 'unlock')
          }
        />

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
          description="Encrypts a copy with an ephemeral AES-256-GCM key in the URL #fragment, plus optional double-encryption passcode and Copy-Only policy."
        >
          {generatedShareUrl ? (
            <div className="space-y-4">
              <div className="rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900 dark:border-emerald-800/70 dark:bg-emerald-950/40 dark:text-emerald-100">
                Link created! The key after <code>#</code> never leaves your browser and preview
                bots cannot auto-consume the link.
              </div>
              <div className="space-y-1.5">
                <Label>Channel 1 — Share Link</Label>
                <div className="flex items-center gap-2 rounded-md border border-border bg-muted/40 p-2.5">
                  <code className="min-w-0 flex-1 break-all font-mono text-xs text-foreground">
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
              </div>
              {generatedPasscode && (
                <div className="space-y-1.5">
                  <Label>Channel 2 — Separate Passcode (send via SMS / Phone / Signal)</Label>
                  <div className="flex items-center gap-2 rounded-md border border-amber-200 bg-amber-50/70 p-2.5 dark:border-amber-800/60 dark:bg-amber-950/30">
                    <code className="min-w-0 flex-1 break-all font-mono text-sm font-semibold text-foreground">
                      {generatedPasscode}
                    </code>
                    <Button variant="outline" size="sm" onClick={copySharePasscode}>
                      {copiedPasscode ? (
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
                </div>
              )}
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                <span>
                  Policy: <strong>{shareAllowReveal ? 'Reveal allowed (15s auto-hide)' : 'Copy-Only (hidden on screen)'}</strong> · Auto-wipes in 5m
                </span>
              </div>
              <div className="rounded-md border border-border bg-muted/30 px-3 py-2 text-[11px] text-muted-foreground">
                Shares the <strong>actual password stored in this item</strong>. Bonteay
                cannot change passwords on external sites (like Google) automatically — if you
                want to share a temporary password, change it on the target site first, save it
                here, then share (and rotate it again after they finish).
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

              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <Label htmlFor="share-passcode-input">
                    Out-of-Band Passcode (Recommended)
                  </Label>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() =>
                      setSharePasscode(
                        generatePassword({
                          length: 12,
                          uppercase: true,
                          lowercase: true,
                          numbers: true,
                          symbols: false,
                        })
                      )
                    }
                  >
                    Generate
                  </Button>
                </div>
                <Input
                  id="share-passcode-input"
                  type="text"
                  autoComplete="off"
                  value={sharePasscode}
                  onChange={(e) => setSharePasscode(e.target.value)}
                  placeholder="Optional second-channel passcode / PIN"
                  className="font-mono"
                />
                <p className="text-[11px] text-muted-foreground">
                  Double-encrypts the payload with PBKDF2-SHA256 (600,000 iterations). Even if the
                  share link is leaked, it cannot be decrypted without this passcode.
                </p>
              </div>

              <label className="flex cursor-pointer items-start gap-2.5 rounded-md border border-border bg-muted/25 p-3">
                <input
                  type="checkbox"
                  checked={!shareAllowReveal}
                  onChange={(e) => setShareAllowReveal(!e.target.checked)}
                  className="mt-0.5 h-4 w-4 accent-primary"
                />
                <div className="space-y-0.5">
                  <div className="text-sm font-medium text-foreground">
                    Copy-Only Mode (Recommended)
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Hides plaintext on screen (prevents screenshots, shoulder-surfing &amp;
                    screen-shares). Note: copied passwords live in the OS clipboard briefly
                    (auto-cleared after 30s) — for true zero-visibility login, prefer{' '}
                    <strong>AngkorGate SSO</strong> or browser autofill.
                  </p>
                </div>
              </label>

              <div className="rounded-md border border-border bg-muted/30 px-3 py-2 text-[11px] text-muted-foreground">
                Shares the <strong>actual password stored in this item</strong>. Bonteay
                cannot change passwords on external sites (like Google) automatically — if you
                want to share a temporary password, change it on the target site first, save it
                here, then share (and rotate it again after they finish).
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
