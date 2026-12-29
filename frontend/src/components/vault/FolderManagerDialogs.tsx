'use client';

import * as React from 'react';
import {
  FolderPlus,
  Users,
  Trash2,
  ShieldCheck,
  UserPlus,
  KeyRound,
  Clock,
  CheckCircle2,
  RefreshCw,
} from 'lucide-react';
import { Dialog } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input, Label } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { useVault } from '@/lib/vault';
import { useToast } from '@/components/ui/toast';
import type { DecryptedFolder, FolderPermission } from '@/lib/types';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const PERMISSION_LABELS: Record<FolderPermission, string> = {
  READ: 'Can View',
  EDIT: 'Can Edit',
  MANAGE: 'Can Share',
};

export function FolderFormDialog({
  open,
  onOpenChange,
  mode,
  isSharedDefault = false,
  parentIdDefault = null,
  editingFolder = null,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  mode: 'create' | 'rename';
  isSharedDefault?: boolean;
  parentIdDefault?: string | null;
  editingFolder?: DecryptedFolder | null;
}) {
  const { folders, profile, createFolder, updateFolder, lookupRecipient } = useVault();
  const { notify } = useToast();

  const [name, setName] = React.useState('');
  const [parentId, setParentId] = React.useState<string>('');
  const [isShared, setIsShared] = React.useState(isSharedDefault);
  const [initialMemberEmail, setInitialMemberEmail] = React.useState('');
  const [initialPermission, setInitialPermission] = React.useState<FolderPermission>('READ');
  const [recipientCheck, setRecipientCheck] = React.useState<
    'idle' | 'checking' | 'ready' | 'pending_key' | 'no_vault' | 'self'
  >('idle');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!open) return;
    setError(null);
    setInitialMemberEmail('');
    setInitialPermission('READ');
    setRecipientCheck('idle');
    if (mode === 'rename' && editingFolder) {
      setName(editingFolder.name);
      setParentId(editingFolder.parentId ?? '');
      setIsShared(editingFolder.isShared);
    } else {
      setName('');
      setParentId(parentIdDefault ?? '');
      setIsShared(isSharedDefault);
    }
  }, [open, mode, editingFolder, parentIdDefault, isSharedDefault]);

  // Debounced live check so user sees immediately whether teammate supports instant E2EE key wrapping
  React.useEffect(() => {
    if (!open || mode !== 'create' || !isShared) return;
    const clean = initialMemberEmail.trim().toLowerCase();
    if (!clean || !EMAIL_RE.test(clean)) {
      setRecipientCheck('idle');
      return;
    }
    if (profile?.email && clean === profile.email.toLowerCase()) {
      setRecipientCheck('self');
      return;
    }
    let cancelled = false;
    setRecipientCheck('checking');
    const timer = window.setTimeout(async () => {
      try {
        const res = await lookupRecipient(clean);
        if (cancelled) return;
        if (res.hasPublicKey) {
          setRecipientCheck('ready');
        } else if (res.hasVault) {
          setRecipientCheck('pending_key');
        } else {
          setRecipientCheck('no_vault');
        }
      } catch {
        if (!cancelled) setRecipientCheck('idle');
      }
    }, 350);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [open, mode, isShared, initialMemberEmail, profile?.email, lookupRecipient]);

  const isCollaboratorEdit =
    mode === 'rename' && editingFolder !== null && editingFolder.accessRole !== 'OWNER';

  const selectableParents = folders.filter(
    (f) => f.id !== editingFolder?.id && f.accessRole === 'OWNER'
  );

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanName = name.trim();
    if (!cleanName) {
      setError('Folder name is required.');
      return;
    }

    const cleanMemberEmail = initialMemberEmail.trim().toLowerCase();
    if (mode === 'create' && isShared && cleanMemberEmail) {
      if (!EMAIL_RE.test(cleanMemberEmail)) {
        setError('Please enter a valid teammate email address.');
        return;
      }
      if (profile?.email && cleanMemberEmail === profile.email.toLowerCase()) {
        setError('You are already the owner of this folder.');
        return;
      }
    }

    setBusy(true);
    setError(null);
    try {
      if (mode === 'create') {
        const { memberKeyStatus } = await createFolder(
          cleanName,
          parentId || null,
          isShared,
          isShared && cleanMemberEmail
            ? { email: cleanMemberEmail, permission: initialPermission }
            : null
        );
        if (memberKeyStatus === 'encrypted') {
          notify(
            `Shared folder "${cleanName}" created & encrypted for ${cleanMemberEmail}`,
            'success'
          );
        } else if (memberKeyStatus === 'pending') {
          notify(
            `Shared folder "${cleanName}" created. ${cleanMemberEmail} will receive the key once they unlock their vault.`,
            'default'
          );
        } else {
          notify(
            isShared ? `Shared folder "${cleanName}" created` : `Folder "${cleanName}" created`,
            'success'
          );
        }
      } else if (editingFolder) {
        await updateFolder(editingFolder.id, cleanName, parentId || null, isShared);
        notify(`Folder updated to "${cleanName}"`, 'success');
      }
      onOpenChange(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save folder.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={
        mode === 'rename'
          ? 'Edit Folder'
          : isShared
          ? 'Create Shared Folder'
          : 'Create New Folder'
      }
      description={
        isShared
          ? 'Uses a dedicated AES-256-GCM folder key wrapped per member with RSA-OAEP-256.'
          : 'Folder names are encrypted client-side with AES-256-GCM before being saved.'
      }
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="space-y-1.5">
          <Label htmlFor="folder-name-input">Folder Name *</Label>
          <Input
            id="folder-name-input"
            placeholder={isShared ? 'e.g., Engineering Ops, Finance Team' : 'e.g., Banking, Work, Cloud'}
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={80}
            autoFocus
            required
          />
        </div>

        {!isCollaboratorEdit && (
          <div className="space-y-1.5">
            <Label htmlFor="folder-parent-select">Parent Folder (Optional Subfolder)</Label>
            <select
              id="folder-parent-select"
              value={parentId}
              onChange={(e) => setParentId(e.target.value)}
              className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1.5 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <option value="">None (Top-level folder)</option>
              {selectableParents.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.isShared ? 'Shared: ' : ''}
                  {f.name}
                </option>
              ))}
            </select>
          </div>
        )}

        {mode === 'rename' && editingFolder?.accessRole === 'OWNER' && !editingFolder.isShared && (
          <label className="flex cursor-pointer items-center gap-2 rounded-md border border-border bg-muted/25 px-3 py-2 text-xs text-foreground">
            <input
              type="checkbox"
              checked={isShared}
              onChange={(e) => setIsShared(e.target.checked)}
              className="h-4 w-4 rounded border-input accent-primary"
            />
            <span>Convert to E2EE Shared Folder (generates a folder key &amp; re-encrypts items)</span>
          </label>
        )}

        {mode === 'create' && isShared && (
          <div className="space-y-3 rounded-md border border-border bg-muted/25 p-3">
            <div className="flex items-center gap-1.5 text-xs font-medium text-foreground">
              <Users className="h-3.5 w-3.5 text-primary" />
              <span>Initial Member (Optional)</span>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <Input
                type="email"
                placeholder="teammate@company.com"
                value={initialMemberEmail}
                onChange={(e) => setInitialMemberEmail(e.target.value)}
                className="sm:col-span-2"
              />
              <select
                aria-label="Initial member permission"
                value={initialPermission}
                onChange={(e) => setInitialPermission(e.target.value as FolderPermission)}
                className="flex h-9 w-full rounded-md border border-input bg-background px-2 py-1.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <option value="READ">Can View</option>
                <option value="EDIT">Can Edit</option>
                <option value="MANAGE">Can Share</option>
              </select>
            </div>

            {recipientCheck === 'checking' && (
              <p className="text-[11px] text-muted-foreground">Checking teammate encryption key...</p>
            )}
            {recipientCheck === 'ready' && (
              <div className="flex items-center gap-1.5 text-[11px] text-emerald-700 dark:text-emerald-400">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                <span>Teammate vault ready — folder key will be wrapped immediately (E2EE).</span>
              </div>
            )}
            {recipientCheck === 'pending_key' && (
              <div className="flex items-center gap-1.5 text-[11px] text-amber-700 dark:text-amber-400">
                <Clock className="h-3.5 w-3.5 shrink-0" />
                <span>Teammate needs to unlock their vault once to initialize their encryption key.</span>
              </div>
            )}
            {recipientCheck === 'no_vault' && (
              <div className="flex items-center gap-1.5 text-[11px] text-amber-700 dark:text-amber-400">
                <Clock className="h-3.5 w-3.5 shrink-0" />
                <span>No vault initialized yet — member will be saved as Pending until they join.</span>
              </div>
            )}
            {recipientCheck === 'self' && (
              <p className="text-[11px] text-rose-700 dark:text-rose-400">
                You are already the owner of this folder.
              </p>
            )}

            <p className="text-[11px] text-muted-foreground">
              Zero-Knowledge E2EE: Only encrypted folder keys leave your browser — the server can
              never read folder names or records inside shared folders.
            </p>
          </div>
        )}

        {error && (
          <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
            {error}
          </div>
        )}

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy}>
            {isShared ? <Users className="h-4 w-4" /> : <FolderPlus className="h-4 w-4" />}
            <span>{busy ? 'Encrypting...' : mode === 'rename' ? 'Save Changes' : 'Create Folder'}</span>
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function SharedFolderMembersDialog({
  folder,
  onClose,
}: {
  folder: DecryptedFolder | null;
  onClose: () => void;
}) {
  const { folders, addFolderMember, removeFolderMember } = useVault();
  const { notify } = useToast();

  const liveFolder = folder ? folders.find((f) => f.id === folder.id) ?? folder : null;

  const [email, setEmail] = React.useState('');
  const [permission, setPermission] = React.useState<FolderPermission>('READ');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const canManage =
    liveFolder !== null &&
    (liveFolder.accessRole === 'OWNER' || liveFolder.accessRole === 'MANAGE');

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!liveFolder || !email.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await addFolderMember(liveFolder.id, email.trim(), permission);
      setEmail('');
      if (res.hasKey) {
        notify('Member added & folder key encrypted for them', 'success');
      } else {
        notify(
          'Member added as Pending — ask them to unlock their vault once, then click Send Key.',
          'default'
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add member.');
    } finally {
      setBusy(false);
    }
  };

  const handleUpdatePermission = async (memberEmail: string, nextPerm: FolderPermission) => {
    if (!liveFolder) return;
    setBusy(true);
    setError(null);
    try {
      await addFolderMember(liveFolder.id, memberEmail, nextPerm);
      notify(`Updated ${memberEmail} to ${PERMISSION_LABELS[nextPerm]}`, 'success');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update permission.');
    } finally {
      setBusy(false);
    }
  };

  const handleSendKey = async (memberEmail: string, currentPerm: FolderPermission) => {
    if (!liveFolder) return;
    setBusy(true);
    setError(null);
    try {
      const res = await addFolderMember(liveFolder.id, memberEmail, currentPerm);
      if (res.hasKey) {
        notify(`Folder key wrapped & sent to ${memberEmail}`, 'success');
      } else if (!res.hasVault) {
        setError(`${memberEmail} has not initialized their Bonteay vault yet.`);
      } else {
        setError(`${memberEmail} needs to unlock their vault once to generate their public key.`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to wrap folder key.');
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async (memberId: string) => {
    if (!liveFolder) return;
    setBusy(true);
    setError(null);
    try {
      await removeFolderMember(liveFolder.id, memberId);
      notify('Member removed from shared folder', 'default');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to remove member', 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={liveFolder !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={`Shared Folder Members — ${liveFolder?.name ?? ''}`}
      description="Manage zero-knowledge access keys and team roles for this folder."
    >
      {liveFolder && (
        <div className="space-y-4">
          {liveFolder.ownerEmail && (
            <div className="flex items-center justify-between gap-2 rounded-md border border-border bg-muted/20 px-3 py-2 text-xs">
              <div className="min-w-0 truncate font-medium text-foreground">
                {liveFolder.ownerEmail}
              </div>
              <Badge variant="success">OWNER</Badge>
            </div>
          )}

          {canManage && (
            <form onSubmit={handleAdd} className="grid grid-cols-1 gap-2 sm:grid-cols-12">
              <Input
                type="email"
                placeholder="teammate@company.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="sm:col-span-6"
                required
              />
              <select
                aria-label="Member permission"
                value={permission}
                onChange={(e) => setPermission(e.target.value as FolderPermission)}
                className="flex h-9 w-full rounded-md border border-input bg-background px-2 py-1.5 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring sm:col-span-3"
              >
                <option value="READ">Can View</option>
                <option value="EDIT">Can Edit</option>
                <option value="MANAGE">Can Share</option>
              </select>
              <Button type="submit" size="sm" disabled={busy} className="sm:col-span-3">
                <UserPlus className="h-3.5 w-3.5" />
                <span>Add</span>
              </Button>
            </form>
          )}

          {error && (
            <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
              {error}
            </div>
          )}

          <div className="space-y-2">
            {liveFolder.members.length === 0 ? (
              <div className="rounded-md border border-dashed border-border py-6 text-center text-xs text-muted-foreground">
                No members yet. Add a teammate email above.
              </div>
            ) : (
              liveFolder.members.map((m) => (
                <div
                  key={m.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-muted/30 px-3 py-2"
                >
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm font-medium text-foreground">{m.email}</div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5">
                      {m.hasKey ? (
                        <Badge variant="success" className="text-[10px]">
                          <KeyRound className="h-3 w-3" />
                          <span>E2EE Active</span>
                        </Badge>
                      ) : (
                        <Badge variant="warning" className="text-[10px]">
                          <Clock className="h-3 w-3" />
                          <span>Pending Key</span>
                        </Badge>
                      )}
                      {!canManage && (
                        <Badge variant="outline" className="text-[10px]">
                          {PERMISSION_LABELS[m.permission] ?? m.permission}
                        </Badge>
                      )}
                    </div>
                  </div>
                  {canManage && (
                    <div className="flex items-center gap-1.5">
                      {!m.hasKey && liveFolder.hasFolderKey && (
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={busy}
                          onClick={() => void handleSendKey(m.email, m.permission)}
                          title="Wrap and send folder key once teammate unlocks their vault"
                        >
                          <RefreshCw className="h-3 w-3" />
                          <span>Send Key</span>
                        </Button>
                      )}
                      <select
                        aria-label={`Permission for ${m.email}`}
                        value={m.permission}
                        disabled={busy}
                        onChange={(e) =>
                          void handleUpdatePermission(m.email, e.target.value as FolderPermission)
                        }
                        className="h-8 rounded-md border border-input bg-background px-2 py-1 text-xs text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        <option value="READ">Can View</option>
                        <option value="EDIT">Can Edit</option>
                        <option value="MANAGE">Can Share</option>
                      </select>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 text-destructive hover:bg-destructive/10"
                        onClick={() => void handleRemove(m.id)}
                        disabled={busy}
                        title="Remove member"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>

          <div className="flex items-start gap-2 rounded-md border border-border bg-muted/30 px-3 py-2 text-[11px] text-muted-foreground">
            <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" />
            <span>
              Folder names and items inside are encrypted with a dedicated AES-256-GCM folder key,
              wrapped individually for each member using their RSA-OAEP-256 public key.
            </span>
          </div>
        </div>
      )}
    </Dialog>
  );
}
