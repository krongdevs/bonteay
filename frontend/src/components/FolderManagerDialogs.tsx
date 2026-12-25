'use client';

import * as React from 'react';
import { FolderPlus, Users, Trash2, ShieldCheck, UserPlus } from 'lucide-react';
import { Dialog } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input, Label } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { useVault } from '@/lib/vault';
import { useToast } from '@/components/ui/toast';
import type { DecryptedFolder, FolderPermission } from '@/lib/types';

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
  const { folders, createFolder, updateFolder, addFolderMember } = useVault();
  const { notify } = useToast();

  const [name, setName] = React.useState('');
  const [parentId, setParentId] = React.useState<string>('');
  const [isShared, setIsShared] = React.useState(isSharedDefault);
  const [initialMemberEmail, setInitialMemberEmail] = React.useState('');
  const [initialPermission, setInitialPermission] = React.useState<FolderPermission>('READ');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!open) return;
    setError(null);
    setInitialMemberEmail('');
    setInitialPermission('READ');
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

  const selectableParents = folders.filter((f) => f.id !== editingFolder?.id);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanName = name.trim();
    if (!cleanName) {
      setError('Folder name is required.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      if (mode === 'create') {
        const created = await createFolder(cleanName, parentId || null, isShared);
        if (isShared && initialMemberEmail.trim()) {
          await addFolderMember(created.id, initialMemberEmail.trim(), initialPermission);
        }
        notify(
          isShared ? `Shared folder "${cleanName}" created` : `Folder "${cleanName}" created`,
          'success'
        );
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
      description="Folder names are encrypted client-side with AES-256-GCM before being saved."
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
                value={initialPermission}
                onChange={(e) => setInitialPermission(e.target.value as FolderPermission)}
                className="flex h-9 w-full rounded-md border border-input bg-background px-2 py-1.5 text-xs text-foreground"
              >
                <option value="READ">Can View</option>
                <option value="EDIT">Can Edit</option>
                <option value="MANAGE">Can Share</option>
              </select>
            </div>
            <p className="text-[11px] text-muted-foreground">
              Enterprise note: Member access list is tracked server-side; multi-user asymmetric key
              wrapping is required before members can decrypt records with their own keys.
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

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!liveFolder || !email.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await addFolderMember(liveFolder.id, email.trim(), permission);
      setEmail('');
      notify('Member added to shared folder', 'success');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add member.');
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async (memberId: string) => {
    if (!liveFolder) return;
    setBusy(true);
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
      description="Manage team access roles for this folder."
    >
      {liveFolder && (
        <div className="space-y-4">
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
              value={permission}
              onChange={(e) => setPermission(e.target.value as FolderPermission)}
              className="flex h-9 w-full rounded-md border border-input bg-background px-2 py-1.5 text-xs text-foreground sm:col-span-3"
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
                  className="flex items-center justify-between gap-2 rounded-md border border-border bg-muted/30 px-3 py-2"
                >
                  <div className="min-w-0">
                    <div className="truncate text-sm font-medium text-foreground">{m.email}</div>
                    <Badge variant="outline" className="mt-0.5 text-[10px]">
                      {m.permission}
                    </Badge>
                  </div>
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
              ))
            )}
          </div>

          <div className="flex items-start gap-2 rounded-md border border-border bg-muted/30 px-3 py-2 text-[11px] text-muted-foreground">
            <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" />
            <span>
              Your folder name &amp; secrets remain encrypted under your Master Key. Use one-time
              passcode shares or AngkorGate SSO when granting immediate access to teammates.
            </span>
          </div>
        </div>
      )}
    </Dialog>
  );
}
