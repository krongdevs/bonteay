'use client';

import * as React from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  Eye,
  EyeOff,
  ShieldCheck,
  ShieldAlert,
  Save,
  Lock,
  Upload,
  Download,
  Trash2,
  ChevronDown,
  Paperclip,
} from 'lucide-react';
import { useAuth } from '@/lib/auth';
import { api } from '@/lib/api';
import { useVault } from '@/lib/vault';
import type {
  DecryptedVaultItem,
  EncryptedAttachment,
  ScanReportDto,
  VaultCategory,
  VaultItemSecret,
  VaultTotpConfig,
} from '@/lib/types';
import { Badge } from '@/components/ui/badge';
import { TotpCodeWidget } from '@/components/security/TotpCodeWidget';
import { AddTwoFactorDialog } from '@/components/security/AddTwoFactorDialog';
import {
  MAX_ATTACHMENT_BYTES,
  RECORD_TYPES,
  downloadAttachment,
  formatBytes,
  getRecordTypeDef,
  hydrateFieldsFromSecret,
  readFileAsAttachment,
  type RecordFieldDef,
} from '@/lib/recordTypes';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input, Label, Textarea } from '@/components/ui/input';
import { Button, buttonClasses } from '@/components/ui/button';
import { useToast } from '@/components/ui/toast';
import {
  PasswordGeneratorPanel,
  PasswordStrengthMeter,
} from '@/components/vault/PasswordGeneratorPanel';
import { cn } from '@/lib/utils';
import { sanitizeExternalUrl } from '@/lib/security';

export function VaultItemForm({
  mode,
  initialItem,
  defaultFolderId = null,
}: {
  mode: 'create' | 'edit';
  initialItem?: DecryptedVaultItem;
  defaultFolderId?: string | null;
}) {
  const router = useRouter();
  const { folders, createItem, updateItem } = useVault();
  const { notify } = useToast();

  const [category, setCategory] = React.useState<VaultCategory>(initialItem?.category ?? 'login');
  const [typeMenuOpen, setTypeMenuOpen] = React.useState(false);
  const [typeSearch, setTypeSearch] = React.useState('');
  const typeMenuRef = React.useRef<HTMLDivElement>(null);

  const [title, setTitle] = React.useState(initialItem?.secret.title ?? '');
  const [folderId, setFolderId] = React.useState<string>(
    initialItem?.folderId ?? defaultFolderId ?? ''
  );
  const [notes, setNotes] = React.useState(initialItem?.secret.notes ?? '');
  const [fields, setFields] = React.useState<Record<string, string>>(() =>
    hydrateFieldsFromSecret(initialItem?.category ?? 'login', initialItem?.secret)
  );
  const [attachment, setAttachment] = React.useState<EncryptedAttachment | null>(
    initialItem?.secret.attachment ?? null
  );
  // Built-in Keeper-style per-record TOTP authenticator
  const [totpConfig, setTotpConfig] = React.useState<VaultTotpConfig | null>(
    initialItem?.secret.totp ?? null
  );
  const [totpDialogOpen, setTotpDialogOpen] = React.useState(false);
  const [totpSaving, setTotpSaving] = React.useState(false);
  const [revealedKeys, setRevealedKeys] = React.useState<Set<string>>(new Set());
  const [isRestricted, setIsRestricted] = React.useState(initialItem?.isRestricted ?? false);
  const [scanningAttachment, setScanningAttachment] = React.useState(false);
  const [attachmentScanReport, setAttachmentScanReport] = React.useState<ScanReportDto | null>(null);
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const { session } = useAuth();

  const handleScanAttachment = async (target: EncryptedAttachment) => {
    if (!session?.accessToken) return;
    setScanningAttachment(true);
    try {
      const binary = atob(target.dataBase64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      const file = new File([bytes], target.name, {
        type: target.mimeType || 'application/octet-stream',
      });
      const report = await api.scanFile(session.accessToken, file);
      setAttachmentScanReport(report);
      if (report.verdict === 'MALICIOUS') {
        notify(`Warning: ${target.name} flagged as MALICIOUS (${report.riskScore}/100)!`, 'error');
      } else if (report.verdict === 'SUSPICIOUS') {
        notify(`Warning: ${target.name} flagged as SUSPICIOUS (${report.riskScore}/100)`, 'default');
      } else {
        notify(`Scan passed: ${report.verdict} (${report.riskScore}/100)`, 'success');
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to scan attachment', 'error');
    } finally {
      setScanningAttachment(false);
    }
  };

  const activeDef = getRecordTypeDef(category);
  const ActiveIcon = activeDef.icon;

  // Close Record Type dropdown on click outside / Escape
  React.useEffect(() => {
    if (!typeMenuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (typeMenuRef.current && !typeMenuRef.current.contains(e.target as Node)) {
        setTypeMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setTypeMenuOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [typeMenuOpen]);

  const filteredTypes = React.useMemo(() => {
    const q = typeSearch.trim().toLowerCase();
    if (!q) return RECORD_TYPES;
    return RECORD_TYPES.filter(
      (rt) => rt.label.toLowerCase().includes(q) || rt.description.toLowerCase().includes(q)
    );
  }, [typeSearch]);

  const setFieldValue = (key: string, value: string) => {
    setFields((prev) => ({ ...prev, [key]: value }));
  };

  const toggleRevealField = (key: string) => {
    setRevealedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  // Preserve any populated fields from a previous record type when switching types
  const currentFieldKeySet = React.useMemo(
    () => new Set(activeDef.fields.map((f) => f.key)),
    [activeDef]
  );

  const preservedExtraEntries = React.useMemo(
    () =>
      Object.entries(fields).filter(
        ([k, v]) => !currentFieldKeySet.has(k) && v && v.trim().length > 0
      ),
    [fields, currentFieldKeySet]
  );

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    setError(null);
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const encoded = await readFileAsAttachment(file);
      setAttachment(encoded);
      if (!title.trim()) {
        setTitle(file.name.replace(/\.[^.]+$/, '') || file.name);
      }
      notify(`Loaded "${file.name}" (${formatBytes(file.size)}) for local encryption`, 'success');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to read file.');
    }
  };

  const handleApplyGeneratedPassword = (generated: string) => {
    const pwField =
      activeDef.fields.find((f) => f.coreProp === 'password') ??
      activeDef.fields.find((f) => f.kind === 'password');
    const targetKey = pwField?.key ?? 'password';
    setFieldValue(targetKey, generated);
    setRevealedKeys((prev) => new Set(prev).add(targetKey));
  };

  const persistTotpOnEdit = React.useCallback(
    async (nextTotp: VaultTotpConfig | null) => {
      if (mode !== 'edit' || !initialItem) return;
      setTotpSaving(true);
      setError(null);
      try {
        await updateItem(
          initialItem.id,
          initialItem.category,
          {
            ...initialItem.secret,
            totp: nextTotp ?? undefined,
          },
          initialItem.itemTotpEnabled ? true : initialItem.isRestricted,
          initialItem.folderId ?? null
        );
        notify(
          nextTotp
            ? 'Two-Factor Code encrypted & saved to this record'
            : 'Two-Factor Code removed & saved',
          'success'
        );
      } catch (err) {
        setError(
          err instanceof Error
            ? `Failed to auto-save 2FA code: ${err.message}. Click "Re-Encrypt & Save" below to retry.`
            : 'Failed to auto-save 2FA code. Click "Re-Encrypt & Save" below to retry.'
        );
      } finally {
        setTotpSaving(false);
      }
    },
    [mode, initialItem, updateItem, notify]
  );

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!title.trim()) {
      setError('Title is required.');
      return;
    }

    // Extract legacy core fields for backward-compatible search/health/table/extension support
    let coreUsername = '';
    let corePassword = '';
    let coreUrl = '';
    let coreNotes = notes;

    for (const def of activeDef.fields) {
      const val = (fields[def.key] ?? '').trim();
      if (def.coreProp === 'username' && !coreUsername && val) coreUsername = val;
      if (def.coreProp === 'password' && !corePassword && fields[def.key]) corePassword = fields[def.key];
      if (def.coreProp === 'url' && !coreUrl && val) coreUrl = val;
      if (def.coreProp === 'notes' && def.key === 'noteContent' && fields[def.key]) {
        coreNotes = fields[def.key];
      }
    }

    // Validate URL fields strictly when provided as http/https URLs
    for (const def of activeDef.fields) {
      if (def.kind === 'url') {
        const val = (fields[def.key] ?? '').trim();
        if (val && !sanitizeExternalUrl(val)) {
          setError(`${def.label} must start with http:// or https://.`);
          return;
        }
      }
    }

    // Clean empty fields to keep ciphertext compact
    const cleanedFields: Record<string, string> = {};
    for (const [k, v] of Object.entries(fields)) {
      if (v && v.length > 0) cleanedFields[k] = v;
    }

    setSubmitting(true);
    try {
      const secret: VaultItemSecret = {
        title: title.trim(),
        username: coreUsername,
        password: corePassword,
        url: coreUrl,
        notes: coreNotes,
        fields: cleanedFields,
        attachment: attachment ?? undefined,
        totp: totpConfig ?? undefined,
      };

      if (mode === 'create') {
        await createItem(category, secret, isRestricted, folderId || null);
        notify(`Encrypted ${activeDef.label} saved to vault`, 'success');
      } else if (initialItem) {
        await updateItem(
          initialItem.id,
          category,
          secret,
          initialItem.itemTotpEnabled ? true : isRestricted,
          folderId || null
        );
        notify('Item re-encrypted with a fresh IV and saved', 'success');
      }
      router.push('/vault');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save encrypted item.');
    } finally {
      setSubmitting(false);
    }
  };

  const renderField = (def: RecordFieldDef) => {
    const spanClass = def.colSpan === 2 ? 'sm:col-span-2' : undefined;
    const val = fields[def.key] ?? '';
    const isRevealed = revealedKeys.has(def.key);

    if (def.kind === 'file') {
      const isImage = attachment?.mimeType?.startsWith('image/');
      return (
        <div key={def.key} className={cn('space-y-2', spanClass)}>
          <Label>{def.label}</Label>
          <label className="flex cursor-pointer flex-col items-center justify-center gap-2 rounded-lg border-2 border-dashed border-border bg-muted/25 px-4 py-6 text-center transition-colors hover:border-primary/60 hover:bg-muted/40">
            <Upload className="h-5 w-5 text-primary" />
            <div className="text-sm font-medium text-foreground">
              {attachment ? `Replace "${attachment.name}"` : `Select ${category === 'photo' ? 'photo' : 'file'} to encrypt`}
            </div>
            <div className="text-xs text-muted-foreground">
              Max {formatBytes(MAX_ATTACHMENT_BYTES)} · Encrypted client-side with AES-256-GCM
            </div>
            <input
              type="file"
              accept={def.accept}
              onChange={handleFileChange}
              className="sr-only"
            />
          </label>
          {attachment && (
            <div className="space-y-2 rounded-md border border-border bg-muted/30 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2 text-xs">
                  <Paperclip className="h-3.5 w-3.5 shrink-0 text-primary" />
                  <span className="truncate font-medium text-foreground">{attachment.name}</span>
                  <span className="text-muted-foreground">({formatBytes(attachment.size)})</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={scanningAttachment}
                    onClick={() => void handleScanAttachment(attachment)}
                    title="Optional safety scan via local Python core before encrypting"
                  >
                    <ShieldAlert className="h-3.5 w-3.5" />
                    <span>{scanningAttachment ? 'Scanning...' : 'Scan'}</span>
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => downloadAttachment(attachment)}
                  >
                    <Download className="h-3.5 w-3.5" />
                    <span>Download</span>
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    onClick={() => {
                      setAttachment(null);
                      setAttachmentScanReport(null);
                    }}
                    className="text-destructive hover:bg-destructive/10"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
              {attachmentScanReport && (
                <div
                  className={cn(
                    'flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs',
                    attachmentScanReport.verdict === 'MALICIOUS'
                      ? 'border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-800/70 dark:bg-rose-950/40 dark:text-rose-200'
                      : attachmentScanReport.verdict === 'SUSPICIOUS' ||
                        attachmentScanReport.verdict === 'CAUTION'
                      ? 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800/70 dark:bg-amber-950/35 dark:text-amber-200'
                      : 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-800/70 dark:bg-emerald-950/35 dark:text-emerald-200'
                  )}
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <Badge
                      variant={
                        attachmentScanReport.verdict === 'MALICIOUS'
                          ? 'destructive'
                          : attachmentScanReport.verdict === 'SAFE'
                          ? 'success'
                          : 'warning'
                      }
                    >
                      {attachmentScanReport.verdict} {attachmentScanReport.riskScore}/100
                    </Badge>
                    <span className="truncate">{attachmentScanReport.summary}</span>
                  </div>
                  <Link href="/scanner" className="shrink-0 font-medium underline">
                    Full Scanner
                  </Link>
                </div>
              )}
              {isImage && (
                <img
                  src={`data:${attachment.mimeType};base64,${attachment.dataBase64}`}
                  alt={attachment.name}
                  className="max-h-56 rounded-md border border-border object-contain"
                />
              )}
            </div>
          )}
        </div>
      );
    }

    if (def.kind === 'textarea') {
      return (
        <div key={def.key} className={cn('space-y-1.5', spanClass)}>
          <div className="flex items-center justify-between">
            <Label htmlFor={`field-${def.key}`}>{def.label}</Label>
            {def.sensitive && (
              <button
                type="button"
                onClick={() => toggleRevealField(def.key)}
                className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
              >
                {isRevealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                <span>{isRevealed ? 'Hide' : 'Show'}</span>
              </button>
            )}
          </div>
          <Textarea
            id={`field-${def.key}`}
            placeholder={def.placeholder}
            value={val}
            onChange={(e) => setFieldValue(def.key, e.target.value)}
            className={cn(
              'min-h-[120px] font-mono text-xs',
              def.sensitive && !isRevealed && val && 'blur-[3px] focus:blur-none'
            )}
          />
        </div>
      );
    }

    if (def.kind === 'password') {
      return (
        <div key={def.key} className={cn('space-y-1.5', spanClass)}>
          <Label htmlFor={`field-${def.key}`}>{def.label}</Label>
          <div className="relative">
            <Input
              id={`field-${def.key}`}
              type={isRevealed ? 'text' : 'password'}
              value={val}
              onChange={(e) => setFieldValue(def.key, e.target.value)}
              placeholder={def.placeholder}
              className="pr-10 font-mono"
              autoComplete="new-password"
            />
            <button
              type="button"
              onClick={() => toggleRevealField(def.key)}
              aria-label={isRevealed ? `Hide ${def.label}` : `Show ${def.label}`}
              className="absolute top-1/2 right-2.5 -translate-y-1/2 text-muted-foreground hover:text-foreground"
            >
              {isRevealed ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>
          {def.coreProp === 'password' && activeDef.showPasswordGenerator && (
            <PasswordStrengthMeter password={val} />
          )}
        </div>
      );
    }

    return (
      <div key={def.key} className={cn('space-y-1.5', spanClass)}>
        <Label htmlFor={`field-${def.key}`}>{def.label}</Label>
        <Input
          id={`field-${def.key}`}
          type={def.kind}
          value={val}
          onChange={(e) => setFieldValue(def.key, e.target.value)}
          placeholder={def.placeholder}
          autoComplete="off"
        />
      </div>
    );
  };

  return (
    <>
    <form onSubmit={handleSubmit} className="grid grid-cols-1 gap-5 xl:grid-cols-3">
      <div className="space-y-5 xl:col-span-2">
        <Card>
          <CardHeader>
            <CardTitle>Record Details</CardTitle>
            <CardDescription>
              All fields and attachments below are encrypted locally with AES-256-GCM before leaving
              your browser. Changing a record type preserves any existing fields at the bottom.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {/* Searchable 20-Type Record Type Selector */}
            <div ref={typeMenuRef} className="relative space-y-1.5">
              <Label>Record Type</Label>
              <button
                type="button"
                onClick={() => setTypeMenuOpen((v) => !v)}
                className="flex h-10 w-full cursor-pointer items-center justify-between gap-2 rounded-md border border-input bg-background px-3 text-sm text-foreground shadow-xs transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <span className="flex min-w-0 items-center gap-2.5">
                  <ActiveIcon className={cn('h-4 w-4 shrink-0', activeDef.colorClass)} />
                  <span className="truncate font-medium">{activeDef.label}</span>
                  <span className="hidden truncate text-xs text-muted-foreground sm:inline">
                    — {activeDef.description}
                  </span>
                </span>
                <ChevronDown
                  className={cn(
                    'h-4 w-4 shrink-0 text-muted-foreground transition-transform',
                    typeMenuOpen && 'rotate-180'
                  )}
                />
              </button>

              {typeMenuOpen && (
                <div className="cyber-panel-elevated absolute left-0 z-40 mt-1.5 w-full rounded-lg p-2">
                  <Input
                    value={typeSearch}
                    onChange={(e) => setTypeSearch(e.target.value)}
                    placeholder="Filter 20 record types..."
                    className="mb-2 h-8"
                    autoFocus
                  />
                  <div className="grid max-h-72 grid-cols-1 gap-1 overflow-y-auto sm:grid-cols-2">
                    {filteredTypes.map((rt) => {
                      const Icon = rt.icon;
                      const selected = rt.id === category;
                      return (
                        <button
                          key={rt.id}
                          type="button"
                          onClick={() => {
                            setCategory(rt.id);
                            setTypeMenuOpen(false);
                            setTypeSearch('');
                          }}
                          className={cn(
                            'flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-sm transition-colors',
                            selected
                              ? 'bg-primary/12 text-primary font-medium'
                              : 'text-foreground hover:bg-muted'
                          )}
                        >
                          <Icon className={cn('h-4 w-4 shrink-0', rt.colorClass)} />
                          <div className="min-w-0">
                            <div className="truncate text-sm leading-tight">{rt.label}</div>
                            <div className="truncate text-[11px] text-muted-foreground">
                              {rt.description}
                            </div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-1.5 sm:col-span-2">
                <Label htmlFor="item-title">Title *</Label>
                <Input
                  id="item-title"
                  placeholder={`e.g., ${activeDef.label} name`}
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  required
                />
              </div>

              {activeDef.fields.map(renderField)}

              {!(mode === 'edit' && initialItem && initialItem.accessRole !== 'OWNER') && (
                <div className="space-y-1.5 sm:col-span-2">
                  <Label htmlFor="item-folder">Folder (Optional)</Label>
                  <select
                    id="item-folder"
                    value={folderId}
                    onChange={(e) => setFolderId(e.target.value)}
                    className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1.5 text-sm text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <option value="">No folder (Root / Unfiled)</option>
                    {folders
                      .filter((f) => f.accessRole !== 'READ' && !f.pendingKeyDecryption)
                      .map((f) => (
                        <option key={f.id} value={f.id}>
                          {f.isShared ? 'Shared: ' : ''}
                          {f.name}
                          {f.accessRole !== 'OWNER' ? ` (${f.accessRole})` : ''}
                        </option>
                      ))}
                  </select>
                </div>
              )}

              {category !== 'note' && (
                <div className="space-y-1.5 sm:col-span-2">
                  <Label htmlFor="item-notes">Notes (Encrypted)</Label>
                  <Textarea
                    id="item-notes"
                    placeholder="Additional details, recovery codes, or instructions..."
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                  />
                </div>
              )}

              {/* Preserved fields when switching from another Record Type */}
              {preservedExtraEntries.length > 0 && (
                <div className="space-y-3 rounded-md border border-amber-200 bg-amber-50/50 p-3.5 sm:col-span-2 dark:border-amber-800/60 dark:bg-amber-950/20">
                  <div className="text-xs font-medium text-amber-900 dark:text-amber-200">
                    Additional Fields (Preserved from previous record type)
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    {preservedExtraEntries.map(([k, v]) => (
                      <div key={k} className="space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <Label className="font-mono text-xs">{k}</Label>
                          <button
                            type="button"
                            onClick={() => {
                              setFields((prev) => {
                                const next = { ...prev };
                                delete next[k];
                                return next;
                              });
                            }}
                            className="text-[11px] text-destructive hover:underline"
                          >
                            Remove
                          </button>
                        </div>
                        <Input
                          value={v}
                          onChange={(e) => setFieldValue(k, e.target.value)}
                          className="font-mono text-xs"
                        />
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Built-In Per-Record Two-Factor Code (Keeper-style: QR Scan / Upload / Manual) */}
              <div className="space-y-2 sm:col-span-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Label>Two-Factor Code</Label>
                  {totpSaving ? (
                    <span className="font-mono text-[11px] text-cyan-600 dark:text-cyan-400">
                      Encrypting &amp; saving…
                    </span>
                  ) : mode === 'create' && totpConfig ? (
                    <span className="font-mono text-[11px] text-amber-600 dark:text-amber-400">
                      Pending — click Encrypt &amp; Save below
                    </span>
                  ) : mode === 'edit' && totpConfig && initialItem?.secret.totp ? (
                    <span className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                      Encrypted &amp; saved
                    </span>
                  ) : null}
                </div>
                {totpConfig ? (
                  <TotpCodeWidget
                    config={totpConfig}
                    label="Two-Factor Code"
                    onEdit={() => setTotpDialogOpen(true)}
                    onRemove={() => {
                      setTotpConfig(null);
                      if (mode === 'edit' && initialItem) {
                        void persistTotpOnEdit(null);
                      } else {
                        notify('Two-Factor Code removed', 'default');
                      }
                    }}
                  />
                ) : (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-dashed border-border bg-muted/20 px-4 py-3">
                    <div className="space-y-0.5">
                      <div className="text-sm font-medium text-foreground">
                        Add your Google, GitHub, or AWS 2FA here
                      </div>
                      <p className="text-xs text-muted-foreground">
                        Scan a QR code, upload a QR screenshot, or enter a secret key manually.
                      </p>
                    </div>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => setTotpDialogOpen(true)}
                    >
                      <ShieldCheck className="h-4 w-4 text-primary" />
                      <span>Add Two-Factor Code</span>
                    </Button>
                  </div>
                )}
              </div>

              <div className="sm:col-span-2">
                <label className="flex cursor-pointer items-start gap-3 rounded-md border border-border bg-muted/25 p-3">
                  <input
                    type="checkbox"
                    checked={initialItem?.itemTotpEnabled ? true : isRestricted}
                    disabled={Boolean(initialItem?.itemTotpEnabled)}
                    onChange={(e) => setIsRestricted(e.target.checked)}
                    className="mt-0.5 h-4 w-4 accent-primary"
                  />
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-1.5 text-sm font-medium text-foreground">
                      <Lock className="h-3.5 w-3.5 text-amber-500" />
                      <span>Restrict this item (Require step-up verification)</span>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {initialItem?.itemTotpEnabled
                        ? 'Dedicated per-item 2FA is active. Remove it from the Vault shield menu to unrestrict.'
                        : 'Keeps secret locked even when vault is open. After saving, you can also attach a dedicated per-item 2FA authenticator.'}
                    </p>
                  </div>
                </label>
              </div>
            </div>

            {error && (
              <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
                {error}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
              <Link href="/vault" className={buttonClasses({ variant: 'outline' })}>
                Cancel
              </Link>
              <Button type="submit" disabled={submitting}>
                <Save className="h-4 w-4" />
                <span>
                  {submitting
                    ? 'Encrypting...'
                    : mode === 'create'
                    ? 'Encrypt & Save'
                    : 'Re-Encrypt & Save'}
                </span>
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="space-y-5">
        {activeDef.showPasswordGenerator && (
          <Card>
            <CardHeader>
              <CardTitle>Password Generator</CardTitle>
              <CardDescription>
                Uses native CSPRNG (<code>crypto.getRandomValues</code>) with zero modulo bias.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <PasswordGeneratorPanel onApply={handleApplyGeneratedPassword} />
            </CardContent>
          </Card>
        )}

        <Card>
          <CardContent className="pt-5">
            <div className="flex items-start gap-2.5 text-xs text-muted-foreground">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-primary" />
              <p className="leading-relaxed">
                Supports all <strong>20 zero-knowledge record types</strong> including encrypted{' '}
                <strong>File Attachments</strong> &amp; <strong>Photos</strong> (up to 1.5 MB).
                Every save generates a fresh random{' '}
                <strong className="text-foreground">12-byte IV</strong> for AES-256-GCM.
              </p>
            </div>
          </CardContent>
        </Card>
      </div>
    </form>

    <AddTwoFactorDialog
      open={totpDialogOpen}
      onOpenChange={setTotpDialogOpen}
      initialConfig={totpConfig}
      defaultIssuer={title}
      defaultAccount={fields.username || fields.email || fields.licensedEmail || ''}
      onAdd={(cfg) => {
        setTotpConfig(cfg);
        if (mode === 'edit' && initialItem) {
          void persistTotpOnEdit(cfg);
        } else {
          notify('Two-Factor Code attached — click Encrypt & Save to persist', 'success');
        }
      }}
    />
    </>
  );
}
