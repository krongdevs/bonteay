'use client';

import * as React from 'react';
import Link from 'next/link';
import {
  FolderOpen,
  Upload,
  Download,
  Trash2,
  Share2,
  RefreshCw,
  Clock,
  AlertTriangle,
  Copy,
  Check,
  Search,
  HardDrive,
} from 'lucide-react';
import { AppShell } from '@/components/layout/AppShell';
import {
  PageShell,
  PageHeader,
  KpiGrid,
  KpiCard,
  FilterBarCard,
  TableCard,
} from '@/components/layout/PageShell';
import { Button, buttonClasses } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input, Label } from '@/components/ui/input';
import { Dialog } from '@/components/ui/dialog';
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
import { getShareOrigin } from '@/lib/config';
import {
  bytesToBase64,
  encryptShareEnvelope,
  generateEphemeralShareKey,
} from '@/lib/crypto';
import { formatBytes } from '@/lib/recordTypes';
import { useToast } from '@/components/ui/toast';
import type { FileStoreSummaryDto, ScanVerdict, StoredFileDto } from '@/lib/types';
import { formatDateTime } from '@/lib/utils';

const MAX_DIRECT_SHARE_BYTES = 1.8 * 1024 * 1024; // Fits cleanly inside 3 MB encrypted share payload

function formatRemaining(expiresAtIso: string): { label: string; urgent: boolean } {
  const diffMs = new Date(expiresAtIso).getTime() - Date.now();
  if (diffMs <= 0) return { label: 'Expiring...', urgent: true };
  const totalHours = Math.floor(diffMs / 3_600_000);
  const days = Math.floor(totalHours / 24);
  const hours = totalHours % 24;
  if (days >= 1) {
    return { label: `${days}d ${hours}h left`, urgent: days < 2 };
  }
  const mins = Math.max(1, Math.floor((diffMs % 3_600_000) / 60_000));
  return { label: `${totalHours}h ${mins}m left`, urgent: true };
}

function verdictBadge(verdict: ScanVerdict | null, score: number | null) {
  if (!verdict) {
    return <Badge variant="default">UNSCANNED</Badge>;
  }
  const variant =
    verdict === 'MALICIOUS'
      ? 'destructive'
      : verdict === 'SAFE'
      ? 'success'
      : 'warning';
  return (
    <Badge variant={variant}>
      {verdict}
      {score !== null ? ` · ${score}` : ''}
    </Badge>
  );
}

export default function FileStorePage() {
  const { session } = useAuth();
  const { notify } = useToast();
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);

  const [summary, setSummary] = React.useState<FileStoreSummaryDto | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [uploading, setUploading] = React.useState(false);
  const [search, setSearch] = React.useState('');
  const [verdictFilter, setVerdictFilter] = React.useState<ScanVerdict | 'ALL'>('ALL');
  const [copiedId, setCopiedId] = React.useState<string | null>(null);

  // Delete confirmation dialog
  const [deleteTarget, setDeleteTarget] = React.useState<StoredFileDto | null>(null);
  const [deleting, setDeleting] = React.useState(false);

  // One-Time Share dialog
  const [shareTarget, setShareTarget] = React.useState<StoredFileDto | null>(null);
  const [shareMaxViews, setShareMaxViews] = React.useState(1);
  const [shareHours, setShareHours] = React.useState(24);
  const [sharePasscode, setSharePasscode] = React.useState('');
  const [creatingShare, setCreatingShare] = React.useState(false);
  const [generatedUrl, setGeneratedUrl] = React.useState<string | null>(null);
  const [copiedShareUrl, setCopiedShareUrl] = React.useState(false);

  const loadFiles = React.useCallback(async () => {
    if (!session?.accessToken) return;
    setLoading(true);
    try {
      const data = await api.listFiles(session.accessToken);
      setSummary(data);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to load File Store', 'error');
    } finally {
      setLoading(false);
    }
  }, [session?.accessToken, notify]);

  React.useEffect(() => {
    void loadFiles();
  }, [loadFiles]);

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !session?.accessToken) return;
    setUploading(true);
    try {
      const stored = await api.uploadFile(session.accessToken, file);
      notify(`Uploaded ${stored.originalFilename} (auto-deletes in 7 days)`, 'success');
      await loadFiles();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Upload failed', 'error');
    } finally {
      setUploading(false);
    }
  };

  const handleDownload = async (file: StoredFileDto) => {
    if (!session?.accessToken) return;
    try {
      const blob = await api.downloadFileBlob(session.accessToken, file.id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = file.originalFilename;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Download failed', 'error');
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget || !session?.accessToken) return;
    setDeleting(true);
    try {
      await api.deleteFile(session.accessToken, deleteTarget.id);
      const shareNote =
        deleteTarget.activeShareCount > 0
          ? ` and destroyed ${deleteTarget.activeShareCount} linked One-Time Share link(s)`
          : '';
      notify(`Deleted ${deleteTarget.originalFilename}${shareNote}`, 'success');
      setDeleteTarget(null);
      await loadFiles();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Delete failed', 'error');
    } finally {
      setDeleting(false);
    }
  };

  const handleOpenShare = (file: StoredFileDto) => {
    if (file.sizeBytes > MAX_DIRECT_SHARE_BYTES) {
      notify(
        'Direct One-Time Share supports files up to 1.8 MB for client-side E2EE encryption.',
        'error'
      );
      return;
    }
    setShareTarget(file);
    setShareMaxViews(1);
    setShareHours(24);
    setSharePasscode('');
    setGeneratedUrl(null);
    setCopiedShareUrl(false);
  };

  const handleCreateFileShare = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!shareTarget || !session?.accessToken) return;
    setCreatingShare(true);
    try {
      const blob = await api.downloadFileBlob(session.accessToken, shareTarget.id);
      const bytes = new Uint8Array(await blob.arrayBuffer());
      const { key, fragmentKey } = await generateEphemeralShareKey();
      const { encryptedData, iv } = await encryptShareEnvelope(
        key,
        {
          title: shareTarget.originalFilename,
          username: '',
          password: '',
          url: '',
          notes: 'Shared from Bonteay File Store (automatically revoked if the source file is deleted or expires).',
          attachment: {
            name: shareTarget.originalFilename,
            mimeType: shareTarget.contentType || 'application/octet-stream',
            size: shareTarget.sizeBytes,
            dataBase64: bytesToBase64(bytes),
          },
        },
        { allowReveal: true, autoWipeSeconds: 300 },
        sharePasscode.trim() || undefined
      );

      const requestedExpiry = Date.now() + shareHours * 3_600_000;
      const fileExpiry = new Date(shareTarget.expiresAt).getTime();
      const effectiveExpiry = new Date(Math.min(requestedExpiry, fileExpiry)).toISOString();

      const created = await api.createShare(session.accessToken, {
        encryptedData,
        iv,
        expiresAt: effectiveExpiry,
        maxViews: shareMaxViews,
        storedFileId: shareTarget.id,
      });

      const shareUrl = `${getShareOrigin()}/share/${created.shareId}#${fragmentKey}`;
      setGeneratedUrl(shareUrl);
      notify('One-Time Share link created & linked to this file', 'success');
      await loadFiles();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to create One-Time Share', 'error');
    } finally {
      setCreatingShare(false);
    }
  };

  const handleCopyHash = async (file: StoredFileDto) => {
    await navigator.clipboard.writeText(file.sha256);
    setCopiedId(file.id);
    window.setTimeout(() => setCopiedId(null), 1500);
  };

  const files = summary?.files ?? [];
  const totalShares = files.reduce((sum, f) => sum + f.activeShareCount, 0);
  const filteredFiles = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return files.filter((f) => {
      if (verdictFilter !== 'ALL' && f.scanVerdict !== verdictFilter) return false;
      if (q && !f.originalFilename.toLowerCase().includes(q) && !f.sha256.includes(q)) {
        return false;
      }
      return true;
    });
  }, [files, search, verdictFilter]);

  return (
    <AppShell requireUnlocked={false}>
      <PageShell tier="workspace">
        <PageHeader
          icon={<FolderOpen className="h-6 w-6" />}
          title="File Store"
          subtitle="ឃ្លាំងឯកសារដាច់ដោយឡែកផ្ទាល់ខ្លួនរបស់អ្នក — ត្រូវបាន encrypt AES-256-GCM លើ disk និងបែងចែកតាម folder របស់ user នីមួយៗ។"
          actions={
            <>
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                onChange={handleUpload}
                aria-label="Upload file to File Store"
              />
              <Button variant="outline" onClick={() => void loadFiles()} disabled={loading}>
                <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
                <span>Refresh</span>
              </Button>
              <Button onClick={() => fileInputRef.current?.click()} disabled={uploading}>
                <Upload className="h-4 w-4" />
                <span>{uploading ? 'Scanning & Uploading...' : 'Upload File'}</span>
              </Button>
            </>
          }
        />

        {/* Mandatory 7-Day Auto-Delete Security Notice */}
        <div className="flex items-start gap-3 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/35 dark:text-amber-100">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" />
          <div className="space-y-0.5 leading-snug">
            <div className="font-semibold">
              ចំណាំសំខាន់៖ ឯកសារទាំងអស់នឹងត្រូវលុបដោយស្វ័យប្រវត្តិក្រោយ 7 ថ្ងៃ (1 សប្តាហ៍)
            </div>
            <p className="text-xs text-amber-900/90 dark:text-amber-200/90">
              All files uploaded to <strong>File Store</strong> are permanently deleted after{' '}
              <strong>{summary?.retentionDays ?? 7} days</strong>. For security, deleting any file
              (manually or automatically) <strong>immediately destroys all linked One-Time Share links</strong>{' '}
              so nobody can open old links.
            </p>
          </div>
        </div>

        <KpiGrid cols={4}>
          <KpiCard
            label="My Stored Files"
            value={files.length}
            meta="Isolated per-user encrypted folder"
            icon={<FolderOpen className="h-4 w-4 text-primary" />}
          />
          <KpiCard
            label="Storage Used"
            value={formatBytes(summary?.totalBytes ?? 0)}
            meta={`Quota: ${formatBytes(summary?.quotaBytes ?? 200 * 1024 * 1024)}`}
            icon={<HardDrive className="h-4 w-4 text-cyan-500" />}
          />
          <KpiCard
            label="Active Linked Shares"
            value={totalShares}
            meta="Auto-destroyed when file is deleted"
            icon={<Share2 className="h-4 w-4 text-amber-500" />}
          />
          <KpiCard
            label="Auto-Delete Policy"
            value={`${summary?.retentionDays ?? 7} Days`}
            valueClassName="text-amber-600 dark:text-amber-400"
            meta="Purged automatically every hour"
            icon={<Clock className="h-4 w-4 text-amber-500" />}
          />
        </KpiGrid>

        <FilterBarCard>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search filename or SHA-256..."
                className="h-9 pl-9"
              />
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {(['ALL', 'SAFE', 'CAUTION', 'SUSPICIOUS'] as const).map((v) => (
                <Button
                  key={v}
                  size="sm"
                  variant={verdictFilter === v ? 'default' : 'outline'}
                  onClick={() => setVerdictFilter(v)}
                >
                  {v}
                </Button>
              ))}
            </div>
          </div>
        </FilterBarCard>

        <TableCard>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>File</TableHead>
                <TableHead>Size</TableHead>
                <TableHead>Scan Status</TableHead>
                <TableHead>One-Time Shares</TableHead>
                <TableHead>Auto-Delete</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-8 text-center text-sm text-muted-foreground">
                    Loading your File Store...
                  </TableCell>
                </TableRow>
              ) : filteredFiles.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-sm text-muted-foreground">
                    No files stored yet. Click <strong>Upload File</strong> to store a file in your
                    private folder (automatically deleted after 7 days).
                  </TableCell>
                </TableRow>
              ) : (
                filteredFiles.map((file) => {
                  const rem = formatRemaining(file.expiresAt);
                  return (
                    <TableRow key={file.id}>
                      <TableCell>
                        <div className="font-medium text-foreground leading-snug">
                          {file.originalFilename}
                        </div>
                        <div className="mt-0.5 flex items-center gap-1.5 font-mono text-[11px] text-muted-foreground">
                          <span title={file.sha256}>{file.sha256.slice(0, 16)}…</span>
                          <button
                            type="button"
                            onClick={() => void handleCopyHash(file)}
                            className="hover:text-foreground"
                            aria-label="Copy SHA-256 hash"
                          >
                            {copiedId === file.id ? (
                              <Check className="h-3 w-3 text-emerald-500" />
                            ) : (
                              <Copy className="h-3 w-3" />
                            )}
                          </button>
                          <span>· {formatDateTime(file.createdAt)}</span>
                        </div>
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs">
                        {formatBytes(file.sizeBytes)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        {verdictBadge(file.scanVerdict, file.scanRiskScore)}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        {file.activeShareCount > 0 ? (
                          <Badge variant="warning">
                            {file.activeShareCount} active
                          </Badge>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell className="whitespace-nowrap">
                        <span
                          className={
                            rem.urgent
                              ? 'font-mono text-xs font-semibold text-rose-600 dark:text-rose-400'
                              : 'font-mono text-xs text-muted-foreground'
                          }
                          title={`Deletes at ${formatDateTime(file.expiresAt)}`}
                        >
                          {rem.label}
                        </span>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center justify-end gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => void handleDownload(file)}
                            title="Download file"
                          >
                            <Download className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => handleOpenShare(file)}
                            title="Create linked One-Time Share"
                          >
                            <Share2 className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-destructive hover:bg-destructive/10"
                            onClick={() => setDeleteTarget(file)}
                            title="Delete file and all linked One-Time Shares"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </TableCard>

        {/* Delete Confirmation Dialog */}
        <Dialog
          open={Boolean(deleteTarget)}
          onOpenChange={(open) => {
            if (!open) setDeleteTarget(null);
          }}
          title="Delete File Permanently?"
          description="This action cannot be undone. Physical file bytes are wiped immediately from your folder."
        >
          {deleteTarget && (
            <div className="space-y-4">
              <div className="rounded-md border border-border bg-muted/40 p-3 text-sm">
                <div className="font-semibold text-foreground">{deleteTarget.originalFilename}</div>
                <div className="mt-1 font-mono text-xs text-muted-foreground">
                  {formatBytes(deleteTarget.sizeBytes)} · SHA-256: {deleteTarget.sha256.slice(0, 16)}…
                </div>
              </div>
              {deleteTarget.activeShareCount > 0 && (
                <div className="rounded-md border border-rose-300 bg-rose-50 px-3 py-2.5 text-xs text-rose-800 dark:border-rose-800/70 dark:bg-rose-950/40 dark:text-rose-200">
                  <strong>Security Cascade:</strong> Deleting this file will also immediately
                  destroy <strong>{deleteTarget.activeShareCount} active One-Time Share link(s)</strong>.
                  Old share links will stop working instantly (404).
                </div>
              )}
              <div className="flex justify-end gap-2">
                <Button variant="outline" onClick={() => setDeleteTarget(null)} disabled={deleting}>
                  Cancel
                </Button>
                <Button
                  variant="destructive"
                  onClick={() => void handleConfirmDelete()}
                  disabled={deleting}
                >
                  <Trash2 className="h-4 w-4" />
                  <span>{deleting ? 'Deleting...' : 'Delete File'}</span>
                </Button>
              </div>
            </div>
          )}
        </Dialog>

        {/* Linked One-Time Share Dialog */}
        <Dialog
          open={Boolean(shareTarget)}
          onOpenChange={(open) => {
            if (!open) {
              setShareTarget(null);
              setGeneratedUrl(null);
            }
          }}
          title="Create Linked One-Time Share"
          description="Decryption key stays exclusively in URL #fragment. Deleting the source file immediately destroys this share link."
        >
          {shareTarget && generatedUrl ? (
            <div className="space-y-4">
              <div className="rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900 dark:border-emerald-800/60 dark:bg-emerald-950/40 dark:text-emerald-200">
                Share link created and linked to <strong>{shareTarget.originalFilename}</strong>.
              </div>
              <div className="flex gap-2">
                <Input readOnly value={generatedUrl} className="font-mono text-xs" />
                <Button
                  variant="outline"
                  onClick={async () => {
                    await navigator.clipboard.writeText(generatedUrl);
                    setCopiedShareUrl(true);
                    notify('Share link copied', 'success');
                    window.setTimeout(() => setCopiedShareUrl(false), 1800);
                  }}
                >
                  {copiedShareUrl ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
                </Button>
              </div>
              <div className="flex justify-end gap-2">
                <Link href="/shares" className={buttonClasses({ variant: 'outline' })}>
                  Manage Shares
                </Link>
                <Button
                  onClick={() => {
                    setShareTarget(null);
                    setGeneratedUrl(null);
                  }}
                >
                  Done
                </Button>
              </div>
            </div>
          ) : shareTarget ? (
            <form onSubmit={handleCreateFileShare} className="space-y-4">
              <div className="rounded-md border border-border bg-muted/40 px-3 py-2 text-sm">
                <strong>{shareTarget.originalFilename}</strong> ({formatBytes(shareTarget.sizeBytes)})
              </div>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="fs-share-views">Max Views</Label>
                  <Input
                    id="fs-share-views"
                    type="number"
                    min={1}
                    max={10}
                    value={shareMaxViews}
                    onChange={(e) => setShareMaxViews(Math.max(1, Number(e.target.value) || 1))}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="fs-share-hours">Expires In (Hours, max 7d)</Label>
                  <Input
                    id="fs-share-hours"
                    type="number"
                    min={1}
                    max={168}
                    value={shareHours}
                    onChange={(e) => setShareHours(Math.min(168, Math.max(1, Number(e.target.value) || 24)))}
                  />
                </div>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="fs-share-passcode">Optional Passcode</Label>
                <Input
                  id="fs-share-passcode"
                  type="password"
                  placeholder="Optional out-of-band PIN"
                  value={sharePasscode}
                  onChange={(e) => setSharePasscode(e.target.value)}
                />
              </div>
              <div className="flex justify-end gap-2">
                <Button type="button" variant="outline" onClick={() => setShareTarget(null)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={creatingShare}>
                  {creatingShare ? 'Encrypting...' : 'Create Share Link'}
                </Button>
              </div>
            </form>
          ) : null}
        </Dialog>
      </PageShell>
    </AppShell>
  );
}
