'use client';

import * as React from 'react';
import { Upload, FileSpreadsheet, ShieldCheck, CheckCircle2 } from 'lucide-react';
import { Dialog } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/input';
import { useVault } from '@/lib/vault';
import { useToast } from '@/components/ui/toast';
import type { VaultCategory, VaultItemSecret } from '@/lib/types';

interface ParsedImportEntry {
  category: VaultCategory;
  secret: VaultItemSecret;
}

/**
 * RFC 4180-compatible CSV parser supporting quoted commas, escaped quotes, and CRLF/LF newlines.
 */
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cell += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(cell);
      cell = '';
    } else if (ch === '\r' && next === '\n') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
      i++;
    } else if (ch === '\n' || ch === '\r') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
    } else {
      cell += ch;
    }
  }

  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }

  return rows.filter((r) => r.some((c) => c.trim().length > 0));
}

function findCol(headers: string[], candidates: string[]): number {
  for (const cand of candidates) {
    const idx = headers.findIndex((h) => h === cand || h.includes(cand));
    if (idx >= 0) return idx;
  }
  return -1;
}

function parsePasswordCsv(rawText: string): ParsedImportEntry[] {
  const rows = parseCsv(rawText.replace(/^\uFEFF/, ''));
  if (rows.length < 2) return [];

  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const titleIdx = findCol(headers, ['name', 'title', 'website', 'account', 'service']);
  const urlIdx = findCol(headers, ['url', 'login_uri', 'uri', 'website', 'site']);
  const userIdx = findCol(headers, ['username', 'login_username', 'login', 'email', 'user']);
  const passIdx = findCol(headers, ['password', 'login_password', 'pass', 'secret']);
  const noteIdx = findCol(headers, ['note', 'notes', 'comment', 'description']);

  const entries: ParsedImportEntry[] = [];
  for (const row of rows.slice(1)) {
    const url = urlIdx >= 0 ? (row[urlIdx] ?? '').trim() : '';
    const username = userIdx >= 0 ? (row[userIdx] ?? '').trim() : '';
    const password = passIdx >= 0 ? (row[passIdx] ?? '') : '';
    const notes = noteIdx >= 0 ? (row[noteIdx] ?? '').trim() : '';
    let title = titleIdx >= 0 ? (row[titleIdx] ?? '').trim() : '';

    if (!title && url) {
      try {
        title = new URL(url).hostname;
      } catch {
        title = url.slice(0, 60);
      }
    }
    if (!title && username) title = username;
    if (!title && !password && !notes) continue;

    entries.push({
      category: password || url ? 'login' : 'note',
      secret: {
        title: title || 'Imported Item',
        url,
        username,
        password,
        notes,
      },
    });
  }
  return entries;
}

export function ImportPasswordsDialog({
  open,
  onOpenChange,
  defaultFolderId,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  defaultFolderId: string | null;
}) {
  const { folders, importItems } = useVault();
  const { notify } = useToast();

  const [parsed, setParsed] = React.useState<ParsedImportEntry[]>([]);
  const [fileName, setFileName] = React.useState<string>('');
  const [folderId, setFolderId] = React.useState<string>(defaultFolderId ?? '');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (open) {
      setFolderId(defaultFolderId ?? '');
      setParsed([]);
      setFileName('');
      setError(null);
    }
  }, [open, defaultFolderId]);

  const handleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    setError(null);
    setParsed([]);
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      setError('File exceeds 5 MB safety limit.');
      return;
    }

    setFileName(file.name);
    try {
      const text = await file.text();
      const entries = parsePasswordCsv(text);
      if (entries.length === 0) {
        setError(
          'No valid password rows found. Export a CSV from Chrome, Edge, Firefox, Bitwarden, 1Password, or Keeper.'
        );
        return;
      }
      setParsed(entries);
    } catch {
      setError('Failed to read CSV file.');
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (parsed.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      const count = await importItems(
        parsed.map((p) => ({ ...p, folderId: folderId || null }))
      );
      notify(`Encrypted & imported ${count} password record(s)`, 'success');
      onOpenChange(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to import passwords.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title="Import My Passwords"
      description="Supports Chrome, Edge, Firefox, Bitwarden, 1Password, and Keeper CSV exports. Every row is parsed and encrypted strictly inside your browser."
    >
      <form onSubmit={handleImport} className="space-y-4">
        <label className="flex cursor-pointer flex-col items-center justify-center gap-2 rounded-lg border-2 border-dashed border-border bg-muted/25 px-4 py-6 text-center transition-colors hover:border-primary/60 hover:bg-muted/40">
          <Upload className="h-6 w-6 text-primary" />
          <div className="text-sm font-medium text-foreground">
            {fileName || 'Select CSV file to import'}
          </div>
          <div className="text-xs text-muted-foreground">
            Max 5 MB · Parsed locally in memory (never uploaded as plaintext)
          </div>
          <input
            type="file"
            accept=".csv,text/csv"
            onChange={handleFile}
            className="sr-only"
          />
        </label>

        {parsed.length > 0 && (
          <div className="flex items-center gap-2.5 rounded-md border border-emerald-200 bg-emerald-50/80 px-3 py-2.5 text-xs text-emerald-900 dark:border-emerald-800/60 dark:bg-emerald-950/30 dark:text-emerald-200">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>
              Ready to encrypt &amp; import{' '}
              <strong className="font-mono">{parsed.length}</strong> record(s) from{' '}
              <strong>{fileName}</strong>. Delete the plaintext CSV from your computer after
              importing.
            </span>
          </div>
        )}

        <div className="space-y-1.5">
          <Label htmlFor="import-folder">Destination Folder (Optional)</Label>
          <select
            id="import-folder"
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

        <div className="flex items-start gap-2 rounded-md border border-border bg-muted/30 px-3 py-2 text-[11px] text-muted-foreground">
          <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" />
          <span>
            Each imported record receives its own random 12-byte IV and is encrypted with your
            in-memory AES-256-GCM Master Key before upload.
          </span>
        </div>

        {error && (
          <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
            {error}
          </div>
        )}

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy || parsed.length === 0}>
            <FileSpreadsheet className="h-4 w-4" />
            <span>
              {busy
                ? 'Encrypting & Importing...'
                : `Import ${parsed.length || ''} Record${parsed.length === 1 ? '' : 's'}`}
            </span>
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
