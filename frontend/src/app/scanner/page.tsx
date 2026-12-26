'use client';

import * as React from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Upload,
  RefreshCw,
  Copy,
  Check,
  AlertTriangle,
  FileArchive,
  Lock,
  FlaskConical,
  Trash2,
} from 'lucide-react';
import { AppShell } from '@/components/layout/AppShell';
import {
  PageShell,
  PageHeader,
  KpiGrid,
  KpiCard,
  TableCard,
} from '@/components/layout/PageShell';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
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
import { formatBytes } from '@/lib/recordTypes';
import type {
  ScanReportDto,
  ScanSeverity,
  ScanVerdict,
  ScannerStatusDto,
} from '@/lib/types';
import { cn } from '@/lib/utils';

// Standard harmless industry antivirus test string (never real malware)
const EICAR_BYTES =
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

const TELEGRAM_RED_FLAGS = [
  {
    en: 'Never open forwarded executables or scripts: .exe, .bat, .cmd, .scr, .vbs, .js, .ps1, .msi, .apk',
    km: 'កុំបើក file ផ្ញើតៗដូចជា .exe, .bat, .cmd, .scr, .vbs, .js, .ps1, .msi, .apk',
  },
  {
    en: 'Watch for double-extension lures like "salary.pdf.exe" or disguised names using Unicode RLO.',
    km: 'ប្រយ័ត្នការបន្លំកន្ទុយពីរជាន់ (ឧ. តារាងប្រាក់ខែ.pdf.exe) ឬ Unicode លាក់កំបាំង។',
  },
  {
    en: 'Be cautious with .zip / .rar archives — especially password-protected ones sent with a password in chat.',
    km: 'ប្រុងប្រយ័ត្នឯកសារ .zip / .rar ជាពិសេស file ជាប់ password ដែលផ្ញើ kèm លេខសម្ងាត់។',
  },
  {
    en: 'Verify urgent financial/payroll files ("តារាងប្រាក់ខែ", "វិក្កយបត្រ") via a direct phone call.',
    km: 'ផ្ទៀងផ្ទាត់ឯកសារបន្ទាន់ ឬតារាងប្រាក់ខែ ដោយទូរស័ព្ទសួរអ្នកផ្ញើផ្ទាល់មុននឹងបើក។',
  },
];

function verdictStyles(verdict: ScanVerdict) {
  switch (verdict) {
    case 'MALICIOUS':
      return {
        border: 'border-rose-300 dark:border-rose-800/70',
        bg: 'bg-rose-50 dark:bg-rose-950/40',
        text: 'text-rose-800 dark:text-rose-200',
        bar: 'bg-rose-500',
        badge: 'destructive' as const,
        Icon: ShieldX,
      };
    case 'SUSPICIOUS':
      return {
        border: 'border-orange-300 dark:border-orange-800/70',
        bg: 'bg-orange-50 dark:bg-orange-950/35',
        text: 'text-orange-800 dark:text-orange-200',
        bar: 'bg-orange-500',
        badge: 'warning' as const,
        Icon: ShieldAlert,
      };
    case 'CAUTION':
      return {
        border: 'border-amber-300 dark:border-amber-800/70',
        bg: 'bg-amber-50 dark:bg-amber-950/35',
        text: 'text-amber-800 dark:text-amber-200',
        bar: 'bg-amber-500',
        badge: 'warning' as const,
        Icon: AlertTriangle,
      };
    default:
      return {
        border: 'border-emerald-300 dark:border-emerald-800/70',
        bg: 'bg-emerald-50 dark:bg-emerald-950/35',
        text: 'text-emerald-800 dark:text-emerald-200',
        bar: 'bg-emerald-500',
        badge: 'success' as const,
        Icon: ShieldCheck,
      };
  }
}

function severityVariant(severity: ScanSeverity) {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'destructive' as const;
  if (severity === 'MEDIUM' || severity === 'LOW') return 'warning' as const;
  return 'default' as const;
}

export default function FileScannerPage() {
  const { session } = useAuth();
  const { notify } = useToast();
  const inputRef = React.useRef<HTMLInputElement | null>(null);

  const [status, setStatus] = React.useState<ScannerStatusDto | null>(null);
  const [statusLoading, setStatusLoading] = React.useState(true);
  const [scanning, setScanning] = React.useState(false);
  const [dragActive, setDragActive] = React.useState(false);
  const [activeReport, setActiveReport] = React.useState<ScanReportDto | null>(null);
  const [lastScannedFile, setLastScannedFile] = React.useState<File | null>(null);
  const [savingToStore, setSavingToStore] = React.useState(false);
  const [history, setHistory] = React.useState<ScanReportDto[]>([]);
  const [copiedHash, setCopiedHash] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const loadStatus = React.useCallback(async () => {
    if (!session?.accessToken) return;
    setStatusLoading(true);
    try {
      const res = await api.getScannerStatus(session.accessToken);
      setStatus(res);
    } catch {
      setStatus(null);
    } finally {
      setStatusLoading(false);
    }
  }, [session?.accessToken]);

  React.useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const maxBytes = status?.maxFileBytes ?? 25 * 1024 * 1024;

  const runScan = React.useCallback(
    async (file: File) => {
      if (!session?.accessToken) return;
      if (file.size === 0) {
        notify('Selected file is empty.', 'error');
        return;
      }
      if (file.size > maxBytes) {
        notify(`File exceeds maximum scan size (${formatBytes(maxBytes)}).`, 'error');
        return;
      }
      setError(null);
      setScanning(true);
      try {
        const report = await api.scanFile(session.accessToken, file);
        setActiveReport(report);
        setLastScannedFile(file);
        setHistory((prev) => [report, ...prev.slice(0, 19)]);
        if (report.verdict === 'MALICIOUS') {
          notify(`Threat detected: ${report.filename} — Do NOT open!`, 'error');
        } else if (report.verdict === 'SUSPICIOUS') {
          notify(`Suspicious indicators found in ${report.filename}`, 'default');
        } else {
          notify(`Scan complete: ${report.verdict}`, 'success');
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Unable to scan file.';
        setError(msg);
        notify(msg, 'error');
      } finally {
        setScanning(false);
      }
    },
    [session?.accessToken, maxBytes, notify]
  );

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (file) void runScan(file);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void runScan(file);
  };

  const handleRunEicarTest = () => {
    const testFile = new File([EICAR_BYTES], 'eicar-telegram-test.txt', {
      type: 'text/plain',
    });
    void runScan(testFile);
  };

  const handleSaveToFileStore = async () => {
    if (!lastScannedFile || !session?.accessToken) return;
    setSavingToStore(true);
    try {
      const saved = await api.uploadFile(session.accessToken, lastScannedFile);
      notify(`Saved ${saved.originalFilename} to File Store (auto-deletes in 7 days)`, 'success');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to save to File Store', 'error');
    } finally {
      setSavingToStore(false);
    }
  };

  const handleCopyHash = async (sha256: string) => {
    await navigator.clipboard.writeText(sha256);
    setCopiedHash(true);
    notify('SHA-256 hash copied', 'success');
    window.setTimeout(() => setCopiedHash(false), 1800);
  };

  const maliciousCount = history.filter((r) => r.verdict === 'MALICIOUS').length;
  const cautionCount = history.filter(
    (r) => r.verdict === 'SUSPICIOUS' || r.verdict === 'CAUTION'
  ).length;
  const activeStyle = activeReport ? verdictStyles(activeReport.verdict) : null;

  return (
    <AppShell requireUnlocked={false}>
      <PageShell tier="workspace">
        <PageHeader
          icon={<ShieldAlert className="h-6 w-6" />}
          title="File & Malware Scanner"
          subtitle="ស្គេនឯកសារការពារមេរោគ និង file ក្លែងបន្លំ (Telegram, .zip, .rar, .exe, .bat, .ps1, .apk) ដោយមិនបើក ឬ run file ឡើយ។"
          badges={
            status?.online ? (
              <Badge variant="success">PYTHON CORE v{status.version} ONLINE</Badge>
            ) : (
              <Badge variant="warning">
                {statusLoading ? 'CHECKING...' : 'SCANNER OFFLINE'}
              </Badge>
            )
          }
          actions={
            <>
              <Button variant="outline" onClick={() => void loadStatus()} disabled={statusLoading}>
                <RefreshCw className={cn('h-4 w-4', statusLoading && 'animate-spin')} />
                <span>Refresh Status</span>
              </Button>
              <Button variant="secondary" onClick={handleRunEicarTest} disabled={scanning}>
                <FlaskConical className="h-4 w-4" />
                <span>Run EICAR Test</span>
              </Button>
            </>
          }
        />

        <KpiGrid cols={4}>
          <KpiCard
            label="Scanned (Session)"
            value={history.length}
            meta="In-memory only — never saved"
            icon={<Upload className="h-4 w-4 text-primary" />}
          />
          <KpiCard
            label="Malicious / Blocked"
            value={maliciousCount}
            valueClassName={maliciousCount > 0 ? 'text-rose-600 dark:text-rose-400' : undefined}
            meta="Do NOT open flagged files"
            icon={<ShieldX className="h-4 w-4 text-rose-500" />}
          />
          <KpiCard
            label="Suspicious / Caution"
            value={cautionCount}
            valueClassName={cautionCount > 0 ? 'text-amber-600 dark:text-amber-400' : undefined}
            meta="Verify sender before opening"
            icon={<AlertTriangle className="h-4 w-4 text-amber-500" />}
          />
          <KpiCard
            label="Active Engines"
            value={status?.online ? status.engines.length : 0}
            meta={
              status?.online
                ? status.engines.join(' · ')
                : 'Start via ./start.sh to boot Python core'
            }
            icon={<ShieldCheck className="h-4 w-4 text-cyan-500" />}
          />
        </KpiGrid>

        <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
          {/* Safe Dropzone */}
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle>Upload File to Inspect Safely</CardTitle>
              <CardDescription>
                Analyzed strictly in memory by the local Python core (max {formatBytes(maxBytes)}).
                Files are never executed, extracted to disk, sent to third parties, or stored.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragActive(true);
                }}
                onDragLeave={() => setDragActive(false)}
                onDrop={handleDrop}
                onClick={() => inputRef.current?.click()}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    inputRef.current?.click();
                  }
                }}
                className={cn(
                  'flex min-h-[180px] cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed p-6 text-center transition-colors',
                  dragActive
                    ? 'border-primary bg-primary/10'
                    : 'border-border bg-muted/20 hover:border-primary/60 hover:bg-muted/40'
                )}
              >
                <input
                  ref={inputRef}
                  type="file"
                  className="hidden"
                  onChange={handleFileChange}
                  aria-label="Choose file to scan"
                />
                <div className="flex h-12 w-12 items-center justify-center rounded-full border border-border bg-card">
                  {scanning ? (
                    <RefreshCw className="h-5 w-5 animate-spin text-primary" />
                  ) : (
                    <Upload className="h-5 w-5 text-primary" />
                  )}
                </div>
                <div className="mt-3 text-sm font-semibold text-foreground leading-snug">
                  {scanning
                    ? 'Scanning file bytes safely in memory...'
                    : 'Drop a suspicious file here, or click to select'}
                </div>
                <p className="mt-1 text-xs text-muted-foreground leading-snug">
                  Supports .exe, .bat, .cmd, .scr, .vbs, .js, .ps1, .msi, .apk, .zip, .rar, .pdf,
                  Office docs &amp; images
                </p>
              </div>

              {error && (
                <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
                  {error}
                </div>
              )}
            </CardContent>
          </Card>

          {/* Telegram Awareness Checklist */}
          <Card>
            <CardHeader>
              <CardTitle>Telegram Safety Red Flags</CardTitle>
              <CardDescription>សញ្ញាគួរឱ្យសង្ស័យ (កុំចុចបើកភ្លាម)</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-xs leading-snug">
              {TELEGRAM_RED_FLAGS.map((item, idx) => (
                <div
                  key={idx}
                  className="rounded-md border border-border bg-muted/30 p-2.5 space-y-1"
                >
                  <div className="font-medium text-foreground">{item.km}</div>
                  <div className="text-muted-foreground">{item.en}</div>
                </div>
              ))}
            </CardContent>
          </Card>
        </div>

        {/* Active Scan Result */}
        {activeReport && activeStyle && (
          <>
            <Card className={cn('border-2', activeStyle.border, activeStyle.bg)}>
              <CardContent className="space-y-4 p-5">
                <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-start">
                  <div className="flex min-w-0 items-start gap-3">
                    <activeStyle.Icon className={cn('mt-0.5 h-7 w-7 shrink-0', activeStyle.text)} />
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant={activeStyle.badge}>{activeReport.verdict}</Badge>
                        <span className="truncate font-mono text-sm font-semibold text-foreground">
                          {activeReport.filename}
                        </span>
                        {lastScannedFile &&
                          activeReport.verdict !== 'MALICIOUS' &&
                          lastScannedFile.name === activeReport.filename && (
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={savingToStore}
                              onClick={() => void handleSaveToFileStore()}
                            >
                              <Upload className="h-3.5 w-3.5" />
                              <span>
                                {savingToStore ? 'Saving...' : 'Save to File Store (7d)'}
                              </span>
                            </Button>
                          )}
                      </div>
                      <p className={cn('text-sm font-medium leading-snug', activeStyle.text)}>
                        {activeReport.summaryKm}
                      </p>
                      <p className="text-xs text-muted-foreground leading-snug">
                        {activeReport.summary}
                      </p>
                    </div>
                  </div>
                  <div className="shrink-0 text-left sm:text-right">
                    <div className="font-mono text-[11px] uppercase tracking-wider text-muted-foreground">
                      Risk Score
                    </div>
                    <div className={cn('font-mono text-3xl font-bold tabular-nums', activeStyle.text)}>
                      {activeReport.riskScore}
                      <span className="text-sm font-normal text-muted-foreground">/100</span>
                    </div>
                  </div>
                </div>

                <div className="h-2.5 w-full overflow-hidden rounded-full bg-background/70">
                  <div
                    className={cn('h-full rounded-full transition-all', activeStyle.bar)}
                    style={{ width: `${Math.max(4, activeReport.riskScore)}%` }}
                  />
                </div>

                <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
                  <div className="rounded-md border border-border bg-card/80 p-2.5">
                    <div className="font-mono text-[10px] uppercase text-muted-foreground">
                      Detected Type
                    </div>
                    <div className="mt-1 font-mono font-semibold text-foreground">
                      {activeReport.detectedType}
                    </div>
                    <div className="truncate text-[11px] text-muted-foreground">
                      {activeReport.detectedMime}
                    </div>
                  </div>
                  <div className="rounded-md border border-border bg-card/80 p-2.5">
                    <div className="font-mono text-[10px] uppercase text-muted-foreground">
                      Size &amp; Speed
                    </div>
                    <div className="mt-1 font-mono font-semibold text-foreground">
                      {formatBytes(activeReport.sizeBytes)}
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      Scanned in {activeReport.scanDurationMs} ms
                    </div>
                  </div>
                  <div className="rounded-md border border-border bg-card/80 p-2.5">
                    <div className="font-mono text-[10px] uppercase text-muted-foreground">
                      Shannon Entropy
                    </div>
                    <div className="mt-1 font-mono font-semibold text-foreground">
                      {activeReport.entropy.toFixed(3)} / 8.000
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      {activeReport.entropy > 7.2 ? 'High (packed/random)' : 'Normal range'}
                    </div>
                  </div>
                  <div className="rounded-md border border-border bg-card/80 p-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[10px] uppercase text-muted-foreground">
                        SHA-256 Hash
                      </span>
                      <button
                        type="button"
                        onClick={() => void handleCopyHash(activeReport.sha256)}
                        className="inline-flex items-center gap-1 text-[11px] text-primary hover:underline"
                      >
                        {copiedHash ? (
                          <Check className="h-3 w-3" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        <span>{copiedHash ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                    <div className="mt-1 truncate font-mono text-[11px] text-foreground" title={activeReport.sha256}>
                      {activeReport.sha256}
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Findings Table */}
            <TableCard>
              <div className="flex items-center justify-between border-b border-border px-4 py-3">
                <div>
                  <h2 className="text-sm font-semibold text-foreground">
                    Detection Findings ({activeReport.findings.length})
                  </h2>
                  <p className="text-xs text-muted-foreground">
                    Engines used: {activeReport.enginesUsed.join(', ')}
                  </p>
                </div>
              </div>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Severity</TableHead>
                    <TableHead>Finding / Rule</TableHead>
                    <TableHead>Details</TableHead>
                    <TableHead>Recommendation</TableHead>
                    <TableHead className="text-right">Impact</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {activeReport.findings.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="py-8 text-center text-sm text-muted-foreground">
                        No suspicious static indicators found in this file.
                      </TableCell>
                    </TableRow>
                  ) : (
                    activeReport.findings.map((f, idx) => (
                      <TableRow key={`${f.code}-${idx}`}>
                        <TableCell className="whitespace-nowrap">
                          <Badge variant={severityVariant(f.severity)}>{f.severity}</Badge>
                        </TableCell>
                        <TableCell>
                          <div className="font-medium text-foreground leading-snug">{f.titleKm}</div>
                          <div className="text-xs text-muted-foreground">{f.title}</div>
                          <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                            {f.code}
                          </div>
                        </TableCell>
                        <TableCell className="max-w-sm text-xs">
                          <div className="text-foreground leading-snug">{f.detailKm}</div>
                          <div className="mt-0.5 text-muted-foreground">{f.detail}</div>
                        </TableCell>
                        <TableCell className="max-w-xs text-xs">
                          <div className="text-foreground leading-snug">{f.recommendationKm}</div>
                          <div className="mt-0.5 text-muted-foreground">{f.recommendation}</div>
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs font-semibold tabular-nums">
                          +{f.scoreImpact}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </TableCard>

            {/* Archive Entries Preview */}
            {activeReport.archiveEntries.length > 0 && (
              <TableCard>
                <div className="flex items-center gap-2 border-b border-border px-4 py-3">
                  <FileArchive className="h-4 w-4 text-primary" />
                  <div>
                    <h2 className="text-sm font-semibold text-foreground">
                      Archive Contents Inspected ({activeReport.archiveEntries.length})
                    </h2>
                    <p className="text-xs text-muted-foreground">
                      Read safely in memory — nothing was extracted to disk.
                    </p>
                  </div>
                </div>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Entry Name</TableHead>
                      <TableHead>Size</TableHead>
                      <TableHead>Compressed</TableHead>
                      <TableHead>Flags</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {activeReport.archiveEntries.slice(0, 100).map((entry, idx) => (
                      <TableRow key={`${entry.name}-${idx}`}>
                        <TableCell className="font-mono text-xs break-all">{entry.name}</TableCell>
                        <TableCell className="whitespace-nowrap font-mono text-xs">
                          {entry.size > 0 ? formatBytes(entry.size) : '—'}
                        </TableCell>
                        <TableCell className="whitespace-nowrap font-mono text-xs">
                          {entry.compressedSize > 0 ? formatBytes(entry.compressedSize) : '—'}
                        </TableCell>
                        <TableCell className="whitespace-nowrap">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {entry.isDangerous && (
                              <Badge variant="destructive">
                                {entry.reason || 'DANGEROUS'}
                              </Badge>
                            )}
                            {entry.isEncrypted && (
                              <Badge variant="warning">
                                <Lock className="mr-1 h-3 w-3" />
                                ENCRYPTED
                              </Badge>
                            )}
                            {!entry.isDangerous && !entry.isEncrypted && (
                              <Badge variant="default">OK</Badge>
                            )}
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TableCard>
            )}
          </>
        )}

        {/* Session Scan History */}
        {history.length > 0 && (
          <TableCard>
            <div className="flex items-center justify-between border-b border-border px-4 py-3">
              <div>
                <h2 className="text-sm font-semibold text-foreground">
                  Session Scan History ({history.length})
                </h2>
                <p className="text-xs text-muted-foreground">
                  Cleared automatically when you close or refresh this tab.
                </p>
              </div>
              <Button variant="ghost" size="sm" onClick={() => setHistory([])}>
                <Trash2 className="h-3.5 w-3.5" />
                <span>Clear</span>
              </Button>
            </div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>File</TableHead>
                  <TableHead>Detected Type</TableHead>
                  <TableHead>Size</TableHead>
                  <TableHead>Score</TableHead>
                  <TableHead>Verdict</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {history.map((item, idx) => {
                  const st = verdictStyles(item.verdict);
                  return (
                    <TableRow key={`${item.sha256}-${idx}`}>
                      <TableCell className="font-mono text-xs">{item.filename}</TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {item.detectedType}
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs">
                        {formatBytes(item.sizeBytes)}
                      </TableCell>
                      <TableCell className="font-mono text-xs font-semibold tabular-nums">
                        {item.riskScore}/100
                      </TableCell>
                      <TableCell>
                        <Badge variant={st.badge}>{item.verdict}</Badge>
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => setActiveReport(item)}
                        >
                          View Report
                        </Button>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </TableCard>
        )}
      </PageShell>
    </AppShell>
  );
}
