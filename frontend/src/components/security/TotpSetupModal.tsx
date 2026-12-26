'use client';

import * as React from 'react';
import QRCode from 'qrcode';
import { Check, Copy, Download, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input, Label } from '@/components/ui/input';
import { Dialog } from '@/components/ui/dialog';
import type { TotpSetupDto } from '@/lib/types';

export function QrCodePreview({ otpauthUri }: { otpauthUri: string }) {
  const [dataUrl, setDataUrl] = React.useState<string | null>(null);

  React.useEffect(() => {
    let active = true;
    QRCode.toDataURL(otpauthUri, {
      width: 200,
      margin: 2,
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then((url) => {
        if (active) setDataUrl(url);
      })
      .catch(() => {
        if (active) setDataUrl(null);
      });
    return () => {
      active = false;
    };
  }, [otpauthUri]);

  if (!dataUrl) {
    return (
      <div className="flex h-[200px] w-[200px] items-center justify-center rounded-lg border border-border bg-muted/40 text-xs text-muted-foreground">
        Generating QR...
      </div>
    );
  }

  return (
    <img
      src={dataUrl}
      alt="Authenticator QR code"
      width={200}
      height={200}
      className="rounded-lg border border-border bg-white p-1"
    />
  );
}

export function TotpSetupDialog({
  open,
  onOpenChange,
  title,
  description,
  setup,
  recoveryCodes,
  verifying,
  error,
  onVerify,
  onDone,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  setup: TotpSetupDto | null;
  recoveryCodes?: string[] | null;
  verifying: boolean;
  error: string | null;
  onVerify: (code: string) => void | Promise<void>;
  onDone: () => void;
}) {
  const [code, setCode] = React.useState('');
  const [copiedSecret, setCopiedSecret] = React.useState(false);
  const [copiedRecovery, setCopiedRecovery] = React.useState(false);

  React.useEffect(() => {
    if (!open) {
      setCode('');
      setCopiedSecret(false);
      setCopiedRecovery(false);
    }
  }, [open]);

  const copySecret = async () => {
    if (!setup?.secret) return;
    await navigator.clipboard.writeText(setup.secret);
    setCopiedSecret(true);
    window.setTimeout(() => setCopiedSecret(false), 1800);
  };

  const copyRecovery = async () => {
    if (!recoveryCodes?.length) return;
    await navigator.clipboard.writeText(recoveryCodes.join('\n'));
    setCopiedRecovery(true);
    window.setTimeout(() => setCopiedRecovery(false), 1800);
  };

  const downloadRecovery = () => {
    if (!recoveryCodes?.length) return;
    const content = [
      'AngkorVault Emergency Recovery Codes',
      'Store these codes safely offline. Each code can be used ONCE.',
      '',
      ...recoveryCodes,
      '',
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'angkorvault-recovery-codes.txt';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange} title={title} description={description}>
      {recoveryCodes && recoveryCodes.length > 0 ? (
        <div className="space-y-4">
          <div className="flex items-start gap-2.5 rounded-md border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-900 dark:border-emerald-800/60 dark:bg-emerald-950/40 dark:text-emerald-200">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" />
            <div>
              <strong>Save your single-use recovery codes now.</strong> They will not be shown again.
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 rounded-md border border-border bg-muted/40 p-3 font-mono text-xs">
            {recoveryCodes.map((rc) => (
              <div
                key={rc}
                className="rounded border border-border bg-background px-2 py-1.5 text-center font-semibold tracking-wider"
              >
                {rc}
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={copyRecovery}>
              {copiedRecovery ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              <span>{copiedRecovery ? 'Copied' : 'Copy all'}</span>
            </Button>
            <Button type="button" variant="outline" size="sm" onClick={downloadRecovery}>
              <Download className="h-3.5 w-3.5" />
              <span>Download .txt</span>
            </Button>
            <Button type="button" className="ml-auto" onClick={onDone}>
              I have saved them
            </Button>
          </div>
        </div>
      ) : setup ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void onVerify(code);
          }}
          className="space-y-4"
        >
          <div className="flex flex-col items-center gap-3 rounded-lg border border-border bg-muted/30 p-4">
            <QrCodePreview otpauthUri={setup.otpauthUri} />
            <div className="w-full space-y-1 text-center">
              <div className="text-[11px] font-medium text-muted-foreground">
                Or enter this secret manually in your authenticator app:
              </div>
              <div className="flex items-center justify-center gap-1.5">
                <code className="rounded bg-background px-2.5 py-1 font-mono text-xs font-semibold tracking-wider text-foreground border border-border">
                  {setup.secret}
                </code>
                <Button type="button" variant="ghost" size="icon" className="h-7 w-7" onClick={copySecret}>
                  {copiedSecret ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                </Button>
              </div>
              <div className="text-[10px] text-muted-foreground">
                QR generated locally in your browser — secret never leaves this device to third-party QR APIs.
              </div>
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="totp-verify-code">6-digit code from Authenticator</Label>
            <Input
              id="totp-verify-code"
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="123456"
              maxLength={8}
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              className="text-center font-mono text-lg tracking-[0.35em]"
              autoFocus
              required
            />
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
            <Button type="submit" disabled={verifying || code.length !== 6}>
              {verifying ? 'Verifying...' : 'Verify & Activate'}
            </Button>
          </div>
        </form>
      ) : null}
    </Dialog>
  );
}
