'use client';

import * as React from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import {
  ShieldCheck,
  AlertTriangle,
  Eye,
  EyeOff,
  Copy,
  ExternalLink,
  Loader2,
  Lock,
  Trash2,
  Clock,
  Check,
  Download,
} from 'lucide-react';
import { api } from '@/lib/api';
import {
  decryptShareEnvelope,
  importEphemeralShareKey,
  type DecodedShareEnvelope,
} from '@/lib/crypto';
import {
  CLIPBOARD_CLEAR_MS,
  SECRET_REMASK_MS,
  computeUnlockBackoffSeconds,
  copySecretWithAutoClear,
  sanitizeExternalUrl,
} from '@/lib/security';
import { downloadAttachment, formatBytes } from '@/lib/recordTypes';
import { TotpCodeWidget } from '@/components/security/TotpCodeWidget';
import type { VaultItemSecret } from '@/lib/types';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button, buttonClasses } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input, Label } from '@/components/ui/input';
import { useToast } from '@/components/ui/toast';

type ViewState = 'confirm' | 'loading' | 'passcode' | 'ready' | 'wiped' | 'error';

function formatCountdown(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export default function PublicShareViewerPage() {
  const params = useParams<{ id: string }>();
  const { notify } = useToast();

  const [state, setState] = React.useState<ViewState>('confirm');
  const [errorMsg, setErrorMsg] = React.useState<string>('');
  const [envelope, setEnvelope] = React.useState<DecodedShareEnvelope | null>(null);
  const [secret, setSecret] = React.useState<VaultItemSecret | null>(null);
  const [remainingViews, setRemainingViews] = React.useState<number>(0);
  const [showPassword, setShowPassword] = React.useState(false);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const [wipeSecondsLeft, setWipeSecondsLeft] = React.useState<number>(300);

  // Passcode challenge state (double-encrypted out-of-band PIN)
  const [passcode, setPasscode] = React.useState('');
  const [passcodeError, setPasscodeError] = React.useState<string | null>(null);
  const [passcodeBusy, setPasscodeBusy] = React.useState(false);
  const [failedPasscodeCount, setFailedPasscodeCount] = React.useState(0);
  const [passcodeLockoutSec, setPasscodeLockoutSec] = React.useState(0);

  const fragmentKeyRef = React.useRef<string>('');

  // Step 1: Capture #key strictly client-side and strip it from address bar immediately.
  // DO NOT call api.consumeShare() here — prevents Slack/Teams/Telegram/email preview bots from burning the link!
  React.useEffect(() => {
    if (fragmentKeyRef.current) return;
    const rawHash = window.location.hash.replace(/^#/, '').trim();
    const key = rawHash.startsWith('key=') ? rawHash.slice(4) : rawHash;

    if (!key) {
      setState('error');
      setErrorMsg(
        'Missing decryption key in URL fragment (#...). Make sure you opened the complete share link.'
      );
      return;
    }

    fragmentKeyRef.current = key;
    window.history.replaceState(null, '', window.location.pathname);
  }, []);

  // Auto-re-mask revealed password after 15s (when reveal is allowed)
  React.useEffect(() => {
    if (!showPassword) return;
    const timer = window.setTimeout(() => setShowPassword(false), SECRET_REMASK_MS);
    return () => window.clearTimeout(timer);
  }, [showPassword]);

  // Passcode brute-force backoff timer
  React.useEffect(() => {
    if (passcodeLockoutSec <= 0) return;
    const timer = window.setInterval(() => {
      setPasscodeLockoutSec((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [passcodeLockoutSec]);

  const wipeSecretFromMemory = React.useCallback(() => {
    setSecret(null);
    setEnvelope(null);
    setShowPassword(false);
    setPasscode('');
    fragmentKeyRef.current = '';
    setState('wiped');
  }, []);

  // Auto-wipe decrypted secret from browser RAM when timer expires
  React.useEffect(() => {
    if (state !== 'ready') return;
    const timer = window.setInterval(() => {
      setWipeSecondsLeft((prev) => {
        if (prev <= 1) {
          window.clearInterval(timer);
          wipeSecretFromMemory();
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [state, wipeSecretFromMemory]);

  // Also wipe immediately on tab/window unload
  React.useEffect(() => {
    const onHide = () => {
      setSecret(null);
      setEnvelope(null);
    };
    window.addEventListener('pagehide', onHide);
    return () => window.removeEventListener('pagehide', onHide);
  }, []);

  const handleConfirmOpen = async () => {
    const fragmentKey = fragmentKeyRef.current;
    if (!fragmentKey) {
      setState('error');
      setErrorMsg('Decryption key is no longer available in memory.');
      return;
    }

    setState('loading');
    try {
      const key = await importEphemeralShareKey(fragmentKey);
      const payload = await api.consumeShare(params.id);
      const decoded = await decryptShareEnvelope(key, payload.encryptedData, payload.iv);

      setRemainingViews(payload.remainingViews);
      setWipeSecondsLeft(decoded.policy.autoWipeSeconds);
      setEnvelope(decoded);
      // Discard URL fragment key immediately once outer layer is decrypted
      fragmentKeyRef.current = '';

      if (decoded.passcodeProtected) {
        setState('passcode');
      } else if (decoded.secret) {
        setSecret(decoded.secret);
        setState('ready');
      } else {
        throw new Error('Share payload is empty or corrupted.');
      }
    } catch (err) {
      setState('error');
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Unable to open this share link. It may have expired or already been destroyed.'
      );
    }
  };

  const handlePasscodeSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!envelope?.unlockWithPasscode || passcodeLockoutSec > 0) return;

    setPasscodeBusy(true);
    setPasscodeError(null);
    try {
      const decrypted = await envelope.unlockWithPasscode(passcode);
      setSecret(decrypted);
      setPasscode('');
      setFailedPasscodeCount(0);
      setState('ready');
    } catch (err) {
      const nextCount = failedPasscodeCount + 1;
      setFailedPasscodeCount(nextCount);
      const waitSec = computeUnlockBackoffSeconds(nextCount);
      if (waitSec > 0) setPasscodeLockoutSec(waitSec);
      setPasscodeError(err instanceof Error ? err.message : 'Incorrect passcode.');
    } finally {
      setPasscodeBusy(false);
    }
  };

  const handleCopy = async (val: string, label: string, keyId: string, sensitive = false) => {
    if (sensitive) {
      await copySecretWithAutoClear(val, CLIPBOARD_CLEAR_MS, () => {
        notify(`${label} cleared from clipboard`, 'default');
      });
      notify(`${label} copied (auto-clears in 30s)`, 'success');
    } else {
      await navigator.clipboard.writeText(val);
      notify(`${label} copied`, 'success');
    }
    setCopiedKey(keyId);
    window.setTimeout(() => setCopiedKey((curr) => (curr === keyId ? null : curr)), 1800);
  };

  const allowReveal = Boolean(envelope?.policy.allowReveal);

  return (
    <div className="flex min-h-screen flex-col items-center justify-center p-6">
      <div className="mb-6 flex items-center gap-2.5">
        <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary/15 text-primary">
          <ShieldCheck className="h-5 w-5" />
        </div>
        <div>
          <div className="text-base font-semibold tracking-tight leading-snug">AngkorVault</div>
          <div className="text-xs text-muted-foreground leading-none">
            Zero-Knowledge One-Time Share
          </div>
        </div>
      </div>

      <Card className="w-full max-w-lg overflow-hidden shadow-lg">
        {state === 'confirm' && (
          <>
            <CardHeader>
              <div className="flex items-center justify-between gap-2">
                <CardTitle className="flex items-center gap-2">
                  <Lock className="h-5 w-5 text-primary" />
                  <span>Protected One-Time Secret</span>
                </CardTitle>
                <Badge variant="default">Zero-Knowledge</Badge>
              </div>
              <CardDescription>
                This link is decrypted strictly inside your browser and may self-destruct immediately
                after opening. Click below only when you are ready to receive it.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="rounded-md border border-border bg-muted/40 p-3 text-xs text-muted-foreground space-y-1">
                <div>• The URL fragment decryption key has already been cleared from your address bar.</div>
                <div>• Link preview bots cannot consume this secret automatically.</div>
                <div>• Once opened, copy the secret quickly — it will auto-wipe from browser memory.</div>
              </div>
              <Button className="w-full" size="lg" onClick={() => void handleConfirmOpen()}>
                <ShieldCheck className="h-4 w-4" />
                <span>Open &amp; Decrypt Secure Share</span>
              </Button>
            </CardContent>
          </>
        )}

        {state === 'loading' && (
          <CardContent className="flex flex-col items-center gap-3 py-12 text-sm text-muted-foreground">
            <Loader2 className="h-6 w-6 animate-spin text-primary" />
            <span>Fetching ciphertext &amp; decrypting locally...</span>
          </CardContent>
        )}

        {state === 'passcode' && (
          <>
            <CardHeader>
              <div className="flex items-center justify-between gap-2">
                <CardTitle className="flex items-center gap-2">
                  <Lock className="h-5 w-5 text-amber-500" />
                  <span>Passcode Required</span>
                </CardTitle>
                <Badge variant={remainingViews === 0 ? 'destructive' : 'warning'}>
                  {remainingViews === 0
                    ? 'Destroyed on Server'
                    : `${remainingViews} view(s) left`}
                </Badge>
              </div>
              <CardDescription>
                This secret is protected with a second encryption layer (PBKDF2 600,000 iterations).
                Enter the passcode sent to you separately by the sender.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={handlePasscodeSubmit} className="space-y-4">
                <div className="space-y-1.5">
                  <Label htmlFor="share-passcode">Out-of-Band Passcode / PIN</Label>
                  <Input
                    id="share-passcode"
                    type="password"
                    value={passcode}
                    onChange={(e) => setPasscode(e.target.value)}
                    placeholder="Enter passcode"
                    autoFocus
                    required
                  />
                </div>
                {passcodeError && (
                  <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
                    {passcodeError}
                  </div>
                )}
                <Button
                  type="submit"
                  className="w-full"
                  disabled={passcodeBusy || passcodeLockoutSec > 0}
                >
                  {passcodeBusy ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      <span>Decrypting...</span>
                    </>
                  ) : passcodeLockoutSec > 0 ? (
                    <span>Wait {passcodeLockoutSec}s before retrying</span>
                  ) : (
                    <span>Unlock Secret</span>
                  )}
                </Button>
              </form>
            </CardContent>
          </>
        )}

        {state === 'wiped' && (
          <>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-emerald-600 dark:text-emerald-400">
                <ShieldCheck className="h-5 w-5" />
                <span>Secret Wiped from Memory</span>
              </CardTitle>
              <CardDescription>
                For your security, the decrypted secret has been cleared from this browser tab.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Link href="/" className={buttonClasses({ variant: 'outline', className: 'w-full' })}>
                Go to AngkorVault
              </Link>
            </CardContent>
          </>
        )}

        {state === 'error' && (
          <>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-destructive">
                <AlertTriangle className="h-5 w-5" />
                <span>Share Link Unavailable</span>
              </CardTitle>
              <CardDescription>{errorMsg}</CardDescription>
            </CardHeader>
            <CardContent>
              <Link href="/" className={buttonClasses({ variant: 'outline', className: 'w-full' })}>
                Go to AngkorVault
              </Link>
            </CardContent>
          </>
        )}

        {state === 'ready' && secret && (
          <>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <CardTitle className="min-w-0 truncate">{secret.title}</CardTitle>
                <div className="flex items-center gap-1.5">
                  <Badge variant="outline" className="font-mono">
                    <Clock className="h-3 w-3" />
                    {formatCountdown(wipeSecondsLeft)}
                  </Badge>
                  <Badge variant={remainingViews === 0 ? 'destructive' : 'warning'}>
                    {remainingViews === 0
                      ? 'Destroyed on Server'
                      : `${remainingViews} view(s) left`}
                  </Badge>
                </div>
              </div>
              <CardDescription>
                Decrypted exclusively inside your browser. Auto-wipes from memory when the timer hits 00:00.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {(() => {
                const safeUrl = sanitizeExternalUrl(secret.url);
                if (!safeUrl) return null;
                return (
                  <div className="min-w-0 space-y-1">
                    <div className="text-xs font-medium text-muted-foreground">Website URL</div>
                    <a
                      href={safeUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex max-w-full items-start gap-1.5 break-all text-sm text-primary hover:underline"
                    >
                      <span className="min-w-0 break-all">{safeUrl}</span>
                      <ExternalLink className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    </a>
                  </div>
                );
              })()}

              {secret.username && (
                <div className="space-y-1">
                  <div className="text-xs font-medium text-muted-foreground">Username</div>
                  <div className="flex items-center gap-2 rounded-md border border-border bg-muted/40 px-3 py-2">
                    <span className="min-w-0 flex-1 break-all text-sm text-foreground">
                      {secret.username}
                    </span>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-7 w-7 shrink-0"
                      onClick={() => handleCopy(secret.username, 'Username', 'user')}
                      title="Copy username"
                    >
                      {copiedKey === 'user' ? (
                        <Check className="h-3.5 w-3.5 text-emerald-500" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </Button>
                  </div>
                </div>
              )}

              {secret.password && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="text-xs font-medium text-muted-foreground">Password / Secret</div>
                    {!allowReveal && <Badge variant="success">Copy-Only Mode</Badge>}
                  </div>
                  <div className="flex items-center gap-2 rounded-md border border-border bg-muted/40 px-3 py-2">
                    <code className="min-w-0 flex-1 break-all font-mono text-sm text-foreground">
                      {allowReveal && showPassword ? secret.password : '••••••••••••••••'}
                    </code>
                    {allowReveal && (
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 shrink-0"
                        onClick={() => setShowPassword((v) => !v)}
                        title={showPassword ? 'Hide secret' : 'Show secret (auto-hides in 15s)'}
                      >
                        {showPassword ? (
                          <EyeOff className="h-3.5 w-3.5" />
                        ) : (
                          <Eye className="h-3.5 w-3.5" />
                        )}
                      </Button>
                    )}
                    <Button
                      variant={allowReveal ? 'ghost' : 'default'}
                      size={allowReveal ? 'icon' : 'sm'}
                      className={allowReveal ? 'h-7 w-7 shrink-0' : 'shrink-0'}
                      onClick={() => handleCopy(secret.password, 'Secret', 'secret', true)}
                      title="Copy secret (auto-clears clipboard in 30s)"
                    >
                      {copiedKey === 'secret' ? (
                        <Check className="h-3.5 w-3.5" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      {!allowReveal && <span>Copy</span>}
                    </Button>
                  </div>
                  {!allowReveal && (
                    <p className="text-[11px] text-muted-foreground">
                      On-screen display is disabled by the sender to prevent shoulder-surfing and
                      screenshots. Copied clipboard clears automatically after 30 seconds.
                    </p>
                  )}
                </div>
              )}

              {secret.totp?.secret && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="text-xs font-medium text-muted-foreground">
                      Built-in 2FA Code (TOTP)
                    </div>
                    {!allowReveal && <Badge variant="success">Copy-Only Mode</Badge>}
                  </div>
                  <TotpCodeWidget
                    config={secret.totp}
                    masked={!allowReveal}
                    allowCopyWhenMasked
                    label="Shared 2FA Code"
                  />
                </div>
              )}

              {secret.attachment && (
                <div className="space-y-2 rounded-md border border-border bg-muted/30 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0 text-xs">
                      <div className="truncate font-medium text-foreground">
                        {secret.attachment.name}
                      </div>
                      <div className="text-muted-foreground">
                        {formatBytes(secret.attachment.size)}
                      </div>
                    </div>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        downloadAttachment(secret.attachment!);
                        notify(`Downloaded "${secret.attachment!.name}"`, 'success');
                      }}
                    >
                      <Download className="h-3.5 w-3.5" />
                      <span>Download</span>
                    </Button>
                  </div>
                  {allowReveal && secret.attachment.mimeType?.startsWith('image/') && (
                    <img
                      src={`data:${secret.attachment.mimeType};base64,${secret.attachment.dataBase64}`}
                      alt={secret.attachment.name}
                      className="max-h-56 rounded-md border border-border object-contain"
                    />
                  )}
                </div>
              )}

              {secret.notes && (
                <div className="space-y-1">
                  <div className="text-xs font-medium text-muted-foreground">Notes</div>
                  <div className="rounded-md border border-border bg-muted/40 px-3 py-2 break-words text-sm whitespace-pre-wrap text-foreground">
                    {secret.notes}
                  </div>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-800/60 dark:bg-amber-950/40 dark:text-amber-200">
                <span>Copy any details before closing — refreshing will not reload a destroyed share.</span>
              </div>

              <Button
                variant="outline"
                size="sm"
                className="w-full"
                onClick={wipeSecretFromMemory}
              >
                <Trash2 className="h-3.5 w-3.5 text-destructive" />
                <span>I&apos;m Done — Clear Secret from Memory Now</span>
              </Button>
            </CardContent>
          </>
        )}
      </Card>
    </div>
  );
}
