'use client';

import * as React from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { ShieldCheck, AlertTriangle, Eye, EyeOff, Copy, ExternalLink, Loader2 } from 'lucide-react';
import { api } from '@/lib/api';
import { decryptJson, importEphemeralShareKey } from '@/lib/crypto';
import {
  CLIPBOARD_CLEAR_MS,
  SECRET_REMASK_MS,
  copySecretWithAutoClear,
  sanitizeExternalUrl,
} from '@/lib/security';
import type { VaultItemSecret } from '@/lib/types';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button, buttonClasses } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { useToast } from '@/components/ui/toast';

export default function PublicShareViewerPage() {
  const params = useParams<{ id: string }>();
  const { notify } = useToast();

  const [state, setState] = React.useState<'loading' | 'ready' | 'error'>('loading');
  const [errorMsg, setErrorMsg] = React.useState<string>('');
  const [secret, setSecret] = React.useState<VaultItemSecret | null>(null);
  const [remainingViews, setRemainingViews] = React.useState<number>(0);
  const [showPassword, setShowPassword] = React.useState(false);
  const consumedRef = React.useRef(false);

  React.useEffect(() => {
    if (!showPassword) return;
    const timer = window.setTimeout(() => setShowPassword(false), SECRET_REMASK_MS);
    return () => window.clearTimeout(timer);
  }, [showPassword]);

  React.useEffect(() => {
    // Prevent double-consuming a one-time link under React StrictMode remounts
    if (consumedRef.current) return;
    consumedRef.current = true;

    const rawHash = window.location.hash.replace(/^#/, '').trim();
    const fragmentKey = rawHash.startsWith('key=') ? rawHash.slice(4) : rawHash;

    if (!fragmentKey) {
      setState('error');
      setErrorMsg(
        'Missing decryption key in URL fragment (#...). Make sure you copied the full share link.'
      );
      return;
    }

    // Remove the ephemeral key from the address bar / browser history immediately
    window.history.replaceState(null, '', window.location.pathname);

    (async () => {
      try {
        const key = await importEphemeralShareKey(fragmentKey);
        const payload = await api.consumeShare(params.id);
        const decrypted = await decryptJson<VaultItemSecret>(key, payload.encryptedData, payload.iv);
        setSecret(decrypted);
        setRemainingViews(payload.remainingViews);
        setState('ready');
      } catch (err) {
        setState('error');
        setErrorMsg(
          err instanceof Error
            ? err.message
            : 'Unable to open this share link. It may have expired or already been destroyed.'
        );
      }
    })();
  }, [params.id]);

  const handleCopy = async (val: string, label: string, sensitive = false) => {
    if (sensitive) {
      await copySecretWithAutoClear(val, CLIPBOARD_CLEAR_MS, () => {
        notify(`${label} cleared from clipboard`, 'default');
      });
      notify(`${label} copied (auto-clears in 30s)`, 'success');
    } else {
      await navigator.clipboard.writeText(val);
      notify(`${label} copied`, 'success');
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-background p-6">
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

      <Card className="w-full max-w-lg shadow-lg">
        {state === 'loading' && (
          <CardContent className="flex flex-col items-center gap-3 py-12 text-sm text-muted-foreground">
            <Loader2 className="h-6 w-6 animate-spin text-primary" />
            <span>Fetching ciphertext &amp; decrypting locally...</span>
          </CardContent>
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
              <div className="flex items-center justify-between gap-2">
                <CardTitle>{secret.title}</CardTitle>
                <Badge variant={remainingViews === 0 ? 'destructive' : 'warning'}>
                  {remainingViews === 0
                    ? 'Destroyed on Server'
                    : `${remainingViews} view(s) left`}
                </Badge>
              </div>
              <CardDescription>
                Decrypted exclusively inside your browser using the URL fragment key.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {(() => {
                const safeUrl = sanitizeExternalUrl(secret.url);
                if (!safeUrl) return null;
                return (
                  <div className="space-y-1">
                    <div className="text-xs font-medium text-muted-foreground">Website URL</div>
                    <a
                      href={safeUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 text-sm text-primary hover:underline"
                    >
                      <span>{safeUrl}</span>
                      <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                  </div>
                );
              })()}

              {secret.username && (
                <div className="space-y-1">
                  <div className="text-xs font-medium text-muted-foreground">Username</div>
                  <div className="flex items-center gap-2 rounded-md border border-border bg-muted/40 px-3 py-2">
                    <span className="flex-1 text-sm text-foreground">{secret.username}</span>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-7 w-7"
                      onClick={() => handleCopy(secret.username, 'Username')}
                    >
                      <Copy className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              )}

              {secret.password && (
                <div className="space-y-1">
                  <div className="text-xs font-medium text-muted-foreground">Password / Secret</div>
                  <div className="flex items-center gap-2 rounded-md border border-border bg-muted/40 px-3 py-2">
                    <code className="flex-1 break-all font-mono text-sm text-foreground">
                      {showPassword ? secret.password : '••••••••••••••••'}
                    </code>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-7 w-7"
                      onClick={() => setShowPassword((v) => !v)}
                    >
                      {showPassword ? (
                        <EyeOff className="h-3.5 w-3.5" />
                      ) : (
                        <Eye className="h-3.5 w-3.5" />
                      )}
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-7 w-7"
                      onClick={() => handleCopy(secret.password, 'Secret', true)}
                      title="Copy secret (auto-clears in 30s)"
                    >
                      <Copy className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              )}

              {secret.notes && (
                <div className="space-y-1">
                  <div className="text-xs font-medium text-muted-foreground">Notes</div>
                  <div className="rounded-md border border-border bg-muted/40 px-3 py-2 text-sm whitespace-pre-wrap text-foreground">
                    {secret.notes}
                  </div>
                </div>
              )}

              <div className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-800/60 dark:bg-amber-950/40 dark:text-amber-200">
                Copy any details you need before closing this tab. Refreshing this page will not
                reload a destroyed share.
              </div>
            </CardContent>
          </>
        )}
      </Card>
    </div>
  );
}
