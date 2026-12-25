'use client';

import * as React from 'react';
import { useRouter } from 'next/navigation';
import { Lock, ShieldCheck, Eye, EyeOff, LogOut, Loader2 } from 'lucide-react';
import { useAuth } from '@/lib/auth';
import { useVault } from '@/lib/vault';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input, Label } from '@/components/ui/input';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { PasswordStrengthMeter } from '@/components/PasswordGeneratorPanel';
import { computeUnlockBackoffSeconds } from '@/lib/security';

export default function UnlockPage() {
  const router = useRouter();
  const { session, ready, signOut } = useAuth();
  const { profile, profileState, isUnlocked, refreshProfile, initializeVault, unlockVault, lockVault } =
    useVault();

  const [masterPassword, setMasterPassword] = React.useState('');
  const [confirmPassword, setConfirmPassword] = React.useState('');
  const [showPw, setShowPw] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [failedAttempts, setFailedAttempts] = React.useState(0);
  const [lockoutSeconds, setLockoutSeconds] = React.useState(0);

  React.useEffect(() => {
    if (lockoutSeconds <= 0) return;
    const id = window.setInterval(() => {
      setLockoutSeconds((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => window.clearInterval(id);
  }, [lockoutSeconds]);

  React.useEffect(() => {
    if (!ready) return;
    if (!session) {
      router.replace('/');
      return;
    }
    if (isUnlocked) {
      router.replace('/vault');
      return;
    }
    if (profileState === 'unknown') {
      refreshProfile().catch((err) => {
        setError(err instanceof Error ? err.message : 'Unable to reach vault API.');
      });
    }
  }, [ready, session, isUnlocked, profileState, refreshProfile, router]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (lockoutSeconds > 0) return;
    setError(null);

    if (profileState === 'uninitialized') {
      if (masterPassword.length < 10) {
        setError('Master Password must be at least 10 characters.');
        return;
      }
      if (masterPassword !== confirmPassword) {
        setError('Master Passwords do not match.');
        return;
      }
    }

    setBusy(true);
    try {
      if (profileState === 'uninitialized') {
        await initializeVault(masterPassword);
      } else {
        await unlockVault(masterPassword);
      }
      setFailedAttempts(0);
      setLockoutSeconds(0);
      setMasterPassword('');
      setConfirmPassword('');
      router.push('/vault');
    } catch (err) {
      if (profileState !== 'uninitialized') {
        const nextFailed = failedAttempts + 1;
        setFailedAttempts(nextFailed);
        const waitSec = computeUnlockBackoffSeconds(nextFailed);
        if (waitSec > 0) {
          setLockoutSeconds(waitSec);
        }
      }
      setError(err instanceof Error ? err.message : 'Failed to unlock vault.');
    } finally {
      setBusy(false);
    }
  };

  const handleSignOut = async () => {
    await signOut(() => lockVault());
    router.push('/');
  };

  if (!ready || !session) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background">
        <Loader2 className="h-5 w-5 animate-spin text-primary" />
      </div>
    );
  }

  const isInit = profileState === 'uninitialized';

  return (
    <div className="flex min-h-screen items-center justify-center bg-background p-6">
      <Card className="w-full max-w-md shadow-lg">
        <CardHeader className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/15 text-primary">
              <Lock className="h-5 w-5" />
            </div>
            <Badge variant={session.mode === 'dev' ? 'warning' : 'success'}>
              {session.mode === 'dev' ? 'Dev SSO' : 'AngkorGate'}
            </Badge>
          </div>
          <CardTitle className="text-xl">
            {isInit ? 'Create Your Master Password' : 'Unlock Your Vault'}
          </CardTitle>
          <CardDescription>
            Signed in as <strong className="text-foreground">{session.email}</strong>.{' '}
            {isInit
              ? 'This password derives your AES-256-GCM key locally. We never store or transmit it.'
              : 'Enter your Master Password to derive your encryption key locally in browser memory.'}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {profileState === 'loading' || profileState === 'unknown' || profileState === 'error' ? (
            <div className="flex flex-col items-center gap-3 py-6 text-sm text-muted-foreground">
              {error || profileState === 'error' ? (
                <>
                  <div className="w-full rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
                    {error ?? 'Unable to reach vault API.'}
                  </div>
                  <div className="flex w-full items-center gap-2">
                    <Button
                      variant="outline"
                      className="flex-1"
                      onClick={() => {
                        setError(null);
                        refreshProfile().catch((err) =>
                          setError(err instanceof Error ? err.message : 'Unable to reach vault API.')
                        );
                      }}
                    >
                      Retry
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      className="flex-1"
                      onClick={handleSignOut}
                    >
                      <LogOut className="h-3.5 w-3.5" />
                      <span>Sign out</span>
                    </Button>
                  </div>
                </>
              ) : (
                <>
                  <Loader2 className="h-5 w-5 animate-spin text-primary" />
                  <span>Loading KDF parameters...</span>
                </>
              )}
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              <div className="space-y-1.5">
                <Label htmlFor="master-password">Master Password</Label>
                <div className="relative">
                  <Input
                    id="master-password"
                    type={showPw ? 'text' : 'password'}
                    value={masterPassword}
                    onChange={(e) => setMasterPassword(e.target.value)}
                    placeholder={isInit ? 'Choose a strong passphrase' : 'Enter your Master Password'}
                    className="pr-10"
                    autoFocus
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw((v) => !v)}
                    aria-label={showPw ? 'Hide password' : 'Show password'}
                    className="absolute top-1/2 right-2.5 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  >
                    {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
                {isInit && <PasswordStrengthMeter password={masterPassword} />}
              </div>

              {isInit && (
                <div className="space-y-1.5">
                  <Label htmlFor="confirm-master-password">Confirm Master Password</Label>
                  <Input
                    id="confirm-master-password"
                    type={showPw ? 'text' : 'password'}
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Re-enter Master Password"
                    required
                  />
                </div>
              )}

              {!isInit && profile && (
                <div className="flex items-center gap-2 rounded-md border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
                  <ShieldCheck className="h-4 w-4 shrink-0 text-primary" />
                  <span>
                    PBKDF2-SHA256 ·{' '}
                    <strong className="font-mono text-foreground">
                      {profile.kdfIterations.toLocaleString()}
                    </strong>{' '}
                    iterations
                  </span>
                </div>
              )}

              {isInit && (
                <div className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-800/60 dark:bg-amber-950/40 dark:text-amber-200">
                  Zero-knowledge guarantee: If you lose your Master Password, nobody — not AngkorGate
                  or AngkorVault — can recover your encrypted data.
                </div>
              )}

              {error && (
                <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
                  {error}
                </div>
              )}

              <Button type="submit" className="w-full" size="lg" disabled={busy || lockoutSeconds > 0}>
                {busy ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    <span>Deriving AES-256 Key...</span>
                  </>
                ) : lockoutSeconds > 0 ? (
                  <span>Wait {lockoutSeconds}s before retrying</span>
                ) : (
                  <span>{isInit ? 'Initialize & Unlock Vault' : 'Unlock Vault'}</span>
                )}
              </Button>

              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="w-full"
                onClick={handleSignOut}
              >
                <LogOut className="h-3.5 w-3.5" />
                <span>Sign out</span>
              </Button>
            </form>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
