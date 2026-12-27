'use client';

import * as React from 'react';
import { useRouter } from 'next/navigation';
import { Lock, ShieldCheck, Eye, EyeOff, LogOut, Loader2, ArrowLeft } from 'lucide-react';
import { useAuth } from '@/lib/auth';
import { useVault, Vault2faRequiredError } from '@/lib/vault';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input, Label } from '@/components/ui/input';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { PasswordStrengthMeter } from '@/components/vault/PasswordGeneratorPanel';
import { computeUnlockBackoffSeconds } from '@/lib/security';

export default function UnlockPage() {
  const router = useRouter();
  const { session, ready, signOut } = useAuth();
  const { profile, profileState, isUnlocked, refreshProfile, initializeVault, unlockVault, lockVault } =
    useVault();

  const [step, setStep] = React.useState<'password' | 'totp'>('password');
  const [masterPassword, setMasterPassword] = React.useState('');
  const [confirmPassword, setConfirmPassword] = React.useState('');
  const [totpCode, setTotpCode] = React.useState('');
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
        const msg = err instanceof Error ? err.message : 'Unable to reach vault API.';
        if (/401|bearer token|unauthorized/i.test(msg)) {
          setError(
            `${msg} Your AngkorGate session token could not be verified by Bonteay — click Sign out and sign in again.`
          );
        } else {
          setError(msg);
        }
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
        await unlockVault(masterPassword, step === 'totp' ? totpCode : undefined);
      }
      setFailedAttempts(0);
      setLockoutSeconds(0);
      setMasterPassword('');
      setConfirmPassword('');
      setTotpCode('');
      router.push('/vault');
    } catch (err) {
      if (err instanceof Vault2faRequiredError) {
        setStep('totp');
        setError(null);
      } else {
        if (profileState !== 'uninitialized') {
          const nextFailed = failedAttempts + 1;
          setFailedAttempts(nextFailed);
          const waitSec = computeUnlockBackoffSeconds(nextFailed);
          if (waitSec > 0) {
            setLockoutSeconds(waitSec);
          }
        }
        setError(err instanceof Error ? err.message : 'Failed to unlock vault.');
      }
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
    <div className="flex min-h-screen items-center justify-center p-6">
      <Card className="w-full max-w-md">
        <CardHeader className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/15 text-primary">
              {step === 'totp' ? <ShieldCheck className="h-5 w-5" /> : <Lock className="h-5 w-5" />}
            </div>
            <div className="flex items-center gap-1.5">
              {profile?.totpEnabled && (
                <Badge variant="default">2FA Protected</Badge>
              )}
              <Badge variant={session.mode === 'dev' ? 'warning' : 'success'}>
                {session.mode === 'dev' ? 'Dev SSO' : 'AngkorGate'}
              </Badge>
            </div>
          </div>
          <CardTitle className="text-xl">
            {isInit
              ? 'Create Your Master Password'
              : step === 'totp'
              ? 'Two-Factor Verification'
              : 'Unlock Your Vault'}
          </CardTitle>
          <CardDescription>
            Signed in as <strong className="text-foreground">{session.email}</strong>.{' '}
            {isInit
              ? 'This password derives your AES-256-GCM key locally. We never store or transmit it.'
              : step === 'totp'
              ? 'Enter the 6-digit code from your authenticator app or a single-use recovery code.'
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
              {step === 'password' ? (
                <>
                  <div className="space-y-1.5">
                    <Label htmlFor="master-password">Master Password</Label>
                    <div className="relative">
                      <Input
                        id="master-password"
                        type={showPw ? 'text' : 'password'}
                        value={masterPassword}
                        onChange={(e) => setMasterPassword(e.target.value)}
                        placeholder={
                          isInit ? 'Choose a strong passphrase' : 'Enter your Master Password'
                        }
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
                      <Label htmlFor="confirm-password">Confirm Master Password</Label>
                      <Input
                        id="confirm-password"
                        type={showPw ? 'text' : 'password'}
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        placeholder="Re-enter your Master Password"
                        required
                      />
                    </div>
                  )}
                </>
              ) : (
                <div className="space-y-2">
                  <Label htmlFor="vault-totp-code">Authenticator or Recovery Code</Label>
                  <Input
                    id="vault-totp-code"
                    inputMode="text"
                    autoComplete="one-time-code"
                    placeholder="123456 or ABCD-EFGH"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    className="text-center font-mono text-lg tracking-[0.2em]"
                    autoFocus
                    required
                  />
                  <button
                    type="button"
                    onClick={() => {
                      setStep('password');
                      setTotpCode('');
                      setError(null);
                    }}
                    className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
                  >
                    <ArrowLeft className="h-3 w-3" />
                    <span>Back to Master Password</span>
                  </button>
                </div>
              )}

              {error && (
                <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
                  {error}
                </div>
              )}

              <Button type="submit" className="w-full" disabled={busy || lockoutSeconds > 0}>
                {busy ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    <span>{isInit ? 'Initializing...' : 'Verifying...'}</span>
                  </>
                ) : lockoutSeconds > 0 ? (
                  <span>Wait {lockoutSeconds}s</span>
                ) : (
                  <span>
                    {isInit
                      ? 'Initialize Zero-Knowledge Vault'
                      : step === 'totp'
                      ? 'Verify & Unlock Vault'
                      : profile?.totpEnabled
                      ? 'Continue to 2FA Verification'
                      : 'Unlock Vault'}
                  </span>
                )}
              </Button>

              <div className="flex items-center justify-between pt-2 text-xs text-muted-foreground">
                <span>
                  PBKDF2 SHA-256 ·{' '}
                  {(profile?.kdfIterations ?? 600_000).toLocaleString()} iterations
                </span>
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="inline-flex items-center gap-1 hover:text-foreground"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  <span>Sign out</span>
                </button>
              </div>
            </form>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
