'use client';

import * as React from 'react';
import { useRouter } from 'next/navigation';
import { ShieldCheck, Lock, KeyRound, Share2, Sun, Moon, LogIn } from 'lucide-react';
import { useAuth } from '@/lib/auth';
import { useTheme } from '@/components/layout/ThemeProvider';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input, Label } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';

export default function LandingPage() {
  const router = useRouter();
  const { session, ready, devStatus, oidcAvailable, signInWithAngkorGate, signInDev } = useAuth();
  const { theme, toggleTheme } = useTheme();

  const [devEmail, setDevEmail] = React.useState('piko@angkorvault.local');
  const [devAdmin, setDevAdmin] = React.useState(true);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (ready && session) {
      router.replace('/unlock');
    }
  }, [ready, session, router]);

  const handleOidc = async () => {
    setError(null);
    setLoading(true);
    try {
      await signInWithAngkorGate();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to start AngkorGate SSO sign-in.');
      setLoading(false);
    }
  };

  const handleDevLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const roles = devAdmin ? ['USER', 'ADMIN'] : ['USER'];
      await signInDev(devEmail, roles);
      router.push('/unlock');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Dev sign-in failed.');
      setLoading(false);
    }
  };

  return (
    <div className="relative flex min-h-screen flex-col">
      <header className="sticky top-0 z-20 flex h-14 items-center justify-between border-b border-border bg-card px-6">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-md border border-emerald-500/40 bg-emerald-500/10 text-primary">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div className="flex items-center gap-2">
            <span className="text-sm font-bold tracking-tight">AngkorVault</span>
            <span className="hidden rounded border border-border bg-muted/60 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-muted-foreground sm:inline">
              Zero-Knowledge Console
            </span>
          </div>
        </div>
        <Button
          variant="outline"
          size="icon"
          onClick={toggleTheme}
          aria-label="Toggle color theme"
        >
          {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </Button>
      </header>

      <main className="flex flex-1 items-center justify-center p-6">
        <div className="grid w-full max-w-5xl grid-cols-1 gap-8 lg:grid-cols-12 lg:items-center">
          <div className="space-y-6 lg:col-span-7">
            <Badge variant="success">AES-256-GCM · PBKDF2 600,000 Iterations · AngkorGate SSO</Badge>
            <h1 className="text-3xl font-bold tracking-tight text-foreground leading-tight sm:text-4xl">
              Your identity lives in AngkorGate. Your secrets never leave your browser.
            </h1>
            <p className="text-base text-muted-foreground leading-relaxed">
              AngkorVault strictly separates authentication from encryption. Every password, card,
              and note is encrypted client-side using the native Web Crypto API before touching the
              Spring Boot backend.
            </p>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <Card className="p-3.5">
                <Lock className="mb-2 h-4 w-4 text-primary" />
                <div className="text-sm font-semibold">Memory-Only Key</div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Master Key is non-extractable and cleared on lock, refresh, or idle timeout.
                </p>
              </Card>
              <Card className="p-3.5">
                <KeyRound className="mb-2 h-4 w-4 text-primary" />
                <div className="text-sm font-semibold">Fresh 12-Byte IV</div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Unique random initialization vector generated for every create and update.
                </p>
              </Card>
              <Card className="p-3.5">
                <Share2 className="mb-2 h-4 w-4 text-primary" />
                <div className="text-sm font-semibold">Fragment-Key Shares</div>
                <p className="mt-1 text-xs text-muted-foreground">
                  One-time share keys reside solely in <code>#fragment</code> — never sent to server.
                </p>
              </Card>
            </div>
          </div>

          <div className="lg:col-span-5">
            <Card className="shadow-lg">
              <CardHeader>
                <CardTitle>Sign in to AngkorVault</CardTitle>
                <CardDescription>
                  Authenticate first, then unlock your zero-knowledge vault locally.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <Button
                  className="w-full"
                  size="lg"
                  disabled={loading || !oidcAvailable}
                  onClick={handleOidc}
                >
                  <LogIn className="h-4 w-4" />
                  <span>Sign in with AngkorGate SSO</span>
                </Button>
                {!oidcAvailable && (
                  <p className="text-xs text-muted-foreground">
                    Configure <code>NEXT_PUBLIC_OIDC_AUTHORITY</code> in{' '}
                    <code>.env.local</code> to enable live AngkorGate PKCE login.
                  </p>
                )}

                {devStatus?.devAuthEnabled && (
                  <>
                    <div className="relative py-1">
                      <div className="absolute inset-0 flex items-center">
                        <span className="w-full border-t border-border" />
                      </div>
                      <div className="relative flex justify-center text-xs uppercase">
                        <span className="bg-card px-2 text-muted-foreground">
                          Local Dev Mode (SQLite)
                        </span>
                      </div>
                    </div>

                    <form onSubmit={handleDevLogin} className="space-y-3">
                      <div className="space-y-1.5">
                        <Label htmlFor="dev-email">Developer Email</Label>
                        <Input
                          id="dev-email"
                          type="email"
                          value={devEmail}
                          onChange={(e) => setDevEmail(e.target.value)}
                          required
                        />
                      </div>
                      <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                        <input
                          type="checkbox"
                          checked={devAdmin}
                          onChange={(e) => setDevAdmin(e.target.checked)}
                          className="h-3.5 w-3.5 accent-primary"
                        />
                        <span>Include ADMIN role (enables admin audit log view)</span>
                      </label>
                      <Button variant="secondary" type="submit" className="w-full" disabled={loading}>
                        Continue in Dev Mode
                      </Button>
                    </form>
                  </>
                )}

                {error && (
                  <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800/60 dark:bg-rose-950/40 dark:text-rose-200">
                    {error}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      </main>
    </div>
  );
}
