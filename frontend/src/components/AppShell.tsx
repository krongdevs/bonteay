'use client';

import * as React from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import {
  ShieldCheck,
  KeyRound,
  Share2,
  ScrollText,
  Lock,
  LogOut,
  Sun,
  Moon,
  Plus,
  Menu,
  X,
} from 'lucide-react';
import { useAuth } from '@/lib/auth';
import { useVault } from '@/lib/vault';
import { useTheme } from '@/components/ThemeProvider';
import { Button, buttonClasses } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { cn } from '@/lib/utils';

const NAV_ITEMS = [
  { href: '/vault', label: 'Vault', icon: KeyRound },
  { href: '/shares', label: 'Active Shares', icon: Share2 },
  { href: '/security', label: 'Security & 2FA', icon: ShieldCheck },
  { href: '/audit', label: 'Audit Logs', icon: ScrollText },
];

function formatCountdown(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export function AppShell({
  children,
  requireUnlocked = true,
}: {
  children: React.ReactNode;
  requireUnlocked?: boolean;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const { session, ready, signOut, isAdmin } = useAuth();
  const { isUnlocked, lockVault, remainingLockSeconds } = useVault();
  const { theme, toggleTheme } = useTheme();
  const [mobileOpen, setMobileOpen] = React.useState(false);

  React.useEffect(() => {
    if (!ready) return;
    if (!session) {
      router.replace('/');
      return;
    }
    if (requireUnlocked && !isUnlocked) {
      router.replace('/unlock');
    }
  }, [ready, session, isUnlocked, requireUnlocked, router]);

  if (!ready || !session || (requireUnlocked && !isUnlocked)) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6">
        <div className="flex items-center gap-2.5 text-sm text-muted-foreground">
          <ShieldCheck className="h-5 w-5 animate-pulse text-primary" />
          <span>Securing workspace...</span>
        </div>
      </div>
    );
  }

  const handleLock = () => {
    lockVault();
    router.push('/unlock');
  };

  const handleSignOut = async () => {
    await signOut(() => lockVault());
    router.push('/');
  };

  const sidebarContent = (
    <div className="flex h-full flex-col">
      <div className="flex h-14 items-center gap-2.5 border-b border-border px-4">
        <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary/15 text-primary">
          <ShieldCheck className="h-5 w-5" />
        </div>
        <div className="min-w-0">
          <div className="truncate text-sm font-semibold tracking-tight leading-snug">
            AngkorVault
          </div>
          <div className="truncate text-[11px] text-muted-foreground leading-none">
            Zero-Knowledge Vault
          </div>
        </div>
      </div>

      <div className="p-3">
        <Link
          href="/vault/new"
          onClick={() => setMobileOpen(false)}
          className={buttonClasses({ className: 'w-full justify-center' })}
        >
          <Plus className="h-4 w-4" />
          <span>New Item</span>
        </Link>
      </div>

      <nav className="flex-1 space-y-1 px-3 py-1">
        {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
          const active = pathname === href || pathname.startsWith(`${href}/`);
          return (
            <Link
              key={href}
              href={href}
              onClick={() => setMobileOpen(false)}
              className={cn(
                'flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors',
                active
                  ? 'bg-primary/12 text-primary'
                  : 'text-muted-foreground hover:bg-muted hover:text-foreground'
              )}
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{label}</span>
            </Link>
          );
        })}
      </nav>

      <div className="space-y-3 border-t border-border p-3">
        <div className="rounded-md border border-border bg-muted/40 p-2.5 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">Signed in</span>
            <Badge variant={session.mode === 'dev' ? 'warning' : 'success'}>
              {session.mode === 'dev' ? 'Dev SSO' : 'AngkorGate'}
            </Badge>
          </div>
          <div className="mt-1 truncate font-medium text-foreground">{session.email}</div>
          {isAdmin && (
            <div className="mt-1">
              <Badge variant="default">ADMIN</Badge>
            </div>
          )}
        </div>

        <div className="flex items-center gap-2">
          {isUnlocked && (
            <Button variant="outline" size="sm" onClick={handleLock} className="flex-1">
              <Lock className="h-3.5 w-3.5" />
              <span>Lock</span>
            </Button>
          )}
          <Button variant="ghost" size="sm" onClick={handleSignOut} className="flex-1">
            <LogOut className="h-3.5 w-3.5" />
            <span>Sign out</span>
          </Button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen w-full bg-background">
      {/* Desktop sidebar */}
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 border-r border-border bg-card lg:block">
        {sidebarContent}
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/50 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 h-full w-64 border-r border-border bg-card shadow-xl">
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="absolute top-3.5 right-3 rounded-md p-1 text-muted-foreground hover:bg-muted"
              aria-label="Close navigation"
            >
              <X className="h-4 w-4" />
            </button>
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main content area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-border bg-card/90 px-4 backdrop-blur-sm sm:px-6">
          <div className="flex items-center gap-2.5">
            <Button
              variant="ghost"
              size="icon"
              className="lg:hidden"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </Button>
            <div className="hidden items-center gap-2 text-xs text-muted-foreground sm:flex">
              <span className="h-2 w-2 rounded-full bg-emerald-500" />
              <span>AES-256-GCM Key in Memory Only</span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {isUnlocked && (
              <div
                className="flex items-center gap-1.5 rounded-md border border-border bg-muted/40 px-2.5 py-1 font-mono text-xs text-muted-foreground"
                title="Auto-lock countdown on inactivity"
              >
                <Lock className="h-3.5 w-3.5 text-primary" />
                <span>{formatCountdown(remainingLockSeconds)}</span>
              </div>
            )}
            <Button
              variant="ghost"
              size="icon"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </Button>
          </div>
        </header>

        <main className="w-full flex-1 p-4 sm:p-6 print:p-0">{children}</main>
      </div>
    </div>
  );
}
