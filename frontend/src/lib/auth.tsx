'use client';

import * as React from 'react';
import { UserManager, WebStorageStateStore } from 'oidc-client-ts';
import { api } from '@/lib/api';
import { APP_CONFIG, isOidcConfigured } from '@/lib/config';
import type { DevStatusDto } from '@/lib/types';

export interface AuthSession {
  accessToken: string;
  email: string;
  sub: string;
  roles: string[];
  mode: 'oidc' | 'dev';
  expiresAtMs: number;
}

interface AuthContextValue {
  session: AuthSession | null;
  ready: boolean;
  devStatus: DevStatusDto | null;
  oidcAvailable: boolean;
  signInWithAngkorGate: () => Promise<void>;
  handleOidcCallback: () => Promise<void>;
  signInDev: (email: string, roles: string[]) => Promise<void>;
  signOut: (onBeforeClear?: () => void) => Promise<void>;
  isAdmin: boolean;
}

const AuthContext = React.createContext<AuthContextValue | null>(null);

const DEV_SESSION_KEY = 'bonteay_dev_oidc_session';

function resolveBearerToken(user: { access_token: string; id_token?: string }): string {
  // Prefer Access Token when it is a JWT (3 dot-separated segments).
  // Some OIDC providers (e.g., node-oidc-provider without resource indicator) emit opaque access tokens
  // while always issuing an RS256-signed ID Token containing sub, email, and role claims.
  if (user.access_token && user.access_token.split('.').length === 3) {
    return user.access_token;
  }
  if (user.id_token && user.id_token.split('.').length === 3) {
    return user.id_token;
  }
  return user.access_token;
}

function extractRolesFromClaims(claims: Record<string, unknown>): string[] {
  const roleKeys = [
    claims.roles,
    claims['https://angkorgate.com/roles'],
    claims.groups,
  ];
  const appRoleKeys = [
    claims.app_roles,
    claims['https://angkorgate.com/app_roles'],
  ];
  const out = new Set<string>();
  const add = (value: unknown) => {
    if (typeof value !== 'string') return;
    const normalized = value.trim().toUpperCase().replace(/[-\s]+/g, '_').replace(/^ROLE_/, '');
    if (normalized) out.add(normalized);
  };
  const addListOrString = (raw: unknown) => {
    if (Array.isArray(raw)) {
      for (const item of raw) add(item);
    } else if (typeof raw === 'string' && raw.trim()) {
      add(raw);
    }
  };
  for (const raw of roleKeys) {
    addListOrString(raw);
  }
  for (const raw of appRoleKeys) {
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      for (const val of Object.values(raw as Record<string, unknown>)) {
        addListOrString(val);
      }
    } else {
      addListOrString(raw);
    }
  }
  return Array.from(out);
}

let userManagerSingleton: UserManager | null = null;

function getUserManager(): UserManager | null {
  if (typeof window === 'undefined' || !isOidcConfigured()) return null;
  if (!userManagerSingleton) {
    const origin = window.location.origin;
    userManagerSingleton = new UserManager({
      authority: APP_CONFIG.oidc.authority,
      client_id: APP_CONFIG.oidc.clientId,
      redirect_uri: APP_CONFIG.oidc.redirectUri || `${origin}/callback`,
      post_logout_redirect_uri: APP_CONFIG.oidc.postLogoutRedirectUri || origin,
      response_type: 'code',
      scope: APP_CONFIG.oidc.scope,
      automaticSilentRenew: false,
      userStore: new WebStorageStateStore({ store: window.sessionStorage }),
    });
  }
  return userManagerSingleton;
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [session, setSession] = React.useState<AuthSession | null>(null);
  const [ready, setReady] = React.useState(false);
  const [devStatus, setDevStatus] = React.useState<DevStatusDto | null>(null);
  // Compute client-side after mount so SSR and initial hydration match when runtime-config.js sets window.__BONTEAY_CONFIG__
  const [oidcAvailable, setOidcAvailable] = React.useState(false);

  React.useEffect(() => {
    setOidcAvailable(isOidcConfigured());
    let active = true;
    (async () => {
      // Check if backend exposes Dev Mode SSO
      try {
        const status = await api.getDevStatus();
        if (active) setDevStatus(status);
      } catch {
        if (active) setDevStatus(null);
      }

      // Restore OIDC session (access token only — Master Key is NEVER persisted)
      try {
        const mgr = getUserManager();
        if (mgr) {
          const user = await mgr.getUser();
          if (user && !user.expired && active) {
            const claims = (user.profile ?? {}) as Record<string, unknown>;
            setSession({
              accessToken: resolveBearerToken(user),
              email: String(claims.email ?? user.profile.sub ?? ''),
              sub: user.profile.sub,
              roles: extractRolesFromClaims(claims),
              mode: 'oidc',
              expiresAtMs: (user.expires_at ?? 0) * 1000,
            });
            setReady(true);
            return;
          }
        }
      } catch {
        // Ignore stale OIDC session
      }

      // Restore Dev session from sessionStorage if still valid
      try {
        const raw = window.sessionStorage.getItem(DEV_SESSION_KEY);
        if (raw) {
          const parsed = JSON.parse(raw) as AuthSession;
          if (parsed && parsed.expiresAtMs > Date.now() && active) {
            setSession(parsed);
          } else {
            window.sessionStorage.removeItem(DEV_SESSION_KEY);
          }
        }
      } catch {
        window.sessionStorage.removeItem(DEV_SESSION_KEY);
      }

      if (active) setReady(true);
    })();
    return () => {
      active = false;
    };
  }, []);

  const signInWithAngkorGate = React.useCallback(async () => {
    const mgr = getUserManager();
    if (!mgr) {
      throw new Error('AngkorGate OIDC is not configured. Set NEXT_PUBLIC_OIDC_AUTHORITY and NEXT_PUBLIC_OIDC_CLIENT_ID.');
    }
    await mgr.signinRedirect();
  }, []);

  const handleOidcCallback = React.useCallback(async () => {
    const mgr = getUserManager();
    if (!mgr) {
      throw new Error('AngkorGate OIDC is not configured.');
    }
    const user = await mgr.signinRedirectCallback();
    const claims = (user.profile ?? {}) as Record<string, unknown>;
    setSession({
      accessToken: resolveBearerToken(user),
      email: String(claims.email ?? user.profile.sub ?? ''),
      sub: user.profile.sub,
      roles: extractRolesFromClaims(claims),
      mode: 'oidc',
      expiresAtMs: (user.expires_at ?? 0) * 1000,
    });
  }, []);

  const signInDev = React.useCallback(async (email: string, roles: string[]) => {
    const res = await api.mintDevToken(email, roles);
    const next: AuthSession = {
      accessToken: res.accessToken,
      email: res.email,
      sub: res.sub,
      roles: res.roles,
      mode: 'dev',
      expiresAtMs: Date.now() + res.expiresIn * 1000,
    };
    window.sessionStorage.setItem(DEV_SESSION_KEY, JSON.stringify(next));
    setSession(next);
  }, []);

  const signOut = React.useCallback(
    async (onBeforeClear?: () => void) => {
      onBeforeClear?.();
      const currentMode = session?.mode;
      window.sessionStorage.removeItem(DEV_SESSION_KEY);
      setSession(null);

      if (currentMode === 'oidc') {
        const mgr = getUserManager();
        if (mgr) {
          try {
            await mgr.removeUser();
            await mgr.signoutRedirect();
            return;
          } catch {
            // Fall through if IdP doesn't expose end_session_endpoint
          }
        }
      }
    },
    [session?.mode]
  );

  const isAdmin = React.useMemo(
    () => Boolean(session?.roles.some((r) => r === 'ADMIN' || r === 'SUPER_ADMIN')),
    [session?.roles]
  );

  return (
    <AuthContext.Provider
      value={{
        session,
        ready,
        devStatus,
        oidcAvailable,
        signInWithAngkorGate,
        handleOidcCallback,
        signInDev,
        signOut,
        isAdmin,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = React.useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
