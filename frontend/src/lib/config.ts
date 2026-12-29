export interface RuntimeBonteayConfig {
  apiBaseUrl?: string;
  appOrigin?: string;
  autoLockMinutes?: number;
  oidc?: {
    authority?: string;
    clientId?: string;
    redirectUri?: string;
    postLogoutRedirectUri?: string;
    scope?: string;
  };
}

declare global {
  interface Window {
    __BONTEAY_CONFIG__?: RuntimeBonteayConfig;
  }
}

function getRuntime(): RuntimeBonteayConfig {
  if (typeof window !== 'undefined' && window.__BONTEAY_CONFIG__) {
    return window.__BONTEAY_CONFIG__;
  }
  return {};
}

function sanitizeUrl(raw: string | undefined): string {
  let val = (raw ?? '').trim();
  // Guard against accidental duplicate schemes like "https://https//host" or "https://https://host"
  val = val.replace(/^(https?):\/\/\1:?\/\//i, '$1://');
  return val.replace(/\/+$/, '');
}

function normalizeBaseUrl(raw: string | undefined, fallback: string): string {
  const val = (raw ?? fallback).trim();
  if (val === '__SAME_ORIGIN__') return '';
  return sanitizeUrl(val);
}

export const APP_CONFIG = {
  get apiBaseUrl(): string {
    const rt = getRuntime();
    if (rt.apiBaseUrl !== undefined) {
      return normalizeBaseUrl(rt.apiBaseUrl, '');
    }
    return normalizeBaseUrl(process.env.NEXT_PUBLIC_API_URL, 'http://localhost:9002');
  },
  get appOrigin(): string {
    const rt = getRuntime();
    return sanitizeUrl(rt.appOrigin ?? process.env.NEXT_PUBLIC_APP_URL);
  },
  get autoLockMinutes(): number {
    const rt = getRuntime();
    const raw = rt.autoLockMinutes ?? Number(process.env.NEXT_PUBLIC_AUTO_LOCK_MINUTES ?? '15');
    return Math.max(1, Number(raw) || 15);
  },
  oidc: {
    get authority(): string {
      const rt = getRuntime();
      return sanitizeUrl(rt.oidc?.authority ?? process.env.NEXT_PUBLIC_OIDC_AUTHORITY);
    },
    get clientId(): string {
      const rt = getRuntime();
      return (rt.oidc?.clientId ?? process.env.NEXT_PUBLIC_OIDC_CLIENT_ID ?? 'bonteay-web').trim();
    },
    get redirectUri(): string {
      const rt = getRuntime();
      return (rt.oidc?.redirectUri ?? process.env.NEXT_PUBLIC_OIDC_REDIRECT_URI ?? '').trim();
    },
    get postLogoutRedirectUri(): string {
      const rt = getRuntime();
      return (
        rt.oidc?.postLogoutRedirectUri ??
        process.env.NEXT_PUBLIC_OIDC_POST_LOGOUT_REDIRECT_URI ??
        ''
      ).trim();
    },
    get scope(): string {
      const rt = getRuntime();
      return (
        rt.oidc?.scope ??
        process.env.NEXT_PUBLIC_OIDC_SCOPE ??
        'openid profile email roles'
      ).trim();
    },
  },
};

export function isOidcConfigured(): boolean {
  return Boolean(APP_CONFIG.oidc.authority && APP_CONFIG.oidc.clientId);
}

export function getShareOrigin(): string {
  if (APP_CONFIG.appOrigin) return APP_CONFIG.appOrigin;
  if (typeof window !== 'undefined') return window.location.origin;
  return 'http://localhost:9001';
}
