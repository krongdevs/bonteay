export const APP_CONFIG = {
  apiBaseUrl: (process.env.NEXT_PUBLIC_API_URL ?? 'http://localhost:8081').replace(/\/+$/, ''),
  appOrigin: (process.env.NEXT_PUBLIC_APP_URL ?? '').replace(/\/+$/, ''),
  autoLockMinutes: Math.max(1, Number(process.env.NEXT_PUBLIC_AUTO_LOCK_MINUTES ?? '15') || 15),
  oidc: {
    authority: (process.env.NEXT_PUBLIC_OIDC_AUTHORITY ?? '').replace(/\/+$/, ''),
    clientId: process.env.NEXT_PUBLIC_OIDC_CLIENT_ID ?? 'angkorvault-web',
    redirectUri: process.env.NEXT_PUBLIC_OIDC_REDIRECT_URI ?? '',
    postLogoutRedirectUri: process.env.NEXT_PUBLIC_OIDC_POST_LOGOUT_REDIRECT_URI ?? '',
    scope: process.env.NEXT_PUBLIC_OIDC_SCOPE ?? 'openid profile email',
  },
} as const;

export function isOidcConfigured(): boolean {
  return Boolean(APP_CONFIG.oidc.authority && APP_CONFIG.oidc.clientId);
}

export function getShareOrigin(): string {
  if (APP_CONFIG.appOrigin) return APP_CONFIG.appOrigin;
  if (typeof window !== 'undefined') return window.location.origin;
  return 'http://localhost:3000';
}
