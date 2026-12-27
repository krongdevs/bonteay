import type { NextConfig } from 'next';

function extractOrigin(url: string | undefined): string | null {
  if (!url || url.trim() === '__SAME_ORIGIN__') return null;
  try {
    return new URL(url.trim()).origin;
  } catch {
    return null;
  }
}

const isDev = process.env.NODE_ENV !== 'production';
const isSameOriginBuild = process.env.NEXT_PUBLIC_API_URL === '__SAME_ORIGIN__';
const connectSources = new Set<string>(["'self'"]);
if (!isSameOriginBuild) {
  const apiOrigin = extractOrigin(process.env.NEXT_PUBLIC_API_URL) ?? 'http://localhost:9002';
  connectSources.add(apiOrigin);
}
const oidcOrigin = extractOrigin(process.env.NEXT_PUBLIC_OIDC_AUTHORITY);
if (oidcOrigin) connectSources.add(oidcOrigin);

const scriptSrc = isDev
  ? "script-src 'self' 'unsafe-inline' 'unsafe-eval'"
  : "script-src 'self' 'unsafe-inline'";

const csp = [
  "default-src 'self'",
  scriptSrc,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https:",
  "font-src 'self' data:",
  `connect-src ${Array.from(connectSources).join(' ')}`,
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'" + (oidcOrigin ? ` ${oidcOrigin}` : ''),
  "object-src 'none'",
].join('; ');

const securityHeaders = [
  { key: 'Content-Security-Policy', value: csp },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'X-DNS-Prefetch-Control', value: 'off' },
  { key: 'Referrer-Policy', value: 'no-referrer' },
  { key: 'Cross-Origin-Opener-Policy', value: 'same-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=(), payment=()' },
];

const nextConfig: NextConfig = {
  output: 'standalone',
  reactStrictMode: true,
  poweredByHeader: false,
  async headers() {
    // In single-container Nginx mode, Nginx sets dynamic CSP with runtime OIDC_ORIGIN
    if (isSameOriginBuild) {
      return [];
    }
    return [
      {
        source: '/:path*',
        headers: securityHeaders,
      },
    ];
  },
};

export default nextConfig;
