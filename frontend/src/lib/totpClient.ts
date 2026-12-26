/**
 * Native Web Crypto API RFC 6238 TOTP generator (Keeper-style built-in per-record authenticator).
 * Runs 100% locally in the browser — TOTP secrets never touch the server in plaintext.
 * Supports SHA-1 (default), SHA-256, SHA-512, 6 or 8 digits, and custom periods (30s/60s).
 */

import type { VaultTotpConfig } from '@/lib/types';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function normalizeBase32(input: string): string {
  return input.toUpperCase().replace(/[^A-Z2-7]/g, '');
}

export function base32ToBytes(input: string): Uint8Array<ArrayBuffer> {
  const clean = normalizeBase32(input);
  if (!clean) {
    throw new Error('TOTP secret must be a valid Base32 key (A–Z, 2–7).');
  }
  const out = new Uint8Array(Math.floor((clean.length * 5) / 8));
  let buffer = 0;
  let bitsLeft = 0;
  let idx = 0;

  for (let i = 0; i < clean.length; i++) {
    const val = BASE32_ALPHABET.indexOf(clean.charAt(i));
    if (val < 0) {
      throw new Error(`Invalid Base32 character "${clean.charAt(i)}" in TOTP secret.`);
    }
    buffer = (buffer << 5) | val;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      out[idx++] = (buffer >> (bitsLeft - 8)) & 0xff;
      bitsLeft -= 8;
    }
  }

  return out;
}

/**
 * Parses either a raw Base32 setup key or a full `otpauth://totp/...` URI.
 */
export function parseTotpInput(rawInput: string): VaultTotpConfig {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Enter a Base32 setup key or otpauth:// URI.');
  }

  if (trimmed.toLowerCase().startsWith('otpauth://')) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error('Invalid otpauth:// URI format.');
    }
    if (parsed.host.toLowerCase() !== 'totp') {
      throw new Error('Only TOTP authenticators (otpauth://totp/...) are supported.');
    }
    const secretRaw = parsed.searchParams.get('secret') ?? '';
    const secret = normalizeBase32(secretRaw);
    if (secret.length < 8) {
      throw new Error('The otpauth:// URI does not contain a valid Base32 secret.');
    }

    const rawIssuer = parsed.searchParams.get('issuer')?.trim() || undefined;
    const rawLabel = decodeURIComponent(parsed.pathname.replace(/^\/+/, '')).trim();
    const colonIdx = rawLabel.indexOf(':');
    const labelIssuer = colonIdx > -1 ? rawLabel.slice(0, colonIdx).trim() || undefined : undefined;
    const labelAccount = colonIdx > -1 ? rawLabel.slice(colonIdx + 1).trim() || undefined : rawLabel || undefined;
    const issuer = rawIssuer || labelIssuer;
    const digitsParam = Number(parsed.searchParams.get('digits') ?? '6');
    const digits: 6 | 8 = digitsParam === 8 ? 8 : 6;
    const periodParam = Number(parsed.searchParams.get('period') ?? '30');
    const period = Number.isFinite(periodParam) && periodParam >= 10 && periodParam <= 120
      ? Math.round(periodParam)
      : 30;
    const algParam = (parsed.searchParams.get('algorithm') ?? 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
    const algorithm: 'SHA-1' | 'SHA-256' | 'SHA-512' =
      algParam === 'SHA256' ? 'SHA-256' : algParam === 'SHA512' ? 'SHA-512' : 'SHA-1';

    return { secret, issuer, label: labelAccount, digits, period, algorithm };
  }

  const secret = normalizeBase32(trimmed);
  if (secret.length < 8) {
    throw new Error('Base32 secret is too short (minimum 8 characters).');
  }
  return { secret, digits: 6, period: 30, algorithm: 'SHA-1' };
}

export interface GeneratedTotpResult {
  code: string;
  formatted: string;
  remainingSeconds: number;
  period: number;
  /** 0..1 fraction of current window remaining */
  progress: number;
}

export function formatTotpCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

export async function generateTotpCode(
  config: VaultTotpConfig,
  nowMs: number = Date.now()
): Promise<GeneratedTotpResult> {
  const digits: 6 | 8 = config.digits === 8 ? 8 : 6;
  const period = config.period && config.period >= 10 ? config.period : 30;
  const algorithm = config.algorithm ?? 'SHA-1';

  const keyBytes = base32ToBytes(config.secret);
  const epochSeconds = Math.floor(nowMs / 1000);
  const counter = Math.floor(epochSeconds / period);
  const remainingSeconds = period - (epochSeconds % period);

  // 8-byte big-endian counter buffer
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  view.setUint32(0, Math.floor(counter / 0x1_0000_0000), false);
  view.setUint32(4, counter >>> 0, false);

  const subtle = globalThis.crypto.subtle;
  const cryptoKey = await subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: { name: algorithm } },
    false,
    ['sign']
  );

  const sig = new Uint8Array(await subtle.sign('HMAC', cryptoKey, counterBuf));
  const offset = sig[sig.length - 1] & 0x0f;
  const binary =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);

  const mod = 10 ** digits;
  const code = String(binary % mod).padStart(digits, '0');

  return {
    code,
    formatted: formatTotpCode(code),
    remainingSeconds,
    period,
    progress: remainingSeconds / period,
  };
}
