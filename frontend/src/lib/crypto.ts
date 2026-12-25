/**
 * Native Web Crypto API Zero-Knowledge Engine for AngkorVault.
 * - PBKDF2 (SHA-256, >= 600,000 iterations) derives a NON-EXTRACTABLE AES-256-GCM Master Key.
 * - AES-256-GCM with a fresh random 12-byte IV encrypts every vault write and update.
 * - Ephemeral AES-256-GCM keys encrypt one-time share payloads; the key stays solely in URL #fragment.
 * - Zero third-party crypto dependencies.
 */

import type { DecryptedVaultItem } from '@/lib/types';

export const DEFAULT_KDF_ITERATIONS = 600_000;
const VERIFIER_SENTINEL = 'ANGKORVAULT_KDF_VERIFIER_V1';
const GCM_IV_LENGTH = 12;

function getSubtle(): SubtleCrypto {
  if (typeof window === 'undefined' || !window.crypto?.subtle) {
    throw new Error('Web Crypto API is unavailable in this environment (HTTPS or localhost required).');
  }
  return window.crypto.subtle;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64.trim());
  const buf = new ArrayBuffer(binary.length);
  const view = new Uint8Array(buf);
  for (let i = 0; i < binary.length; i++) {
    view[i] = binary.charCodeAt(i);
  }
  return view;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(b64url: string): Uint8Array<ArrayBuffer> {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return base64ToBytes(padded + '='.repeat(padLen));
}

export function generateSalt(byteLength = 16): string {
  const salt = new Uint8Array(byteLength);
  crypto.getRandomValues(salt);
  return bytesToBase64(salt);
}

export function generateIv(): Uint8Array<ArrayBuffer> {
  const buf = new ArrayBuffer(GCM_IV_LENGTH);
  const iv = new Uint8Array(buf);
  crypto.getRandomValues(iv);
  return iv;
}

export async function deriveMasterKey(
  masterPassword: string,
  saltBase64: string,
  iterations: number = DEFAULT_KDF_ITERATIONS
): Promise<CryptoKey> {
  if (!masterPassword) {
    throw new Error('Master Password cannot be empty.');
  }
  if (iterations < 600_000) {
    throw new Error('KDF iterations below minimum security threshold (600,000).');
  }
  const subtle = getSubtle();
  const encoder = new TextEncoder();
  const keyMaterial = await subtle.importKey(
    'raw',
    encoder.encode(masterPassword),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: base64ToBytes(saltBase64),
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false, // Non-extractable: key material can never leave browser Web Crypto boundary
    ['encrypt', 'decrypt']
  );
}

export async function encryptPayload(
  key: CryptoKey,
  plaintext: string
): Promise<{ encryptedData: string; iv: string }> {
  const subtle = getSubtle();
  const iv = generateIv();
  const encoded = new TextEncoder().encode(plaintext);
  const cipherBuffer = await subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded);
  return {
    encryptedData: bytesToBase64(new Uint8Array(cipherBuffer)),
    iv: bytesToBase64(iv),
  };
}

export async function decryptPayload(
  key: CryptoKey,
  encryptedDataBase64: string,
  ivBase64: string
): Promise<string> {
  const subtle = getSubtle();
  const iv = base64ToBytes(ivBase64);
  if (iv.length !== GCM_IV_LENGTH) {
    throw new Error('Invalid AES-GCM IV length.');
  }
  const cipherBytes = base64ToBytes(encryptedDataBase64);
  const plainBuffer = await subtle.decrypt({ name: 'AES-GCM', iv }, key, cipherBytes);
  return new TextDecoder().decode(plainBuffer);
}

export async function encryptJson<T>(
  key: CryptoKey,
  payload: T
): Promise<{ encryptedData: string; iv: string }> {
  return encryptPayload(key, JSON.stringify(payload));
}

export async function decryptJson<T>(
  key: CryptoKey,
  encryptedDataBase64: string,
  ivBase64: string
): Promise<T> {
  const text = await decryptPayload(key, encryptedDataBase64, ivBase64);
  return JSON.parse(text) as T;
}

export async function createVerifier(
  masterKey: CryptoKey
): Promise<{ kdfVerifier: string; kdfVerifierIv: string }> {
  const { encryptedData, iv } = await encryptPayload(masterKey, VERIFIER_SENTINEL);
  return { kdfVerifier: encryptedData, kdfVerifierIv: iv };
}

export async function verifyMasterKey(
  masterKey: CryptoKey,
  kdfVerifier: string,
  kdfVerifierIv: string
): Promise<boolean> {
  try {
    const result = await decryptPayload(masterKey, kdfVerifier, kdfVerifierIv);
    return result === VERIFIER_SENTINEL;
  } catch {
    return false;
  }
}

export async function generateEphemeralShareKey(): Promise<{
  key: CryptoKey;
  fragmentKey: string;
}> {
  const subtle = getSubtle();
  const key = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
    'encrypt',
    'decrypt',
  ]);
  const raw = new Uint8Array(await subtle.exportKey('raw', key));
  return { key, fragmentKey: bytesToBase64Url(raw) };
}

export async function importEphemeralShareKey(fragmentKey: string): Promise<CryptoKey> {
  const subtle = getSubtle();
  const raw = base64UrlToBytes(fragmentKey.trim());
  if (raw.length !== 32) {
    throw new Error('Share link key is invalid or truncated.');
  }
  return subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}

// --- Password Generator & Health Checker ---

export interface PasswordGenOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
}

const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '23456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}';

function randomInt(max: number): number {
  const limit = Math.floor(0x1_0000_0000 / max) * max;
  const buf = new Uint32Array(1);
  let val = 0;
  do {
    crypto.getRandomValues(buf);
    val = buf[0];
  } while (val >= limit);
  return val % max;
}

export function generatePassword(options: PasswordGenOptions): string {
  const length = Math.min(64, Math.max(8, options.length));
  const pools: string[] = [];
  if (options.uppercase) pools.push(UPPER);
  if (options.lowercase) pools.push(LOWER);
  if (options.numbers) pools.push(DIGITS);
  if (options.symbols) pools.push(SYMBOLS);
  if (pools.length === 0) {
    pools.push(LOWER, UPPER, DIGITS);
  }

  const combined = pools.join('');
  const chars: string[] = [];

  // Ensure at least one character from each enabled pool
  for (const pool of pools) {
    if (chars.length < length) {
      chars.push(pool[randomInt(pool.length)]);
    }
  }
  while (chars.length < length) {
    chars.push(combined[randomInt(combined.length)]);
  }

  // Fisher-Yates shuffle using CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

export interface PasswordStrengthResult {
  score: 0 | 1 | 2 | 3 | 4;
  label: 'Weak' | 'Medium' | 'Strong';
  entropyBits: number;
}

export function evaluatePasswordStrength(password: string): PasswordStrengthResult {
  if (!password) {
    return { score: 0, label: 'Weak', entropyBits: 0 };
  }
  let charsetSize = 0;
  if (/[a-z]/.test(password)) charsetSize += 26;
  if (/[A-Z]/.test(password)) charsetSize += 26;
  if (/[0-9]/.test(password)) charsetSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) charsetSize += 32;

  const entropyBits = Math.round(password.length * Math.log2(Math.max(1, charsetSize)));
  const uniqueChars = new Set(password).size;
  const lowDiversity = uniqueChars < Math.min(6, password.length);

  if (password.length < 8 || entropyBits < 40 || lowDiversity) {
    return { score: password.length >= 6 ? 1 : 0, label: 'Weak', entropyBits };
  }
  if (password.length < 12 || entropyBits < 64) {
    return { score: 2, label: 'Medium', entropyBits };
  }
  if (entropyBits < 85) {
    return { score: 3, label: 'Strong', entropyBits };
  }
  return { score: 4, label: 'Strong', entropyBits };
}

export interface VaultHealthSummary {
  total: number;
  withPasswordCount: number;
  weakIds: Set<string>;
  reusedIds: Set<string>;
  strongCount: number;
}

export function computeVaultHealth(items: DecryptedVaultItem[]): VaultHealthSummary {
  const counts = new Map<string, string[]>();
  const weakIds = new Set<string>();
  let withPasswordCount = 0;
  let strongCount = 0;

  for (const item of items) {
    if (item.decryptionError) continue;
    const pw = item.secret.password;
    if (!pw) continue;
    withPasswordCount++;

    const strength = evaluatePasswordStrength(pw);
    if (strength.label === 'Weak') {
      weakIds.add(item.id);
    } else if (strength.label === 'Strong') {
      strongCount++;
    }

    const bucket = counts.get(pw) ?? [];
    bucket.push(item.id);
    counts.set(pw, bucket);
  }

  const reusedIds = new Set<string>();
  for (const ids of counts.values()) {
    if (ids.length > 1) {
      ids.forEach((id) => reusedIds.add(id));
    }
  }

  return {
    total: items.length,
    withPasswordCount,
    weakIds,
    reusedIds,
    strongCount,
  };
}
