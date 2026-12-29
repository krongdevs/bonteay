/**
 * Native Web Crypto API Zero-Knowledge Engine for Bonteay.
 * - PBKDF2 (SHA-256, >= 600,000 iterations) derives a NON-EXTRACTABLE AES-256-GCM Master Key.
 * - AES-256-GCM with a fresh random 12-byte IV encrypts every vault write and update.
 * - Ephemeral AES-256-GCM keys encrypt one-time share payloads; the key stays solely in URL #fragment.
 * - Zero third-party crypto dependencies.
 */

import type { DecryptedVaultItem, VaultItemSecret } from '@/lib/types';

export const DEFAULT_KDF_ITERATIONS = 600_000;
const VERIFIER_SENTINEL = 'BONTEAY_KDF_VERIFIER_V1';
const LEGACY_VERIFIER_SENTINELS = ['ANGKORVAULT_KDF_VERIFIER_V1'] as const;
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
    return (
      result === VERIFIER_SENTINEL ||
      LEGACY_VERIFIER_SENTINELS.some((legacy) => result === legacy)
    );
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

// --- Zero-Knowledge Multi-User Shared Folder Key Wrapping (RSA-OAEP-256 + AES-256-GCM) ---

export interface GeneratedIdentityKeyPair {
  publicKeySpki: string;
  encryptedPrivateKey: string;
  privateKeyIv: string;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
}

export async function generateIdentityKeyPair(
  masterKey: CryptoKey
): Promise<GeneratedIdentityKeyPair> {
  const subtle = getSubtle();
  const keyPair = await subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt']
  );

  const spkiBuf = await subtle.exportKey('spki', keyPair.publicKey);
  const pkcs8Buf = await subtle.exportKey('pkcs8', keyPair.privateKey);
  const iv = generateIv();
  const encPrivBuf = await subtle.encrypt({ name: 'AES-GCM', iv }, masterKey, pkcs8Buf);

  // Re-import private key as non-extractable so raw key material cannot be exported again
  const privateKey = await subtle.importKey(
    'pkcs8',
    pkcs8Buf,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['decrypt']
  );
  new Uint8Array(pkcs8Buf).fill(0);

  return {
    publicKeySpki: bytesToBase64(new Uint8Array(spkiBuf)),
    encryptedPrivateKey: bytesToBase64(new Uint8Array(encPrivBuf)),
    privateKeyIv: bytesToBase64(iv),
    publicKey: keyPair.publicKey,
    privateKey,
  };
}

export async function unlockIdentityPrivateKey(
  masterKey: CryptoKey,
  encryptedPrivateKeyBase64: string,
  privateKeyIvBase64: string
): Promise<CryptoKey> {
  const subtle = getSubtle();
  const iv = base64ToBytes(privateKeyIvBase64);
  if (iv.length !== GCM_IV_LENGTH) {
    throw new Error('Invalid private key IV length.');
  }
  const cipherBytes = base64ToBytes(encryptedPrivateKeyBase64);
  const pkcs8Buf = await subtle.decrypt({ name: 'AES-GCM', iv }, masterKey, cipherBytes);
  try {
    return await subtle.importKey(
      'pkcs8',
      pkcs8Buf,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['decrypt']
    );
  } finally {
    new Uint8Array(pkcs8Buf).fill(0);
  }
}

export async function importRecipientPublicKey(publicKeySpkiBase64: string): Promise<CryptoKey> {
  const subtle = getSubtle();
  const spkiBytes = base64ToBytes(publicKeySpkiBase64);
  return subtle.importKey(
    'spki',
    spkiBytes,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt']
  );
}

export async function generateFolderKey(): Promise<CryptoKey> {
  const subtle = getSubtle();
  return subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

export async function wrapFolderKey(
  folderKey: CryptoKey,
  recipientPublicKey: CryptoKey
): Promise<string> {
  const subtle = getSubtle();
  const raw = await subtle.exportKey('raw', folderKey);
  try {
    const wrapped = await subtle.encrypt({ name: 'RSA-OAEP' }, recipientPublicKey, raw);
    return bytesToBase64(new Uint8Array(wrapped));
  } finally {
    new Uint8Array(raw).fill(0);
  }
}

export async function unwrapFolderKey(
  wrappedKeyBase64: string,
  privateKey: CryptoKey
): Promise<CryptoKey> {
  const subtle = getSubtle();
  const wrappedBytes = base64ToBytes(wrappedKeyBase64);
  const raw = await subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, wrappedBytes);
  try {
    return await subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, true, [
      'encrypt',
      'decrypt',
    ]);
  } finally {
    new Uint8Array(raw).fill(0);
  }
}

// --- Enterprise Share Envelope v2 (Optional Out-of-Band Passcode + Copy-Only Policy) ---

export interface SharePolicy {
  /** When false, recipient can only copy the secret (never displayed in DOM). */
  allowReveal: boolean;
  /** Seconds before decrypted secret is automatically wiped from browser memory. */
  autoWipeSeconds: number;
}

interface RawShareEnvelopeV2 {
  v: 2;
  policy: SharePolicy;
  passcodeProtected: boolean;
  secret?: VaultItemSecret;
  // Present only when passcodeProtected === true (double-encrypted with PBKDF2-derived key)
  kdfSalt?: string;
  kdfIterations?: number;
  innerCiphertext?: string;
  innerIv?: string;
}

export interface DecodedShareEnvelope {
  policy: SharePolicy;
  passcodeProtected: boolean;
  secret: VaultItemSecret | null;
  unlockWithPasscode: ((passcode: string) => Promise<VaultItemSecret>) | null;
}

export async function encryptShareEnvelope(
  ephemeralKey: CryptoKey,
  secret: VaultItemSecret,
  policy: SharePolicy,
  passcode?: string
): Promise<{ encryptedData: string; iv: string }> {
  const trimmedPasscode = passcode?.trim() ?? '';
  let envelope: RawShareEnvelopeV2;

  if (trimmedPasscode) {
    const kdfSalt = generateSalt(16);
    const kdfIterations = DEFAULT_KDF_ITERATIONS;
    const passcodeKey = await deriveMasterKey(trimmedPasscode, kdfSalt, kdfIterations);
    const inner = await encryptJson(passcodeKey, secret);
    envelope = {
      v: 2,
      policy,
      passcodeProtected: true,
      kdfSalt,
      kdfIterations,
      innerCiphertext: inner.encryptedData,
      innerIv: inner.iv,
    };
  } else {
    envelope = {
      v: 2,
      policy,
      passcodeProtected: false,
      secret,
    };
  }

  return encryptJson(ephemeralKey, envelope);
}

export async function decryptShareEnvelope(
  ephemeralKey: CryptoKey,
  encryptedData: string,
  iv: string
): Promise<DecodedShareEnvelope> {
  const raw = await decryptJson<RawShareEnvelopeV2 | VaultItemSecret>(ephemeralKey, encryptedData, iv);

  if (raw && typeof raw === 'object' && 'v' in raw && raw.v === 2) {
    const env = raw as RawShareEnvelopeV2;
    const policy: SharePolicy = {
      allowReveal: Boolean(env.policy?.allowReveal),
      autoWipeSeconds: Math.min(900, Math.max(30, Number(env.policy?.autoWipeSeconds) || 300)),
    };

    if (env.passcodeProtected && env.kdfSalt && env.innerCiphertext && env.innerIv) {
      const salt = env.kdfSalt;
      const iterations = env.kdfIterations ?? DEFAULT_KDF_ITERATIONS;
      const innerCiphertext = env.innerCiphertext;
      const innerIv = env.innerIv;

      return {
        policy,
        passcodeProtected: true,
        secret: null,
        unlockWithPasscode: async (passcode: string) => {
          const clean = passcode.trim();
          if (!clean) throw new Error('Passcode is required.');
          try {
            const passcodeKey = await deriveMasterKey(clean, salt, iterations);
            return await decryptJson<VaultItemSecret>(passcodeKey, innerCiphertext, innerIv);
          } catch {
            throw new Error('Incorrect passcode.');
          }
        },
      };
    }

    return {
      policy,
      passcodeProtected: false,
      secret: env.secret ?? null,
      unlockWithPasscode: null,
    };
  }

  // Backward compatibility with legacy v1 shares (plain VaultItemSecret JSON)
  return {
    policy: { allowReveal: true, autoWipeSeconds: 300 },
    passcodeProtected: false,
    secret: raw as VaultItemSecret,
    unlockWithPasscode: null,
  };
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
