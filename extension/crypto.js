// Native Web Crypto decryption helpers matching frontend/src/lib/crypto.ts (Share Envelope v2 + v1 fallback)

const GCM_IV_LENGTH = 12;

function base64ToBytes(b64) {
  const binary = atob(b64.trim());
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function base64UrlToBytes(b64url) {
  const padded = b64url.trim().replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return base64ToBytes(padded + '='.repeat(padLen));
}

export async function importEphemeralKey(fragmentKey) {
  const raw = base64UrlToBytes(fragmentKey);
  if (raw.length !== 32) {
    throw new Error('Share link fragment key is invalid or truncated.');
  }
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}

async function derivePasscodeKey(passcode, saltBase64, iterations = 600000) {
  const km = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passcode),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: base64ToBytes(saltBase64),
      iterations,
      hash: 'SHA-256',
    },
    km,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
}

async function decryptJson(key, ciphertextBase64, ivBase64) {
  const iv = base64ToBytes(ivBase64);
  if (iv.length !== GCM_IV_LENGTH) {
    throw new Error('Invalid AES-GCM IV length.');
  }
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    key,
    base64ToBytes(ciphertextBase64)
  );
  return JSON.parse(new TextDecoder().decode(plain));
}

export async function decryptSharePayload(fragmentKey, encryptedData, iv, passcode) {
  const outerKey = await importEphemeralKey(fragmentKey);
  const raw = await decryptJson(outerKey, encryptedData, iv);

  if (raw && typeof raw === 'object' && raw.v === 2) {
    if (raw.passcodeProtected) {
      const clean = (passcode || '').trim();
      if (!clean) {
        throw new Error('This share is passcode-protected. Enter the out-of-band passcode.');
      }
      const passKey = await derivePasscodeKey(clean, raw.kdfSalt, raw.kdfIterations || 600000);
      try {
        return await decryptJson(passKey, raw.innerCiphertext, raw.innerIv);
      } catch {
        throw new Error('Incorrect passcode.');
      }
    }
    return raw.secret;
  }

  return raw;
}

export function parseShareUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Enter a valid AngkorVault share URL.');
  }
  const match = parsed.pathname.match(/\/share\/([0-9a-fA-F-]{36})$/);
  if (!match) {
    throw new Error('URL does not match /share/{uuid} format.');
  }
  const rawHash = parsed.hash.replace(/^#/, '').trim();
  const fragmentKey = rawHash.startsWith('key=') ? rawHash.slice(4) : rawHash;
  if (!fragmentKey) {
    throw new Error('Share URL is missing its #fragment decryption key.');
  }
  return { shareId: match[1], fragmentKey };
}
