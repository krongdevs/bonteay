'use client';

import * as React from 'react';
import { api, ApiError } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { APP_CONFIG, getShareOrigin } from '@/lib/config';
import {
  DEFAULT_KDF_ITERATIONS,
  createVerifier,
  decryptJson,
  deriveMasterKey,
  encryptJson,
  generateEphemeralShareKey,
  generateSalt,
  verifyMasterKey,
} from '@/lib/crypto';
import type {
  DecryptedVaultItem,
  EncryptedVaultItemDto,
  ProfileResponseDto,
  VaultCategory,
  VaultItemSecret,
} from '@/lib/types';

type ProfileState = 'unknown' | 'loading' | 'uninitialized' | 'ready' | 'error';

interface VaultContextValue {
  profile: ProfileResponseDto | null;
  profileState: ProfileState;
  isUnlocked: boolean;
  items: DecryptedVaultItem[];
  loadingItems: boolean;
  remainingLockSeconds: number;
  refreshProfile: () => Promise<ProfileResponseDto | null>;
  initializeVault: (masterPassword: string) => Promise<void>;
  unlockVault: (masterPassword: string) => Promise<void>;
  lockVault: () => void;
  refreshItems: () => Promise<void>;
  createItem: (category: VaultCategory, secret: VaultItemSecret) => Promise<DecryptedVaultItem>;
  updateItem: (
    id: string,
    category: VaultCategory,
    secret: VaultItemSecret
  ) => Promise<DecryptedVaultItem>;
  deleteItem: (id: string) => Promise<void>;
  createShareLink: (
    secret: VaultItemSecret,
    expiresInHours: number,
    maxViews: number
  ) => Promise<{ url: string; shareId: string; expiresAt: string; maxViews: number }>;
}

const VaultContext = React.createContext<VaultContextValue | null>(null);

async function decryptAll(
  key: CryptoKey,
  encrypted: EncryptedVaultItemDto[]
): Promise<DecryptedVaultItem[]> {
  return Promise.all(
    encrypted.map(async (item) => {
      try {
        const secret = await decryptJson<VaultItemSecret>(key, item.encryptedData, item.iv);
        return {
          id: item.id,
          category: item.category,
          secret,
          createdAt: item.createdAt,
          updatedAt: item.updatedAt,
        };
      } catch {
        return {
          id: item.id,
          category: item.category,
          secret: { title: 'Unable to decrypt', username: '', password: '', url: '', notes: '' },
          createdAt: item.createdAt,
          updatedAt: item.updatedAt,
          decryptionError: true,
        };
      }
    })
  );
}

export function VaultProvider({ children }: { children: React.ReactNode }) {
  const { session } = useAuth();
  const token = session?.accessToken ?? null;

  // Strictly IN-MEMORY ONLY — never persisted to localStorage, sessionStorage, cookies, or sent to any server.
  const [masterKey, setMasterKey] = React.useState<CryptoKey | null>(null);
  const [profile, setProfile] = React.useState<ProfileResponseDto | null>(null);
  const [profileState, setProfileState] = React.useState<ProfileState>('unknown');
  const [items, setItems] = React.useState<DecryptedVaultItem[]>([]);
  const [loadingItems, setLoadingItems] = React.useState(false);

  const timeoutSeconds = APP_CONFIG.autoLockMinutes * 60;
  const lastActivityRef = React.useRef<number>(Date.now());
  const [remainingLockSeconds, setRemainingLockSeconds] = React.useState(timeoutSeconds);

  const lockVault = React.useCallback(() => {
    setMasterKey(null);
    setItems([]);
    setRemainingLockSeconds(timeoutSeconds);
  }, [timeoutSeconds]);

  // Clear Master Key and decrypted items whenever auth session disappears or switches user
  React.useEffect(() => {
    if (!token) {
      lockVault();
      setProfile(null);
      setProfileState('unknown');
    }
  }, [token, session?.sub, lockVault]);

  // Clear Master Key and decrypted items immediately on page unload / bfcache exit
  React.useEffect(() => {
    const handlePageHide = () => {
      lockVault();
    };
    window.addEventListener('pagehide', handlePageHide);
    return () => window.removeEventListener('pagehide', handlePageHide);
  }, [lockVault]);

  // Inactivity auto-lock tracker
  React.useEffect(() => {
    if (!masterKey) return;

    const bump = () => {
      lastActivityRef.current = Date.now();
    };
    bump();

    const events: Array<keyof WindowEventMap> = [
      'pointerdown',
      'keydown',
      'mousemove',
      'scroll',
      'touchstart',
    ];
    events.forEach((ev) => window.addEventListener(ev, bump, { passive: true }));

    const interval = window.setInterval(() => {
      const elapsedSec = Math.floor((Date.now() - lastActivityRef.current) / 1000);
      const remaining = Math.max(0, timeoutSeconds - elapsedSec);
      setRemainingLockSeconds(remaining);
      if (remaining <= 0) {
        lockVault();
      }
    }, 1000);

    return () => {
      events.forEach((ev) => window.removeEventListener(ev, bump));
      window.clearInterval(interval);
    };
  }, [masterKey, timeoutSeconds, lockVault]);

  const refreshProfile = React.useCallback(async () => {
    if (!token) return null;
    setProfileState('loading');
    try {
      const data = await api.getProfile(token);
      setProfile(data);
      setProfileState('ready');
      return data;
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setProfile(null);
        setProfileState('uninitialized');
        return null;
      }
      setProfileState('error');
      throw err;
    }
  }, [token]);

  const refreshItemsWithKey = React.useCallback(
    async (key: CryptoKey, activeToken: string) => {
      setLoadingItems(true);
      try {
        const encrypted = await api.listVaultItems(activeToken);
        const decrypted = await decryptAll(key, encrypted);
        setItems(decrypted);
      } finally {
        setLoadingItems(false);
      }
    },
    []
  );

  const refreshItems = React.useCallback(async () => {
    if (!token || !masterKey) return;
    await refreshItemsWithKey(masterKey, token);
  }, [token, masterKey, refreshItemsWithKey]);

  const initializeVault = React.useCallback(
    async (masterPassword: string) => {
      if (!token) throw new Error('Sign in required.');
      const salt = generateSalt(16);
      const iterations = DEFAULT_KDF_ITERATIONS;
      const derivedKey = await deriveMasterKey(masterPassword, salt, iterations);
      const { kdfVerifier, kdfVerifierIv } = await createVerifier(derivedKey);

      const created = await api.initProfile(token, {
        kdfSalt: salt,
        kdfIterations: iterations,
        kdfVerifier,
        kdfVerifierIv,
      });

      lastActivityRef.current = Date.now();
      setProfile(created);
      setProfileState('ready');
      setMasterKey(derivedKey);
      setItems([]);
    },
    [token]
  );

  const unlockVault = React.useCallback(
    async (masterPassword: string) => {
      if (!token) throw new Error('Sign in required.');
      const activeProfile = profile ?? (await refreshProfile());
      if (!activeProfile) {
        throw new Error('Vault is not initialized yet.');
      }

      const derivedKey = await deriveMasterKey(
        masterPassword,
        activeProfile.kdfSalt,
        activeProfile.kdfIterations
      );

      // Verify password locally without ever sending it to the server
      if (activeProfile.kdfVerifier && activeProfile.kdfVerifierIv) {
        const ok = await verifyMasterKey(
          derivedKey,
          activeProfile.kdfVerifier,
          activeProfile.kdfVerifierIv
        );
        if (!ok) {
          throw new Error('Incorrect Master Password.');
        }
      }

      const encrypted = await api.listVaultItems(token);
      if (!activeProfile.kdfVerifier && encrypted.length > 0) {
        try {
          await decryptJson<VaultItemSecret>(derivedKey, encrypted[0].encryptedData, encrypted[0].iv);
        } catch {
          throw new Error('Incorrect Master Password.');
        }
      }

      const decrypted = await decryptAll(derivedKey, encrypted);
      lastActivityRef.current = Date.now();
      setMasterKey(derivedKey);
      setItems(decrypted);
    },
    [token, profile, refreshProfile]
  );

  const createItem = React.useCallback(
    async (category: VaultCategory, secret: VaultItemSecret) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      const { encryptedData, iv } = await encryptJson(masterKey, secret);
      const saved = await api.createVaultItem(token, { encryptedData, iv, category });
      const decrypted: DecryptedVaultItem = {
        id: saved.id,
        category: saved.category,
        secret,
        createdAt: saved.createdAt,
        updatedAt: saved.updatedAt,
      };
      setItems((prev) => [decrypted, ...prev]);
      return decrypted;
    },
    [token, masterKey]
  );

  const updateItem = React.useCallback(
    async (id: string, category: VaultCategory, secret: VaultItemSecret) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      // Always encrypt with a fresh random 12-byte IV on every update
      const { encryptedData, iv } = await encryptJson(masterKey, secret);
      const saved = await api.updateVaultItem(token, id, { encryptedData, iv, category });
      const decrypted: DecryptedVaultItem = {
        id: saved.id,
        category: saved.category,
        secret,
        createdAt: saved.createdAt,
        updatedAt: saved.updatedAt,
      };
      setItems((prev) => prev.map((it) => (it.id === id ? decrypted : it)));
      return decrypted;
    },
    [token, masterKey]
  );

  const deleteItem = React.useCallback(
    async (id: string) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      await api.deleteVaultItem(token, id);
      setItems((prev) => prev.filter((it) => it.id !== id));
    },
    [token, masterKey]
  );

  const createShareLink = React.useCallback(
    async (secret: VaultItemSecret, expiresInHours: number, maxViews: number) => {
      if (!token) throw new Error('Sign in required.');
      const { key, fragmentKey } = await generateEphemeralShareKey();
      const { encryptedData, iv } = await encryptJson(key, secret);
      const expiresAt = new Date(Date.now() + expiresInHours * 3_600_000).toISOString();
      const created = await api.createShare(token, {
        encryptedData,
        iv,
        expiresAt,
        maxViews,
      });
      // Decryption key lives ONLY in URL fragment (#...) and is NEVER sent to the server
      const url = `${getShareOrigin()}/share/${created.shareId}#${fragmentKey}`;
      return {
        url,
        shareId: created.shareId,
        expiresAt: created.expiresAt,
        maxViews: created.maxViews,
      };
    },
    [token]
  );

  return (
    <VaultContext.Provider
      value={{
        profile,
        profileState,
        isUnlocked: masterKey !== null,
        items,
        loadingItems,
        remainingLockSeconds,
        refreshProfile,
        initializeVault,
        unlockVault,
        lockVault,
        refreshItems,
        createItem,
        updateItem,
        deleteItem,
        createShareLink,
      }}
    >
      {children}
    </VaultContext.Provider>
  );
}

export function useVault() {
  const ctx = React.useContext(VaultContext);
  if (!ctx) throw new Error('useVault must be used within VaultProvider');
  return ctx;
}
