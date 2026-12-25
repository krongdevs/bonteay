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
import {
  DEFAULT_SECURITY_PREFS,
  loadSecurityPrefs,
  saveSecurityPrefs,
  type VaultSecurityPrefs,
} from '@/lib/security';
import type {
  DecryptedVaultItem,
  EncryptedVaultItemDto,
  ProfileResponseDto,
  VaultCategory,
  VaultItemSecret,
} from '@/lib/types';

type ProfileState = 'unknown' | 'loading' | 'uninitialized' | 'ready' | 'error';

export class Vault2faRequiredError extends Error {
  constructor(message = 'Global Vault 2FA code required.') {
    super(message);
    this.name = 'Vault2faRequiredError';
  }
}

interface VaultContextValue {
  profile: ProfileResponseDto | null;
  profileState: ProfileState;
  isUnlocked: boolean;
  vault2faToken: string | null;
  items: DecryptedVaultItem[];
  loadingItems: boolean;
  remainingLockSeconds: number;
  securityPrefs: VaultSecurityPrefs;
  updateSecurityPrefs: (next: Partial<VaultSecurityPrefs>) => void;
  setVault2faToken: (token: string | null) => void;
  unlockedRestrictedItems: Record<string, number>;
  isItemUnlocked: (id: string) => boolean;
  markItemUnlocked: (id: string, expiresAtIso: string) => void;
  lockRestrictedItems: () => void;
  patchItemFlags: (
    id: string,
    patch: Partial<Pick<DecryptedVaultItem, 'isRestricted' | 'itemTotpEnabled' | 'itemTotpLabel'>>
  ) => void;
  refreshProfile: () => Promise<ProfileResponseDto | null>;
  initializeVault: (masterPassword: string) => Promise<void>;
  unlockVault: (masterPassword: string, twoFactorCode?: string) => Promise<void>;
  verifyMasterPassword: (masterPassword: string) => Promise<boolean>;
  lockVault: () => void;
  refreshItems: () => Promise<void>;
  createItem: (
    category: VaultCategory,
    secret: VaultItemSecret,
    isRestricted?: boolean
  ) => Promise<DecryptedVaultItem>;
  updateItem: (
    id: string,
    category: VaultCategory,
    secret: VaultItemSecret,
    isRestricted?: boolean
  ) => Promise<DecryptedVaultItem>;
  deleteItem: (id: string) => Promise<void>;
  exportEncryptedBackup: () => Promise<string>;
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
          isRestricted: Boolean(item.isRestricted),
          itemTotpEnabled: Boolean(item.itemTotpEnabled),
          itemTotpLabel: item.itemTotpLabel ?? null,
          createdAt: item.createdAt,
          updatedAt: item.updatedAt,
        };
      } catch {
        return {
          id: item.id,
          category: item.category,
          secret: { title: 'Unable to decrypt', username: '', password: '', url: '', notes: '' },
          isRestricted: Boolean(item.isRestricted),
          itemTotpEnabled: Boolean(item.itemTotpEnabled),
          itemTotpLabel: item.itemTotpLabel ?? null,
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
  const [vault2faToken, setVault2faToken] = React.useState<string | null>(null);
  const [unlockedRestrictedItems, setUnlockedRestrictedItems] = React.useState<
    Record<string, number>
  >({});
  const [profile, setProfile] = React.useState<ProfileResponseDto | null>(null);
  const [profileState, setProfileState] = React.useState<ProfileState>('unknown');
  const [items, setItems] = React.useState<DecryptedVaultItem[]>([]);
  const [loadingItems, setLoadingItems] = React.useState(false);

  const [securityPrefs, setSecurityPrefs] = React.useState<VaultSecurityPrefs>(
    DEFAULT_SECURITY_PREFS
  );

  React.useEffect(() => {
    setSecurityPrefs(loadSecurityPrefs());
  }, []);

  const timeoutSeconds =
    (securityPrefs.autoLockMinutes || APP_CONFIG.autoLockMinutes) * 60;
  const lastActivityRef = React.useRef<number>(Date.now());
  const [remainingLockSeconds, setRemainingLockSeconds] = React.useState(timeoutSeconds);

  const updateSecurityPrefs = React.useCallback((next: Partial<VaultSecurityPrefs>) => {
    setSecurityPrefs((prev) => {
      const merged = { ...prev, ...next };
      saveSecurityPrefs(merged);
      return merged;
    });
  }, []);

  const lockRestrictedItems = React.useCallback(() => {
    setUnlockedRestrictedItems({});
  }, []);

  const markItemUnlocked = React.useCallback((id: string, expiresAtIso: string) => {
    const expMs = new Date(expiresAtIso).getTime();
    setUnlockedRestrictedItems((prev) => ({
      ...prev,
      [id]: Number.isFinite(expMs) ? expMs : Date.now() + 60_000,
    }));
  }, []);

  const isItemUnlocked = React.useCallback(
    (id: string) => {
      const exp = unlockedRestrictedItems[id];
      return typeof exp === 'number' && exp > Date.now();
    },
    [unlockedRestrictedItems]
  );

  const patchItemFlags = React.useCallback(
    (
      id: string,
      patch: Partial<
        Pick<DecryptedVaultItem, 'isRestricted' | 'itemTotpEnabled' | 'itemTotpLabel'>
      >
    ) => {
      setItems((prev) => prev.map((it) => (it.id === id ? { ...it, ...patch } : it)));
    },
    []
  );

  const lockVault = React.useCallback(() => {
    setMasterKey(null);
    setVault2faToken(null);
    setUnlockedRestrictedItems({});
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

  // Re-lock restricted items immediately when switching browser tab (if enabled)
  React.useEffect(() => {
    if (!securityPrefs.hideOnTabBlur) return;
    const handleVisibility = () => {
      if (document.visibilityState === 'hidden') {
        lockRestrictedItems();
      }
    };
    document.addEventListener('visibilitychange', handleVisibility);
    return () => document.removeEventListener('visibilitychange', handleVisibility);
  }, [securityPrefs.hideOnTabBlur, lockRestrictedItems]);

  // Expire per-item unlock grants automatically
  React.useEffect(() => {
    const keys = Object.keys(unlockedRestrictedItems);
    if (keys.length === 0) return;
    const id = window.setInterval(() => {
      const now = Date.now();
      setUnlockedRestrictedItems((prev) => {
        let changed = false;
        const next: Record<string, number> = {};
        for (const [k, exp] of Object.entries(prev)) {
          if (exp > now) {
            next[k] = exp;
          } else {
            changed = true;
          }
        }
        return changed ? next : prev;
      });
    }, 1000);
    return () => window.clearInterval(id);
  }, [unlockedRestrictedItems]);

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
    async (key: CryptoKey, activeToken: string, active2faToken?: string | null) => {
      setLoadingItems(true);
      try {
        const encrypted = await api.listVaultItems(activeToken, active2faToken);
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
    await refreshItemsWithKey(masterKey, token, vault2faToken);
  }, [token, masterKey, vault2faToken, refreshItemsWithKey]);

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
      setVault2faToken(null);
      setItems([]);
    },
    [token]
  );

  const verifyMasterPassword = React.useCallback(
    async (masterPassword: string): Promise<boolean> => {
      const activeProfile = profile ?? (await refreshProfile());
      if (!activeProfile) return false;
      const derivedKey = await deriveMasterKey(
        masterPassword,
        activeProfile.kdfSalt,
        activeProfile.kdfIterations
      );
      if (activeProfile.kdfVerifier && activeProfile.kdfVerifierIv) {
        return verifyMasterKey(
          derivedKey,
          activeProfile.kdfVerifier,
          activeProfile.kdfVerifierIv
        );
      }
      return true;
    },
    [profile, refreshProfile]
  );

  const unlockVault = React.useCallback(
    async (masterPassword: string, twoFactorCode?: string) => {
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

      let active2faToken = vault2faToken;
      if (activeProfile.totpEnabled) {
        if (!twoFactorCode || !twoFactorCode.trim()) {
          throw new Vault2faRequiredError();
        }
        const verified = await api.verifyGlobal2fa(token, twoFactorCode.trim());
        active2faToken = verified.vault2faToken;
        setVault2faToken(active2faToken);
        setProfile((prev) =>
          prev
            ? { ...prev, recoveryCodesRemaining: verified.recoveryCodesRemaining }
            : prev
        );
      }

      const encrypted = await api.listVaultItems(token, active2faToken);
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
    [token, profile, vault2faToken, refreshProfile]
  );

  const createItem = React.useCallback(
    async (category: VaultCategory, secret: VaultItemSecret, isRestricted = false) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      const { encryptedData, iv } = await encryptJson(masterKey, secret);
      const saved = await api.createVaultItem(
        token,
        { encryptedData, iv, category, isRestricted },
        vault2faToken
      );
      const decrypted: DecryptedVaultItem = {
        id: saved.id,
        category: saved.category,
        secret,
        isRestricted: Boolean(saved.isRestricted),
        itemTotpEnabled: Boolean(saved.itemTotpEnabled),
        itemTotpLabel: saved.itemTotpLabel ?? null,
        createdAt: saved.createdAt,
        updatedAt: saved.updatedAt,
      };
      setItems((prev) => [decrypted, ...prev]);
      return decrypted;
    },
    [token, masterKey, vault2faToken]
  );

  const updateItem = React.useCallback(
    async (
      id: string,
      category: VaultCategory,
      secret: VaultItemSecret,
      isRestricted?: boolean
    ) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      // Always encrypt with a fresh random 12-byte IV on every update
      const { encryptedData, iv } = await encryptJson(masterKey, secret);
      const saved = await api.updateVaultItem(
        token,
        id,
        { encryptedData, iv, category, isRestricted },
        vault2faToken
      );
      const decrypted: DecryptedVaultItem = {
        id: saved.id,
        category: saved.category,
        secret,
        isRestricted: Boolean(saved.isRestricted),
        itemTotpEnabled: Boolean(saved.itemTotpEnabled),
        itemTotpLabel: saved.itemTotpLabel ?? null,
        createdAt: saved.createdAt,
        updatedAt: saved.updatedAt,
      };
      setItems((prev) => prev.map((it) => (it.id === id ? decrypted : it)));
      return decrypted;
    },
    [token, masterKey, vault2faToken]
  );

  const deleteItem = React.useCallback(
    async (id: string) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      await api.deleteVaultItem(token, id, vault2faToken);
      setItems((prev) => prev.filter((it) => it.id !== id));
    },
    [token, masterKey, vault2faToken]
  );

  const exportEncryptedBackup = React.useCallback(async () => {
    if (!token || !profile) throw new Error('Vault must be unlocked.');
    const encrypted = await api.listVaultItems(token, vault2faToken);
    const backup = {
      format: 'angkorvault-encrypted-backup-v1',
      exportedAt: new Date().toISOString(),
      email: profile.email,
      kdfSalt: profile.kdfSalt,
      kdfIterations: profile.kdfIterations,
      kdfVerifier: profile.kdfVerifier,
      kdfVerifierIv: profile.kdfVerifierIv,
      items: encrypted.map((item) => ({
        id: item.id,
        category: item.category,
        isRestricted: item.isRestricted,
        encryptedData: item.encryptedData,
        iv: item.iv,
        createdAt: item.createdAt,
        updatedAt: item.updatedAt,
      })),
    };
    return JSON.stringify(backup, null, 2);
  }, [token, profile, vault2faToken]);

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
        vault2faToken,
        items,
        loadingItems,
        remainingLockSeconds,
        securityPrefs,
        updateSecurityPrefs,
        setVault2faToken,
        unlockedRestrictedItems,
        isItemUnlocked,
        markItemUnlocked,
        lockRestrictedItems,
        patchItemFlags,
        refreshProfile,
        initializeVault,
        unlockVault,
        verifyMasterPassword,
        lockVault,
        refreshItems,
        createItem,
        updateItem,
        deleteItem,
        exportEncryptedBackup,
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
