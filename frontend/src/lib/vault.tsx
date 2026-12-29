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
  encryptShareEnvelope,
  generateEphemeralShareKey,
  generateFolderKey,
  generateIdentityKeyPair,
  generateSalt,
  importRecipientPublicKey,
  unlockIdentityPrivateKey,
  unwrapFolderKey,
  verifyMasterKey,
  wrapFolderKey,
} from '@/lib/crypto';
import {
  DEFAULT_SECURITY_PREFS,
  loadSecurityPrefs,
  saveSecurityPrefs,
  type VaultSecurityPrefs,
} from '@/lib/security';
import type {
  DecryptedFolder,
  DecryptedVaultItem,
  EncryptedFolderDto,
  EncryptedVaultItemDto,
  FolderPermission,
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
  folders: DecryptedFolder[];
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
    isRestricted?: boolean,
    folderId?: string | null
  ) => Promise<DecryptedVaultItem>;
  updateItem: (
    id: string,
    category: VaultCategory,
    secret: VaultItemSecret,
    isRestricted?: boolean,
    folderId?: string | null
  ) => Promise<DecryptedVaultItem>;
  deleteItem: (id: string) => Promise<void>;
  importItems: (
    entries: Array<{ category: VaultCategory; secret: VaultItemSecret; folderId?: string | null }>
  ) => Promise<number>;
  createFolder: (
    name: string,
    parentId?: string | null,
    isShared?: boolean,
    initialMember?: { email: string; permission: FolderPermission } | null
  ) => Promise<{ folder: DecryptedFolder; memberKeyStatus: 'encrypted' | 'pending' | null }>;
  updateFolder: (
    id: string,
    name: string,
    parentId?: string | null,
    isShared?: boolean
  ) => Promise<DecryptedFolder>;
  deleteFolder: (id: string) => Promise<void>;
  addFolderMember: (
    folderId: string,
    email: string,
    permission: FolderPermission
  ) => Promise<{ folder: DecryptedFolder; hasKey: boolean; hasVault: boolean }>;
  removeFolderMember: (folderId: string, memberId: string) => Promise<DecryptedFolder>;
  lookupRecipient: (email: string) => Promise<{ email: string; hasVault: boolean; hasPublicKey: boolean }>;
  exportEncryptedBackup: () => Promise<string>;
  createShareLink: (
    secret: VaultItemSecret,
    expiresInHours: number,
    maxViews: number,
    options?: { allowReveal?: boolean; passcode?: string; autoWipeSeconds?: number }
  ) => Promise<{
    url: string;
    shareId: string;
    expiresAt: string;
    maxViews: number;
    passcodeProtected: boolean;
    allowReveal: boolean;
  }>;
}

const VaultContext = React.createContext<VaultContextValue | null>(null);

async function decryptAll(
  masterKey: CryptoKey,
  folderKeys: Map<string, CryptoKey>,
  pendingFolderIds: Set<string>,
  encrypted: EncryptedVaultItemDto[]
): Promise<DecryptedVaultItem[]> {
  return Promise.all(
    encrypted.map(async (item) => {
      const accessRole = item.accessRole ?? 'OWNER';
      const ownerEmail = item.ownerEmail ?? null;

      if (item.folderId && pendingFolderIds.has(item.folderId)) {
        return {
          id: item.id,
          category: item.category,
          folderId: item.folderId,
          accessRole,
          ownerEmail,
          secret: {
            title: 'Awaiting folder key',
            username: '',
            password: '',
            url: '',
            notes: '',
          },
          isRestricted: Boolean(item.isRestricted),
          itemTotpEnabled: Boolean(item.itemTotpEnabled),
          itemTotpLabel: item.itemTotpLabel ?? null,
          createdAt: item.createdAt,
          updatedAt: item.updatedAt,
          decryptionError: true,
        };
      }

      const preferredKey =
        (item.folderId && folderKeys.get(item.folderId)) || masterKey;

      try {
        const secret = await decryptJson<VaultItemSecret>(
          preferredKey,
          item.encryptedData,
          item.iv
        );
        return {
          id: item.id,
          category: item.category,
          folderId: item.folderId ?? null,
          accessRole,
          ownerEmail,
          secret,
          isRestricted: Boolean(item.isRestricted),
          itemTotpEnabled: Boolean(item.itemTotpEnabled),
          itemTotpLabel: item.itemTotpLabel ?? null,
          createdAt: item.createdAt,
          updatedAt: item.updatedAt,
        };
      } catch {
        // Fallback for owner items that may still be encrypted with the personal Master Key
        if (preferredKey !== masterKey && accessRole === 'OWNER') {
          try {
            const secret = await decryptJson<VaultItemSecret>(
              masterKey,
              item.encryptedData,
              item.iv
            );
            return {
              id: item.id,
              category: item.category,
              folderId: item.folderId ?? null,
              accessRole,
              ownerEmail,
              secret,
              isRestricted: Boolean(item.isRestricted),
              itemTotpEnabled: Boolean(item.itemTotpEnabled),
              itemTotpLabel: item.itemTotpLabel ?? null,
              createdAt: item.createdAt,
              updatedAt: item.updatedAt,
            };
          } catch {
            // Fall through to decryption error placeholder
          }
        }
        return {
          id: item.id,
          category: item.category,
          folderId: item.folderId ?? null,
          accessRole,
          ownerEmail,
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

async function decryptAllFolders(
  masterKey: CryptoKey,
  privateKey: CryptoKey | null,
  encrypted: EncryptedFolderDto[]
): Promise<{
  folders: DecryptedFolder[];
  folderKeys: Map<string, CryptoKey>;
  pendingFolderIds: Set<string>;
}> {
  const folderKeys = new Map<string, CryptoKey>();
  const pendingFolderIds = new Set<string>();

  const folders = await Promise.all(
    encrypted.map(async (f) => {
      const accessRole = f.accessRole ?? 'OWNER';
      const ownerEmail = f.ownerEmail ?? null;

      // Case 1: Folder has a wrapped Folder Key (modern E2EE shared folder)
      if (f.wrappedFolderKey) {
        if (!privateKey) {
          pendingFolderIds.add(f.id);
          return {
            id: f.id,
            parentId: f.parentId ?? null,
            name: 'Shared folder (key locked)',
            isShared: Boolean(f.isShared),
            accessRole,
            ownerEmail,
            hasFolderKey: false,
            pendingKeyDecryption: true,
            members: f.members ?? [],
            createdAt: f.createdAt,
            updatedAt: f.updatedAt,
          };
        }
        try {
          const fk = await unwrapFolderKey(f.wrappedFolderKey, privateKey);
          folderKeys.set(f.id, fk);
          const parsed = await decryptJson<{ name: string }>(fk, f.encryptedName, f.iv);
          return {
            id: f.id,
            parentId: f.parentId ?? null,
            name: parsed.name || 'Untitled Folder',
            isShared: Boolean(f.isShared),
            accessRole,
            ownerEmail,
            hasFolderKey: true,
            members: f.members ?? [],
            createdAt: f.createdAt,
            updatedAt: f.updatedAt,
          };
        } catch {
          return {
            id: f.id,
            parentId: f.parentId ?? null,
            name: 'Unable to decrypt',
            isShared: Boolean(f.isShared),
            accessRole,
            ownerEmail,
            hasFolderKey: false,
            members: f.members ?? [],
            createdAt: f.createdAt,
            updatedAt: f.updatedAt,
            decryptionError: true,
          };
        }
      }

      // Case 2: Collaborator invited before their public key existed
      if (accessRole !== 'OWNER') {
        pendingFolderIds.add(f.id);
        return {
          id: f.id,
          parentId: f.parentId ?? null,
          name: ownerEmail ? `Shared by ${ownerEmail}` : 'Shared folder (awaiting key)',
          isShared: true,
          accessRole,
          ownerEmail,
          hasFolderKey: false,
          pendingKeyDecryption: true,
          members: f.members ?? [],
          createdAt: f.createdAt,
          updatedAt: f.updatedAt,
        };
      }

      // Case 3: Owner's personal or legacy folder (encrypted with Master Key)
      try {
        const parsed = await decryptJson<{ name: string }>(masterKey, f.encryptedName, f.iv);
        return {
          id: f.id,
          parentId: f.parentId ?? null,
          name: parsed.name || 'Untitled Folder',
          isShared: Boolean(f.isShared),
          accessRole,
          ownerEmail,
          hasFolderKey: false,
          members: f.members ?? [],
          createdAt: f.createdAt,
          updatedAt: f.updatedAt,
        };
      } catch {
        return {
          id: f.id,
          parentId: f.parentId ?? null,
          name: 'Unable to decrypt',
          isShared: Boolean(f.isShared),
          accessRole,
          ownerEmail,
          hasFolderKey: false,
          members: f.members ?? [],
          createdAt: f.createdAt,
          updatedAt: f.updatedAt,
          decryptionError: true,
        };
      }
    })
  );

  return { folders, folderKeys, pendingFolderIds };
}

export function VaultProvider({ children }: { children: React.ReactNode }) {
  const { session } = useAuth();
  const token = session?.accessToken ?? null;

  // Strictly IN-MEMORY ONLY — never persisted to localStorage, sessionStorage, cookies, or sent to any server.
  const [masterKey, setMasterKey] = React.useState<CryptoKey | null>(null);
  const identityKeysRef = React.useRef<{ publicKey: CryptoKey; privateKey: CryptoKey } | null>(null);
  const folderKeysRef = React.useRef<Map<string, CryptoKey>>(new Map());
  const [vault2faToken, setVault2faToken] = React.useState<string | null>(null);
  const [unlockedRestrictedItems, setUnlockedRestrictedItems] = React.useState<
    Record<string, number>
  >({});
  const [profile, setProfile] = React.useState<ProfileResponseDto | null>(null);
  const [profileState, setProfileState] = React.useState<ProfileState>('unknown');
  const [items, setItems] = React.useState<DecryptedVaultItem[]>([]);
  const [folders, setFolders] = React.useState<DecryptedFolder[]>([]);
  const itemsRef = React.useRef<DecryptedVaultItem[]>([]);
  const foldersRef = React.useRef<DecryptedFolder[]>([]);
  const [loadingItems, setLoadingItems] = React.useState(false);

  React.useEffect(() => {
    itemsRef.current = items;
  }, [items]);

  React.useEffect(() => {
    foldersRef.current = folders;
  }, [folders]);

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
    identityKeysRef.current = null;
    folderKeysRef.current = new Map();
    setVault2faToken(null);
    setUnlockedRestrictedItems({});
    setItems([]);
    setFolders([]);
    itemsRef.current = [];
    foldersRef.current = [];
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

  const ensureIdentityKeys = React.useCallback(
    async (activeMasterKey?: CryptoKey, activeProfile?: ProfileResponseDto | null) => {
      if (identityKeysRef.current) {
        return identityKeysRef.current;
      }
      const key = activeMasterKey ?? masterKey;
      const prof = activeProfile ?? profile;
      if (!token || !key || !prof) {
        throw new Error('Vault is locked.');
      }
      if (prof.publicKeySpki && prof.encryptedPrivateKey && prof.privateKeyIv) {
        const [publicKey, privateKey] = await Promise.all([
          importRecipientPublicKey(prof.publicKeySpki),
          unlockIdentityPrivateKey(key, prof.encryptedPrivateKey, prof.privateKeyIv),
        ]);
        const pair = { publicKey, privateKey };
        identityKeysRef.current = pair;
        return pair;
      }
      // Auto-provision identity keypair for legacy profiles initialized before V5
      const generated = await generateIdentityKeyPair(key);
      const updatedProfile = await api.saveProfileKeys(token, {
        publicKeySpki: generated.publicKeySpki,
        encryptedPrivateKey: generated.encryptedPrivateKey,
        privateKeyIv: generated.privateKeyIv,
      });
      setProfile(updatedProfile);
      const pair = { publicKey: generated.publicKey, privateKey: generated.privateKey };
      identityKeysRef.current = pair;
      return pair;
    },
    [token, masterKey, profile]
  );

  const refreshItemsWithKey = React.useCallback(
    async (key: CryptoKey, activeToken: string, active2faToken?: string | null) => {
      setLoadingItems(true);
      try {
        const privateKey = identityKeysRef.current?.privateKey ?? null;
        const [encryptedItems, encryptedFolders] = await Promise.all([
          api.listVaultItems(activeToken, active2faToken),
          api.listFolders(activeToken, active2faToken).catch(() => [] as EncryptedFolderDto[]),
        ]);
        const folderResult = await decryptAllFolders(key, privateKey, encryptedFolders);
        folderKeysRef.current = folderResult.folderKeys;
        const decryptedItems = await decryptAll(
          key,
          folderResult.folderKeys,
          folderResult.pendingFolderIds,
          encryptedItems
        );
        setItems(decryptedItems);
        setFolders(folderResult.folders);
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
      const generatedKeys = await generateIdentityKeyPair(derivedKey);

      const created = await api.initProfile(token, {
        kdfSalt: salt,
        kdfIterations: iterations,
        kdfVerifier,
        kdfVerifierIv,
        publicKeySpki: generatedKeys.publicKeySpki,
        encryptedPrivateKey: generatedKeys.encryptedPrivateKey,
        privateKeyIv: generatedKeys.privateKeyIv,
      });

      lastActivityRef.current = Date.now();
      identityKeysRef.current = {
        publicKey: generatedKeys.publicKey,
        privateKey: generatedKeys.privateKey,
      };
      folderKeysRef.current = new Map();
      setProfile(created);
      setProfileState('ready');
      setMasterKey(derivedKey);
      setVault2faToken(null);
      setItems([]);
      setFolders([]);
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

      const [encrypted, encryptedFolders] = await Promise.all([
        api.listVaultItems(token, active2faToken),
        api.listFolders(token, active2faToken).catch(() => [] as EncryptedFolderDto[]),
      ]);
      if (!activeProfile.kdfVerifier && encrypted.length > 0) {
        try {
          await decryptJson<VaultItemSecret>(derivedKey, encrypted[0].encryptedData, encrypted[0].iv);
        } catch {
          throw new Error('Incorrect Master Password.');
        }
      }

      // Unlock or auto-provision RSA-OAEP identity keypair for E2EE shared folders
      let unlockedPrivateKey: CryptoKey | null = null;
      try {
        const pair = await ensureIdentityKeys(derivedKey, activeProfile);
        unlockedPrivateKey = pair.privateKey;
      } catch {
        // Non-fatal during unlock: personal vault stays accessible even if key sync fails temporarily
        unlockedPrivateKey = null;
      }

      const folderResult = await decryptAllFolders(derivedKey, unlockedPrivateKey, encryptedFolders);
      folderKeysRef.current = folderResult.folderKeys;
      const decrypted = await decryptAll(
        derivedKey,
        folderResult.folderKeys,
        folderResult.pendingFolderIds,
        encrypted
      );
      lastActivityRef.current = Date.now();
      setMasterKey(derivedKey);
      setItems(decrypted);
      setFolders(folderResult.folders);
    },
    [token, profile, vault2faToken, refreshProfile, ensureIdentityKeys]
  );

  const lookupRecipient = React.useCallback(
    async (email: string) => {
      if (!token) throw new Error('Sign in required.');
      const res = await api.lookupRecipientKey(token, email, vault2faToken);
      return {
        email: res.email,
        hasVault: res.hasVault,
        hasPublicKey: Boolean(res.publicKeySpki),
      };
    },
    [token, vault2faToken]
  );

  const createItem = React.useCallback(
    async (
      category: VaultCategory,
      secret: VaultItemSecret,
      isRestricted = false,
      folderId: string | null = null
    ) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      const targetKey = (folderId && folderKeysRef.current.get(folderId)) || masterKey;
      const { encryptedData, iv } = await encryptJson(targetKey, secret);
      const saved = await api.createVaultItem(
        token,
        { encryptedData, iv, category, isRestricted, folderId },
        vault2faToken
      );
      const decrypted: DecryptedVaultItem = {
        id: saved.id,
        category: saved.category,
        folderId: saved.folderId ?? null,
        accessRole: saved.accessRole ?? 'OWNER',
        ownerEmail: saved.ownerEmail ?? null,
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
      isRestricted?: boolean,
      folderId?: string | null
    ) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      const existing = itemsRef.current.find((it) => it.id === id);
      const effectiveFolderId = folderId === undefined ? existing?.folderId ?? null : folderId;
      const targetKey =
        (effectiveFolderId && folderKeysRef.current.get(effectiveFolderId)) || masterKey;
      // Always encrypt with a fresh random 12-byte IV on every update (re-encrypts cleanly when moving folders!)
      const { encryptedData, iv } = await encryptJson(targetKey, secret);
      const saved = await api.updateVaultItem(
        token,
        id,
        { encryptedData, iv, category, isRestricted, folderId: folderId ?? '' },
        vault2faToken
      );
      const decrypted: DecryptedVaultItem = {
        id: saved.id,
        category: saved.category,
        folderId: saved.folderId ?? null,
        accessRole: saved.accessRole ?? existing?.accessRole ?? 'OWNER',
        ownerEmail: saved.ownerEmail ?? existing?.ownerEmail ?? null,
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

  const importItems = React.useCallback(
    async (
      entries: Array<{ category: VaultCategory; secret: VaultItemSecret; folderId?: string | null }>
    ) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      const payload = await Promise.all(
        entries.map(async (entry) => {
          const targetKey =
            (entry.folderId && folderKeysRef.current.get(entry.folderId)) || masterKey;
          const { encryptedData, iv } = await encryptJson(targetKey, entry.secret);
          return {
            encryptedData,
            iv,
            category: entry.category,
            folderId: entry.folderId ?? null,
          };
        })
      );
      let importedTotal = 0;
      // Chunk into batches of 500 matching backend limit
      for (let i = 0; i < payload.length; i += 500) {
        const slice = payload.slice(i, i + 500);
        const res = await api.batchImportVaultItems(token, slice, vault2faToken);
        importedTotal += res.importedCount;
      }
      await refreshItemsWithKey(masterKey, token, vault2faToken);
      return importedTotal;
    },
    [token, masterKey, vault2faToken, refreshItemsWithKey]
  );

  const reencryptItemsInFolder = React.useCallback(
    async (folderId: string, nextKey: CryptoKey, nextFolderIdForApi?: string) => {
      if (!token) throw new Error('Sign in required.');
      const targetItems = itemsRef.current.filter(
        (it) => it.folderId === folderId && !it.decryptionError
      );
      for (const item of targetItems) {
        const { encryptedData, iv } = await encryptJson(nextKey, item.secret);
        await api.updateVaultItem(
          token,
          item.id,
          {
            encryptedData,
            iv,
            category: item.category,
            isRestricted: item.isRestricted,
            folderId: nextFolderIdForApi !== undefined ? nextFolderIdForApi : folderId,
          },
          vault2faToken
        );
      }
    },
    [token, vault2faToken]
  );

  const upgradeFolderToE2ee = React.useCallback(
    async (folder: DecryptedFolder): Promise<CryptoKey> => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      const existingFk = folderKeysRef.current.get(folder.id);
      if (existingFk) return existingFk;

      const pair = await ensureIdentityKeys();
      const newFolderKey = await generateFolderKey();
      const ownerWrappedKey = await wrapFolderKey(newFolderKey, pair.publicKey);
      const { encryptedData, iv } = await encryptJson(newFolderKey, { name: folder.name });

      await api.updateFolder(
        token,
        folder.id,
        {
          encryptedName: encryptedData,
          iv,
          parentId: folder.parentId,
          isShared: true,
          ownerWrappedKey,
        },
        vault2faToken
      );

      folderKeysRef.current.set(folder.id, newFolderKey);
      // Re-encrypt existing records in this folder under the new Folder Key so teammates can decrypt them
      await reencryptItemsInFolder(folder.id, newFolderKey, folder.id);
      return newFolderKey;
    },
    [token, masterKey, vault2faToken, ensureIdentityKeys, reencryptItemsInFolder]
  );

  const createFolder = React.useCallback(
    async (
      name: string,
      parentId: string | null = null,
      isShared = false,
      initialMember: { email: string; permission: FolderPermission } | null = null
    ) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      const cleanName = name.trim();
      const shouldShare = isShared || Boolean(initialMember?.email?.trim());

      let folderKey: CryptoKey | null = null;
      let ownerWrappedKey: string | null = null;
      let initialMemberPayload: {
        email: string;
        permission: FolderPermission;
        wrappedFolderKey?: string | null;
      } | null = null;
      let memberKeyStatus: 'encrypted' | 'pending' | null = null;

      if (shouldShare) {
        const pair = await ensureIdentityKeys();
        folderKey = await generateFolderKey();
        ownerWrappedKey = await wrapFolderKey(folderKey, pair.publicKey);

        if (initialMember && initialMember.email.trim()) {
          const cleanEmail = initialMember.email.trim().toLowerCase();
          const recipient = await api.lookupRecipientKey(token, cleanEmail, vault2faToken);
          let wrappedForMember: string | null = null;
          if (recipient.publicKeySpki) {
            const recipientPub = await importRecipientPublicKey(recipient.publicKeySpki);
            wrappedForMember = await wrapFolderKey(folderKey, recipientPub);
            memberKeyStatus = 'encrypted';
          } else {
            memberKeyStatus = 'pending';
          }
          initialMemberPayload = {
            email: cleanEmail,
            permission: initialMember.permission,
            wrappedFolderKey: wrappedForMember,
          };
        }
      }

      const encryptKey = folderKey ?? masterKey;
      const { encryptedData, iv } = await encryptJson(encryptKey, { name: cleanName });
      const saved = await api.createFolder(
        token,
        {
          encryptedName: encryptedData,
          iv,
          parentId,
          isShared: shouldShare,
          ownerWrappedKey,
          initialMember: initialMemberPayload,
        },
        vault2faToken
      );

      if (folderKey) {
        folderKeysRef.current.set(saved.id, folderKey);
      }

      const decrypted: DecryptedFolder = {
        id: saved.id,
        parentId: saved.parentId ?? null,
        name: cleanName,
        isShared: Boolean(saved.isShared),
        accessRole: saved.accessRole ?? 'OWNER',
        ownerEmail: saved.ownerEmail ?? null,
        hasFolderKey: Boolean(folderKey),
        members: saved.members ?? [],
        createdAt: saved.createdAt,
        updatedAt: saved.updatedAt,
      };
      setFolders((prev) => [...prev, decrypted]);
      return { folder: decrypted, memberKeyStatus };
    },
    [token, masterKey, vault2faToken, ensureIdentityKeys]
  );

  const updateFolder = React.useCallback(
    async (id: string, name: string, parentId: string | null = null, isShared?: boolean) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      const cleanName = name.trim();
      const existing = foldersRef.current.find((f) => f.id === id);
      let fk = folderKeysRef.current.get(id) ?? null;
      let ownerWrappedKey: string | null = null;
      let upgradingToShared = false;

      if (isShared && !fk && existing?.accessRole === 'OWNER') {
        const pair = await ensureIdentityKeys();
        fk = await generateFolderKey();
        ownerWrappedKey = await wrapFolderKey(fk, pair.publicKey);
        upgradingToShared = true;
      }

      const encryptKey = fk ?? masterKey;
      const { encryptedData, iv } = await encryptJson(encryptKey, { name: cleanName });
      const saved = await api.updateFolder(
        token,
        id,
        { encryptedName: encryptedData, iv, parentId, isShared, ownerWrappedKey },
        vault2faToken
      );

      if (upgradingToShared && fk) {
        folderKeysRef.current.set(id, fk);
        await reencryptItemsInFolder(id, fk, id);
      }

      const decrypted: DecryptedFolder = {
        id: saved.id,
        parentId: saved.parentId ?? null,
        name: cleanName,
        isShared: Boolean(saved.isShared),
        accessRole: saved.accessRole ?? existing?.accessRole ?? 'OWNER',
        ownerEmail: saved.ownerEmail ?? existing?.ownerEmail ?? null,
        hasFolderKey: Boolean(fk),
        members: saved.members ?? [],
        createdAt: saved.createdAt,
        updatedAt: saved.updatedAt,
      };
      setFolders((prev) => prev.map((f) => (f.id === id ? decrypted : f)));
      return decrypted;
    },
    [token, masterKey, vault2faToken, ensureIdentityKeys, reencryptItemsInFolder]
  );

  const deleteFolder = React.useCallback(
    async (id: string) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');

      // Collect folder and all nested subfolders so items encrypted with Folder Keys
      // are safely re-encrypted back to the owner's Master Key before the folder key is deleted.
      const allFolders = foldersRef.current;
      const childrenByParent = new Map<string, string[]>();
      for (const f of allFolders) {
        if (f.parentId) {
          const list = childrenByParent.get(f.parentId) ?? [];
          list.push(f.id);
          childrenByParent.set(f.parentId, list);
        }
      }
      const toRemove = new Set<string>([id]);
      const queue = [id];
      while (queue.length > 0) {
        const cur = queue.shift()!;
        for (const childId of childrenByParent.get(cur) ?? []) {
          if (!toRemove.has(childId)) {
            toRemove.add(childId);
            queue.push(childId);
          }
        }
      }

      for (const fid of toRemove) {
        if (folderKeysRef.current.has(fid)) {
          await reencryptItemsInFolder(fid, masterKey, '');
        }
      }

      await api.deleteFolder(token, id, vault2faToken);
      for (const fid of toRemove) {
        folderKeysRef.current.delete(fid);
      }
      await refreshItemsWithKey(masterKey, token, vault2faToken);
    },
    [token, masterKey, vault2faToken, reencryptItemsInFolder, refreshItemsWithKey]
  );

  const addFolderMember = React.useCallback(
    async (folderId: string, email: string, permission: FolderPermission) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      const cleanEmail = email.trim().toLowerCase();
      const targetFolder = foldersRef.current.find((f) => f.id === folderId);

      // Ensure we have a Folder Key (upgrade legacy personal folder seamlessly when owner shares it)
      let fk = folderKeysRef.current.get(folderId) ?? null;
      if (!fk && targetFolder && targetFolder.accessRole === 'OWNER') {
        fk = await upgradeFolderToE2ee(targetFolder);
      }

      const recipient = await api.lookupRecipientKey(token, cleanEmail, vault2faToken);
      let wrappedFolderKey: string | null = null;
      if (fk && recipient.publicKeySpki) {
        const recipientPub = await importRecipientPublicKey(recipient.publicKeySpki);
        wrappedFolderKey = await wrapFolderKey(fk, recipientPub);
      }

      const saved = await api.addFolderMember(
        token,
        folderId,
        { email: cleanEmail, permission, wrappedFolderKey },
        vault2faToken
      );

      let updatedFolder: DecryptedFolder | null = null;
      setFolders((prev) =>
        prev.map((f) => {
          if (f.id !== folderId) return f;
          updatedFolder = {
            ...f,
            parentId: saved.parentId ?? null,
            isShared: Boolean(saved.isShared),
            accessRole: saved.accessRole ?? f.accessRole,
            ownerEmail: saved.ownerEmail ?? f.ownerEmail,
            hasFolderKey: Boolean(fk) || f.hasFolderKey,
            members: saved.members ?? [],
            updatedAt: saved.updatedAt,
          };
          return updatedFolder;
        })
      );

      const fallback: DecryptedFolder = updatedFolder ?? {
        id: saved.id,
        parentId: saved.parentId ?? null,
        name: targetFolder?.name ?? 'Shared Folder',
        isShared: Boolean(saved.isShared),
        accessRole: saved.accessRole ?? 'OWNER',
        ownerEmail: saved.ownerEmail ?? null,
        hasFolderKey: Boolean(fk),
        members: saved.members ?? [],
        createdAt: saved.createdAt,
        updatedAt: saved.updatedAt,
      };

      return {
        folder: fallback,
        hasKey: Boolean(wrappedFolderKey),
        hasVault: recipient.hasVault,
      };
    },
    [token, masterKey, vault2faToken, upgradeFolderToE2ee]
  );

  const removeFolderMember = React.useCallback(
    async (folderId: string, memberId: string) => {
      if (!token || !masterKey) throw new Error('Vault is locked.');
      const saved = await api.removeFolderMember(token, folderId, memberId, vault2faToken);

      let updatedFolder: DecryptedFolder | null = null;
      setFolders((prev) =>
        prev.map((f) => {
          if (f.id !== folderId) return f;
          updatedFolder = {
            ...f,
            parentId: saved.parentId ?? null,
            isShared: Boolean(saved.isShared),
            accessRole: saved.accessRole ?? f.accessRole,
            ownerEmail: saved.ownerEmail ?? f.ownerEmail,
            members: saved.members ?? [],
            updatedAt: saved.updatedAt,
          };
          return updatedFolder;
        })
      );

      return (
        updatedFolder ?? {
          id: saved.id,
          parentId: saved.parentId ?? null,
          name: foldersRef.current.find((f) => f.id === folderId)?.name ?? 'Shared Folder',
          isShared: Boolean(saved.isShared),
          accessRole: saved.accessRole ?? 'OWNER',
          ownerEmail: saved.ownerEmail ?? null,
          hasFolderKey: folderKeysRef.current.has(folderId),
          members: saved.members ?? [],
          createdAt: saved.createdAt,
          updatedAt: saved.updatedAt,
        }
      );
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
      format: 'bonteay-encrypted-backup-v1',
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
    async (
      secret: VaultItemSecret,
      expiresInHours: number,
      maxViews: number,
      options?: { allowReveal?: boolean; passcode?: string; autoWipeSeconds?: number }
    ) => {
      if (!token) throw new Error('Sign in required.');
      const allowReveal = Boolean(options?.allowReveal);
      const passcode = options?.passcode?.trim() ?? '';
      const autoWipeSeconds = options?.autoWipeSeconds ?? 300;
      const { key, fragmentKey } = await generateEphemeralShareKey();
      const { encryptedData, iv } = await encryptShareEnvelope(
        key,
        secret,
        { allowReveal, autoWipeSeconds },
        passcode || undefined
      );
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
        passcodeProtected: Boolean(passcode),
        allowReveal,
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
        folders,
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
        importItems,
        createFolder,
        updateFolder,
        deleteFolder,
        addFolderMember,
        removeFolderMember,
        lookupRecipient,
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
