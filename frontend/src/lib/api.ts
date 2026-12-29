import { APP_CONFIG } from '@/lib/config';
import type {
  AuditAction,
  BatchImportResponseDto,
  ConsumeShareResponseDto,
  CreateShareResponseDto,
  DevStatusDto,
  DevTokenResponseDto,
  EncryptedFolderDto,
  EncryptedVaultItemDto,
  FileStoreSummaryDto,
  FolderPermission,
  ItemRestrictionDto,
  ItemTotpEnableDto,
  ItemTotpVerifyDto,
  PagedAuditResponseDto,
  ProfileResponseDto,
  RecipientKeyDto,
  ScanReportDto,
  ScannerStatusDto,
  ShareSummaryDto,
  StoredFileDto,
  TotpEnableDto,
  TotpSetupDto,
  TotpStatusDto,
  TotpVerifyDto,
  VaultCategory,
} from '@/lib/types';

export class ApiError extends Error {
  status: number;
  code?: string;
  fieldErrors?: Record<string, string>;

  constructor(
    status: number,
    message: string,
    fieldErrors?: Record<string, string>,
    code?: string
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.fieldErrors = fieldErrors;
  }
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  token?: string | null,
  vault2faToken?: string | null
): Promise<T> {
  const headers = new Headers(options.headers);
  const isFormData = typeof FormData !== 'undefined' && options.body instanceof FormData;
  if (options.body && !isFormData && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (vault2faToken) {
    headers.set('X-Vault-2FA-Token', vault2faToken);
  }

  const res = await fetch(`${APP_CONFIG.apiBaseUrl}${path}`, {
    ...options,
    headers,
    cache: 'no-store',
  });

  if (res.status === 204) {
    return undefined as T;
  }

  let data: unknown = null;
  const contentType = res.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) {
    try {
      data = await res.json();
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    const errObj = (data ?? {}) as {
      error?: string;
      message?: string;
      fieldErrors?: Record<string, string>;
    };
    throw new ApiError(
      res.status,
      errObj.message ?? `Request failed (${res.status})`,
      errObj.fieldErrors,
      errObj.error
    );
  }

  return data as T;
}

export const api = {
  getDevStatus: () => request<DevStatusDto>('/api/v1/dev/status'),

  mintDevToken: (email: string, roles: string[]) =>
    request<DevTokenResponseDto>('/api/v1/dev/token', {
      method: 'POST',
      body: JSON.stringify({ email, roles }),
    }),

  getProfile: (token: string) => request<ProfileResponseDto>('/api/v1/profile', {}, token),

  initProfile: (
    token: string,
    body: {
      kdfSalt: string;
      kdfIterations: number;
      kdfVerifier: string;
      kdfVerifierIv: string;
      publicKeySpki?: string;
      encryptedPrivateKey?: string;
      privateKeyIv?: string;
    }
  ) =>
    request<ProfileResponseDto>(
      '/api/v1/profile/init',
      { method: 'POST', body: JSON.stringify(body) },
      token
    ),

  saveProfileKeys: (
    token: string,
    body: {
      publicKeySpki: string;
      encryptedPrivateKey: string;
      privateKeyIv: string;
    }
  ) =>
    request<ProfileResponseDto>(
      '/api/v1/profile/keys',
      { method: 'PUT', body: JSON.stringify(body) },
      token
    ),

  listVaultItems: (token: string, vault2faToken?: string | null) =>
    request<EncryptedVaultItemDto[]>('/api/v1/vault', {}, token, vault2faToken),

  createVaultItem: (
    token: string,
    body: {
      encryptedData: string;
      iv: string;
      category: VaultCategory;
      isRestricted?: boolean;
      folderId?: string | null;
    },
    vault2faToken?: string | null
  ) =>
    request<EncryptedVaultItemDto>(
      '/api/v1/vault',
      { method: 'POST', body: JSON.stringify(body) },
      token,
      vault2faToken
    ),

  batchImportVaultItems: (
    token: string,
    items: Array<{
      encryptedData: string;
      iv: string;
      category: VaultCategory;
      isRestricted?: boolean;
      folderId?: string | null;
    }>,
    vault2faToken?: string | null
  ) =>
    request<BatchImportResponseDto>(
      '/api/v1/vault/batch',
      { method: 'POST', body: JSON.stringify({ items }) },
      token,
      vault2faToken
    ),

  updateVaultItem: (
    token: string,
    id: string,
    body: {
      encryptedData: string;
      iv: string;
      category: VaultCategory;
      isRestricted?: boolean;
      folderId?: string | null;
    },
    vault2faToken?: string | null
  ) =>
    request<EncryptedVaultItemDto>(
      `/api/v1/vault/${encodeURIComponent(id)}`,
      { method: 'PUT', body: JSON.stringify(body) },
      token,
      vault2faToken
    ),

  // Folders & Shared Folders
  listFolders: (token: string, vault2faToken?: string | null) =>
    request<EncryptedFolderDto[]>('/api/v1/folders', {}, token, vault2faToken),

  lookupRecipientKey: (token: string, email: string, vault2faToken?: string | null) =>
    request<RecipientKeyDto>(
      `/api/v1/folders/recipient-key?email=${encodeURIComponent(email.trim().toLowerCase())}`,
      {},
      token,
      vault2faToken
    ),

  createFolder: (
    token: string,
    body: {
      encryptedName: string;
      iv: string;
      parentId?: string | null;
      isShared?: boolean;
      ownerWrappedKey?: string | null;
      initialMember?: {
        email: string;
        permission: FolderPermission;
        wrappedFolderKey?: string | null;
      } | null;
    },
    vault2faToken?: string | null
  ) =>
    request<EncryptedFolderDto>(
      '/api/v1/folders',
      { method: 'POST', body: JSON.stringify(body) },
      token,
      vault2faToken
    ),

  updateFolder: (
    token: string,
    id: string,
    body: {
      encryptedName: string;
      iv: string;
      parentId?: string | null;
      isShared?: boolean;
      ownerWrappedKey?: string | null;
    },
    vault2faToken?: string | null
  ) =>
    request<EncryptedFolderDto>(
      `/api/v1/folders/${encodeURIComponent(id)}`,
      { method: 'PUT', body: JSON.stringify(body) },
      token,
      vault2faToken
    ),

  deleteFolder: (token: string, id: string, vault2faToken?: string | null) =>
    request<void>(
      `/api/v1/folders/${encodeURIComponent(id)}`,
      { method: 'DELETE' },
      token,
      vault2faToken
    ),

  addFolderMember: (
    token: string,
    folderId: string,
    body: { email: string; permission: FolderPermission; wrappedFolderKey?: string | null },
    vault2faToken?: string | null
  ) =>
    request<EncryptedFolderDto>(
      `/api/v1/folders/${encodeURIComponent(folderId)}/members`,
      { method: 'POST', body: JSON.stringify(body) },
      token,
      vault2faToken
    ),

  removeFolderMember: (
    token: string,
    folderId: string,
    memberId: string,
    vault2faToken?: string | null
  ) =>
    request<EncryptedFolderDto>(
      `/api/v1/folders/${encodeURIComponent(folderId)}/members/${encodeURIComponent(memberId)}`,
      { method: 'DELETE' },
      token,
      vault2faToken
    ),

  deleteVaultItem: (token: string, id: string, vault2faToken?: string | null) =>
    request<void>(
      `/api/v1/vault/${encodeURIComponent(id)}`,
      { method: 'DELETE' },
      token,
      vault2faToken
    ),

  // Global Vault 2FA
  getGlobal2faStatus: (token: string) =>
    request<TotpStatusDto>('/api/v1/security/2fa/status', {}, token),

  setupGlobal2fa: (token: string) =>
    request<TotpSetupDto>('/api/v1/security/2fa/setup', { method: 'POST' }, token),

  enableGlobal2fa: (token: string, code: string) =>
    request<TotpEnableDto>(
      '/api/v1/security/2fa/enable',
      { method: 'POST', body: JSON.stringify({ code }) },
      token
    ),

  verifyGlobal2fa: (token: string, code: string) =>
    request<TotpVerifyDto>(
      '/api/v1/security/2fa/verify',
      { method: 'POST', body: JSON.stringify({ code }) },
      token
    ),

  disableGlobal2fa: (token: string, code: string) =>
    request<TotpStatusDto>(
      '/api/v1/security/2fa/disable',
      { method: 'POST', body: JSON.stringify({ code }) },
      token
    ),

  // Per-Item Restriction & Dedicated 2FA
  updateItemRestriction: (
    token: string,
    id: string,
    body: { restricted: boolean; code?: string },
    vault2faToken?: string | null
  ) =>
    request<ItemRestrictionDto>(
      `/api/v1/vault/${encodeURIComponent(id)}/restriction`,
      { method: 'PUT', body: JSON.stringify(body) },
      token,
      vault2faToken
    ),

  setupItem2fa: (
    token: string,
    id: string,
    label?: string,
    vault2faToken?: string | null
  ) =>
    request<TotpSetupDto>(
      `/api/v1/vault/${encodeURIComponent(id)}/totp/setup`,
      { method: 'POST', body: JSON.stringify({ label }) },
      token,
      vault2faToken
    ),

  enableItem2fa: (
    token: string,
    id: string,
    code: string,
    vault2faToken?: string | null
  ) =>
    request<ItemTotpEnableDto>(
      `/api/v1/vault/${encodeURIComponent(id)}/totp/enable`,
      { method: 'POST', body: JSON.stringify({ code }) },
      token,
      vault2faToken
    ),

  verifyItem2fa: (
    token: string,
    id: string,
    code: string,
    vault2faToken?: string | null
  ) =>
    request<ItemTotpVerifyDto>(
      `/api/v1/vault/${encodeURIComponent(id)}/totp/verify`,
      { method: 'POST', body: JSON.stringify({ code }) },
      token,
      vault2faToken
    ),

  disableItem2fa: (
    token: string,
    id: string,
    code: string,
    vault2faToken?: string | null
  ) =>
    request<ItemRestrictionDto>(
      `/api/v1/vault/${encodeURIComponent(id)}/totp/disable`,
      { method: 'POST', body: JSON.stringify({ code }) },
      token,
      vault2faToken
    ),

  createShare: (
    token: string,
    body: {
      encryptedData: string;
      iv: string;
      expiresAt: string;
      maxViews: number;
      storedFileId?: string | null;
    }
  ) =>
    request<CreateShareResponseDto>(
      '/api/v1/share',
      { method: 'POST', body: JSON.stringify(body) },
      token
    ),

  listMyShares: (token: string) => request<ShareSummaryDto[]>('/api/v1/share/mine', {}, token),

  revokeShare: (token: string, id: string) =>
    request<void>(`/api/v1/share/${encodeURIComponent(id)}`, { method: 'DELETE' }, token),

  consumeShare: (id: string) =>
    request<ConsumeShareResponseDto>(`/api/v1/share/${encodeURIComponent(id)}`),

  getAuditLogs: (token: string, params: { page: number; size: number; action?: AuditAction | '' }) => {
    const qs = new URLSearchParams({
      page: String(params.page),
      size: String(params.size),
    });
    if (params.action) qs.set('action', params.action);
    return request<PagedAuditResponseDto>(`/api/v1/audit?${qs.toString()}`, {}, token);
  },

  getAdminAuditLogs: (token: string, params: { page: number; size: number }) => {
    const qs = new URLSearchParams({
      page: String(params.page),
      size: String(params.size),
    });
    return request<PagedAuditResponseDto>(`/api/v1/audit/admin?${qs.toString()}`, {}, token);
  },

  // Python Malware & Spoofed-File Scanner
  getScannerStatus: (token: string) =>
    request<ScannerStatusDto>('/api/v1/scanner/status', {}, token),

  scanFile: (token: string, file: File) => {
    const form = new FormData();
    form.append('file', file, file.name);
    return request<ScanReportDto>('/api/v1/scanner/scan', { method: 'POST', body: form }, token);
  },

  // Per-User File Store (7-day auto-delete + cascading One-Time Share destruction)
  listFiles: (token: string) => request<FileStoreSummaryDto>('/api/v1/files', {}, token),

  uploadFile: (token: string, file: File) => {
    const form = new FormData();
    form.append('file', file, file.name);
    return request<StoredFileDto>('/api/v1/files', { method: 'POST', body: form }, token);
  },

  downloadFileBlob: async (token: string, id: string): Promise<Blob> => {
    const res = await fetch(`${APP_CONFIG.apiBaseUrl}/api/v1/files/${encodeURIComponent(id)}/download`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${token}` },
      cache: 'no-store',
    });
    if (!res.ok) {
      let msg = `Download failed (${res.status})`;
      try {
        const data = (await res.json()) as { message?: string };
        if (data.message) msg = data.message;
      } catch {
        // Ignore parse error
      }
      throw new ApiError(res.status, msg);
    }
    return res.blob();
  },

  deleteFile: (token: string, id: string) =>
    request<void>(`/api/v1/files/${encodeURIComponent(id)}`, { method: 'DELETE' }, token),
};
