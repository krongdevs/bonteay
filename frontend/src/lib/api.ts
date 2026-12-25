import { APP_CONFIG } from '@/lib/config';
import type {
  AuditAction,
  ConsumeShareResponseDto,
  CreateShareResponseDto,
  DevStatusDto,
  DevTokenResponseDto,
  EncryptedVaultItemDto,
  PagedAuditResponseDto,
  ProfileResponseDto,
  ShareSummaryDto,
  VaultCategory,
} from '@/lib/types';

export class ApiError extends Error {
  status: number;
  fieldErrors?: Record<string, string>;

  constructor(status: number, message: string, fieldErrors?: Record<string, string>) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.fieldErrors = fieldErrors;
  }
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  token?: string | null
): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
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
    const errObj = (data ?? {}) as { message?: string; fieldErrors?: Record<string, string> };
    throw new ApiError(res.status, errObj.message ?? `Request failed (${res.status})`, errObj.fieldErrors);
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
    }
  ) =>
    request<ProfileResponseDto>(
      '/api/v1/profile/init',
      { method: 'POST', body: JSON.stringify(body) },
      token
    ),

  listVaultItems: (token: string) =>
    request<EncryptedVaultItemDto[]>('/api/v1/vault', {}, token),

  createVaultItem: (
    token: string,
    body: { encryptedData: string; iv: string; category: VaultCategory }
  ) =>
    request<EncryptedVaultItemDto>(
      '/api/v1/vault',
      { method: 'POST', body: JSON.stringify(body) },
      token
    ),

  updateVaultItem: (
    token: string,
    id: string,
    body: { encryptedData: string; iv: string; category: VaultCategory }
  ) =>
    request<EncryptedVaultItemDto>(
      `/api/v1/vault/${encodeURIComponent(id)}`,
      { method: 'PUT', body: JSON.stringify(body) },
      token
    ),

  deleteVaultItem: (token: string, id: string) =>
    request<void>(`/api/v1/vault/${encodeURIComponent(id)}`, { method: 'DELETE' }, token),

  createShare: (
    token: string,
    body: { encryptedData: string; iv: string; expiresAt: string; maxViews: number }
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
};
