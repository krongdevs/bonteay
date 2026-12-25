export type VaultCategory = 'login' | 'card' | 'note';

export interface VaultItemSecret {
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
}

export interface EncryptedVaultItemDto {
  id: string;
  encryptedData: string;
  iv: string;
  category: VaultCategory;
  isRestricted: boolean;
  itemTotpEnabled: boolean;
  itemTotpLabel: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface DecryptedVaultItem {
  id: string;
  category: VaultCategory;
  secret: VaultItemSecret;
  isRestricted: boolean;
  itemTotpEnabled: boolean;
  itemTotpLabel: string | null;
  createdAt: string;
  updatedAt: string;
  decryptionError?: boolean;
}

export interface ProfileResponseDto {
  oidcSub: string;
  email: string;
  kdfSalt: string;
  kdfIterations: number;
  kdfVerifier: string | null;
  kdfVerifierIv: string | null;
  roles: string[];
  totpEnabled: boolean;
  recoveryCodesRemaining: number;
  createdAt: string;
  updatedAt: string;
}

export interface TotpStatusDto {
  enabled: boolean;
  recoveryCodesRemaining: number;
  lockedOut: boolean;
  lockoutSecondsRemaining: number;
}

export interface TotpSetupDto {
  secret: string;
  otpauthUri: string;
  issuer: string;
  account: string;
}

export interface TotpEnableDto {
  enabled: boolean;
  recoveryCodes: string[];
  vault2faToken: string;
  expiresAt: string;
}

export interface TotpVerifyDto {
  verified: boolean;
  usedRecoveryCode: boolean;
  recoveryCodesRemaining: number;
  vault2faToken: string;
  expiresAt: string;
}

export interface ItemRestrictionDto {
  itemId: string;
  isRestricted: boolean;
  itemTotpEnabled: boolean;
  itemTotpLabel: string | null;
}

export interface ItemTotpEnableDto {
  itemId: string;
  isRestricted: boolean;
  itemTotpEnabled: boolean;
  itemTotpLabel: string | null;
  itemToken: string;
  expiresAt: string;
}

export interface ItemTotpVerifyDto {
  itemId: string;
  verified: boolean;
  itemToken: string;
  expiresAt: string;
}

export interface CreateShareResponseDto {
  shareId: string;
  expiresAt: string;
  maxViews: number;
  createdAt: string;
}

export interface ShareSummaryDto {
  id: string;
  expiresAt: string;
  maxViews: number;
  viewCount: number;
  createdAt: string;
}

export interface ConsumeShareResponseDto {
  id: string;
  encryptedData: string;
  iv: string;
  expiresAt: string;
  remainingViews: number;
}

export type AuditAction =
  | 'INIT_VAULT'
  | 'CREATE_ITEM'
  | 'UPDATE_ITEM'
  | 'DELETE_ITEM'
  | 'CREATE_SHARE'
  | 'CONSUME_SHARE'
  | 'REVOKE_SHARE'
  | 'ENABLE_2FA'
  | 'DISABLE_2FA'
  | 'VERIFY_2FA'
  | 'FAIL_2FA'
  | 'USE_RECOVERY_CODE'
  | 'RESTRICT_ITEM'
  | 'ENABLE_ITEM_2FA'
  | 'DISABLE_ITEM_2FA'
  | 'UNLOCK_RESTRICTED_ITEM';

export interface AuditLogDto {
  id: string;
  action: AuditAction;
  ipAddress: string;
  userAgent: string;
  createdAt: string;
}

export interface PagedAuditResponseDto {
  content: AuditLogDto[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
}

export interface DevStatusDto {
  devAuthEnabled: boolean;
  issuer: string;
  oidcConfigured: boolean;
  mode: string;
}

export interface DevTokenResponseDto {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
  sub: string;
  email: string;
  roles: string[];
  issuer: string;
}
