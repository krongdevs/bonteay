export type VaultCategory =
  | 'login'
  | 'card'
  | 'note'
  | 'contact'
  | 'address'
  | 'bank_account'
  | 'file'
  | 'photo'
  | 'drivers_license'
  | 'birth_certificate'
  | 'database'
  | 'server'
  | 'health_insurance'
  | 'membership'
  | 'passport'
  | 'identity_card'
  | 'software_license'
  | 'ssh_key'
  | 'property_file'
  | 'wifi';

export interface EncryptedAttachment {
  name: string;
  mimeType: string;
  size: number;
  /** Base64-encoded file bytes (encrypted inside AES-256-GCM vault payload) */
  dataBase64: string;
}

export interface VaultTotpConfig {
  /** Base32 TOTP secret (encrypted strictly inside AES-256-GCM vault payload) */
  secret: string;
  issuer?: string;
  label?: string;
  digits?: 6 | 8;
  period?: number;
  algorithm?: 'SHA-1' | 'SHA-256' | 'SHA-512';
}

export interface VaultItemSecret {
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  /** Structured fields for all 20 record types (encrypted inside AES-256-GCM payload) */
  fields?: Record<string, string>;
  /** Optional encrypted file or photo attachment (max 1.5 MB raw) */
  attachment?: EncryptedAttachment | null;
  /** Optional built-in Keeper-style per-record TOTP authenticator (client-side zero-knowledge) */
  totp?: VaultTotpConfig | null;
}

export interface EncryptedVaultItemDto {
  id: string;
  encryptedData: string;
  iv: string;
  category: VaultCategory;
  folderId: string | null;
  accessRole?: FolderAccessRole;
  ownerEmail?: string | null;
  isRestricted: boolean;
  itemTotpEnabled: boolean;
  itemTotpLabel: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface DecryptedVaultItem {
  id: string;
  category: VaultCategory;
  folderId: string | null;
  accessRole: FolderAccessRole;
  ownerEmail: string | null;
  secret: VaultItemSecret;
  isRestricted: boolean;
  itemTotpEnabled: boolean;
  itemTotpLabel: string | null;
  createdAt: string;
  updatedAt: string;
  decryptionError?: boolean;
}

export type FolderPermission = 'READ' | 'EDIT' | 'MANAGE';
export type FolderAccessRole = 'OWNER' | FolderPermission;

export interface RecipientKeyDto {
  email: string;
  hasVault: boolean;
  publicKeySpki: string | null;
}

export interface FolderMemberDto {
  id: string;
  email: string;
  permission: FolderPermission;
  hasKey: boolean;
  createdAt: string;
}

export interface EncryptedFolderDto {
  id: string;
  parentId: string | null;
  encryptedName: string;
  iv: string;
  isShared: boolean;
  accessRole: FolderAccessRole;
  ownerEmail: string | null;
  wrappedFolderKey: string | null;
  members: FolderMemberDto[];
  createdAt: string;
  updatedAt: string;
}

export interface DecryptedFolder {
  id: string;
  parentId: string | null;
  name: string;
  isShared: boolean;
  accessRole: FolderAccessRole;
  ownerEmail: string | null;
  hasFolderKey: boolean;
  pendingKeyDecryption?: boolean;
  members: FolderMemberDto[];
  createdAt: string;
  updatedAt: string;
  decryptionError?: boolean;
}

export interface BatchImportResponseDto {
  importedCount: number;
  items: EncryptedVaultItemDto[];
}

export interface ProfileResponseDto {
  oidcSub: string;
  email: string;
  kdfSalt: string;
  kdfIterations: number;
  kdfVerifier: string | null;
  kdfVerifierIv: string | null;
  publicKeySpki: string | null;
  encryptedPrivateKey: string | null;
  privateKeyIv: string | null;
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
  storedFileId: string | null;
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
  | 'UNLOCK_RESTRICTED_ITEM'
  | 'CREATE_FOLDER'
  | 'UPDATE_FOLDER'
  | 'DELETE_FOLDER'
  | 'SHARE_FOLDER'
  | 'IMPORT_ITEMS'
  | 'SCAN_FILE'
  | 'UPLOAD_FILE'
  | 'DOWNLOAD_FILE'
  | 'DELETE_FILE'
  | 'EXPIRE_FILE';

export interface StoredFileDto {
  id: string;
  originalFilename: string;
  contentType: string;
  sizeBytes: number;
  sha256: string;
  scanVerdict: ScanVerdict | null;
  scanRiskScore: number | null;
  activeShareCount: number;
  createdAt: string;
  expiresAt: string;
}

export interface FileStoreSummaryDto {
  files: StoredFileDto[];
  totalBytes: number;
  quotaBytes: number;
  maxFileBytes: number;
  retentionDays: number;
}

export type ScanSeverity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type ScanVerdict = 'SAFE' | 'CAUTION' | 'SUSPICIOUS' | 'MALICIOUS';

export interface ScannerStatusDto {
  enabled: boolean;
  online: boolean;
  version: string;
  engines: string[];
  maxFileBytes: number;
}

export interface ScanFindingDto {
  code: string;
  severity: ScanSeverity;
  title: string;
  titleKm: string;
  detail: string;
  detailKm: string;
  recommendation: string;
  recommendationKm: string;
  scoreImpact: number;
}

export interface ArchiveEntryDto {
  name: string;
  size: number;
  compressedSize: number;
  isEncrypted: boolean;
  isDangerous: boolean;
  reason: string;
}

export interface ScanReportDto {
  filename: string;
  sizeBytes: number;
  sha256: string;
  detectedType: string;
  detectedMime: string;
  entropy: number;
  riskScore: number;
  verdict: ScanVerdict;
  summary: string;
  summaryKm: string;
  scannerVersion: string;
  enginesUsed: string[];
  findings: ScanFindingDto[];
  archiveEntries: ArchiveEntryDto[];
  scanDurationMs: number;
}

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
  oidcDecoderReady?: boolean;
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
