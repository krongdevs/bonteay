import type { LucideIcon } from 'lucide-react';
import {
  KeyRound,
  CreditCard,
  User,
  MapPin,
  Landmark,
  Paperclip,
  Image as ImageIcon,
  IdCard,
  Award,
  Database,
  Server,
  Hospital,
  BadgeCheck,
  StickyNote,
  BookOpen,
  Contact,
  Monitor,
  Terminal,
  FileCode2,
  Wifi,
} from 'lucide-react';
import type { EncryptedAttachment, VaultCategory, VaultItemSecret } from '@/lib/types';

export const MAX_ATTACHMENT_BYTES = 1.5 * 1024 * 1024; // 1.5 MB raw (~2 MB Base64, fits safely in 3 MB ciphertext limit)

export type FieldKind = 'text' | 'password' | 'url' | 'email' | 'date' | 'textarea' | 'file';

export interface RecordFieldDef {
  key: string;
  label: string;
  kind: FieldKind;
  placeholder?: string;
  colSpan?: 1 | 2;
  sensitive?: boolean;
  accept?: string;
  /** Optional mapping to legacy core VaultItemSecret property for search/table/health compatibility */
  coreProp?: 'username' | 'password' | 'url' | 'notes';
}

export interface RecordTypeDef {
  id: VaultCategory;
  label: string;
  description: string;
  icon: LucideIcon;
  colorClass: string;
  showPasswordGenerator?: boolean;
  fields: RecordFieldDef[];
}

export const RECORD_TYPES: RecordTypeDef[] = [
  {
    id: 'login',
    label: 'Login',
    description: 'Website or app username & password',
    icon: KeyRound,
    colorClass: 'text-sky-500',
    showPasswordGenerator: true,
    fields: [
      { key: 'username', label: 'Username / Email', kind: 'text', placeholder: 'name@company.com', coreProp: 'username' },
      { key: 'url', label: 'Website URL', kind: 'url', placeholder: 'https://example.com', coreProp: 'url' },
      { key: 'password', label: 'Password', kind: 'password', placeholder: 'Enter or generate a strong password', colSpan: 2, sensitive: true, coreProp: 'password' },
    ],
  },
  {
    id: 'card',
    label: 'Payment Card',
    description: 'Credit/debit card number, expiry, CVV, PIN',
    icon: CreditCard,
    colorClass: 'text-amber-500',
    fields: [
      { key: 'cardholder', label: 'Cardholder Name', kind: 'text', placeholder: 'Full name on card', coreProp: 'username' },
      { key: 'cardNumber', label: 'Card Number', kind: 'password', placeholder: '4111 •••• •••• 1111', sensitive: true, coreProp: 'password' },
      { key: 'expiration', label: 'Expiration Date', kind: 'text', placeholder: 'MM / YY' },
      { key: 'cvv', label: 'CVV / Security Code', kind: 'password', placeholder: '•••', sensitive: true },
      { key: 'pin', label: 'Card PIN', kind: 'password', placeholder: '••••', sensitive: true },
      { key: 'billingZip', label: 'Billing ZIP / Postal', kind: 'text', placeholder: '12000' },
    ],
  },
  {
    id: 'contact',
    label: 'Contact',
    description: 'Personal or business contact details',
    icon: User,
    colorClass: 'text-indigo-500',
    fields: [
      { key: 'fullName', label: 'Full Name', kind: 'text', placeholder: 'Jane Doe', coreProp: 'username' },
      { key: 'company', label: 'Company', kind: 'text', placeholder: 'Acme Corp' },
      { key: 'email', label: 'Email', kind: 'email', placeholder: 'jane@company.com' },
      { key: 'phone', label: 'Phone Number', kind: 'text', placeholder: '+855 12 345 678' },
      { key: 'website', label: 'Website', kind: 'url', placeholder: 'https://company.com', colSpan: 2, coreProp: 'url' },
    ],
  },
  {
    id: 'address',
    label: 'Address',
    description: 'Home, office, or billing street address',
    icon: MapPin,
    colorClass: 'text-rose-500',
    fields: [
      { key: 'street1', label: 'Street Address 1', kind: 'text', placeholder: '123 Preah Norodom Blvd', colSpan: 2, coreProp: 'username' },
      { key: 'street2', label: 'Street Address 2', kind: 'text', placeholder: 'Building, Suite, Floor', colSpan: 2 },
      { key: 'city', label: 'City', kind: 'text', placeholder: 'Phnom Penh' },
      { key: 'state', label: 'State / Province', kind: 'text', placeholder: 'Phnom Penh' },
      { key: 'postalCode', label: 'Postal Code', kind: 'text', placeholder: '120101' },
      { key: 'country', label: 'Country', kind: 'text', placeholder: 'Cambodia' },
    ],
  },
  {
    id: 'bank_account',
    label: 'Bank Account',
    description: 'Account number, routing, and SWIFT/BIC',
    icon: Landmark,
    colorClass: 'text-emerald-500',
    fields: [
      { key: 'bankName', label: 'Bank Name', kind: 'text', placeholder: 'ABA Bank / ACLEDA' },
      { key: 'accountHolder', label: 'Account Holder', kind: 'text', placeholder: 'Full legal name', coreProp: 'username' },
      { key: 'accountNumber', label: 'Account Number / IBAN', kind: 'password', placeholder: '000 123 456', sensitive: true, coreProp: 'password' },
      { key: 'routingNumber', label: 'Routing Number', kind: 'text', placeholder: '9-digit routing code' },
      { key: 'accountType', label: 'Account Type', kind: 'text', placeholder: 'Checking / Savings' },
      { key: 'swift', label: 'SWIFT / BIC Code', kind: 'text', placeholder: 'ABAAKHPP' },
    ],
  },
  {
    id: 'file',
    label: 'File Attachment',
    description: 'Zero-knowledge encrypted file (max 1.5 MB)',
    icon: Paperclip,
    colorClass: 'text-cyan-500',
    fields: [
      { key: 'attachment', label: 'Encrypted File', kind: 'file', colSpan: 2, sensitive: true },
      { key: 'description', label: 'Description', kind: 'text', placeholder: 'Contract, certificate, backup key...', colSpan: 2, coreProp: 'username' },
    ],
  },
  {
    id: 'photo',
    label: 'Photo',
    description: 'Encrypted image previewed only after 2FA (max 1.5 MB)',
    icon: ImageIcon,
    colorClass: 'text-pink-500',
    fields: [
      { key: 'attachment', label: 'Encrypted Photo', kind: 'file', accept: 'image/*', colSpan: 2, sensitive: true },
      { key: 'caption', label: 'Caption / Reference', kind: 'text', placeholder: 'ID scan, receipt, diagram...', colSpan: 2, coreProp: 'username' },
    ],
  },
  {
    id: 'drivers_license',
    label: "Driver's License",
    description: 'License number, region, issue and expiry dates',
    icon: IdCard,
    colorClass: 'text-blue-500',
    fields: [
      { key: 'fullName', label: 'Full Name', kind: 'text', placeholder: 'Full name on license', coreProp: 'username' },
      { key: 'licenseNumber', label: 'License Number', kind: 'password', placeholder: 'License ID', sensitive: true, coreProp: 'password' },
      { key: 'region', label: 'State / Province / Country', kind: 'text', placeholder: 'Cambodia' },
      { key: 'dob', label: 'Date of Birth', kind: 'date' },
      { key: 'issueDate', label: 'Issue Date', kind: 'date' },
      { key: 'expiryDate', label: 'Expiration Date', kind: 'date' },
    ],
  },
  {
    id: 'birth_certificate',
    label: 'Birth Certificate',
    description: 'Official birth record and registry number',
    icon: Award,
    colorClass: 'text-violet-500',
    fields: [
      { key: 'fullName', label: 'Full Name', kind: 'text', placeholder: 'Full legal name', coreProp: 'username' },
      { key: 'certNumber', label: 'Certificate Number', kind: 'password', placeholder: 'Registry ID', sensitive: true, coreProp: 'password' },
      { key: 'dob', label: 'Date of Birth', kind: 'date' },
      { key: 'birthPlace', label: 'Place of Birth', kind: 'text', placeholder: 'City, Country' },
      { key: 'parents', label: 'Parent Names', kind: 'text', placeholder: 'Mother / Father names', colSpan: 2 },
    ],
  },
  {
    id: 'database',
    label: 'Database',
    description: 'SQL/NoSQL connection host, port, and credentials',
    icon: Database,
    colorClass: 'text-teal-500',
    showPasswordGenerator: true,
    fields: [
      { key: 'host', label: 'Host / Endpoint', kind: 'text', placeholder: 'db.internal.company.com', coreProp: 'url' },
      { key: 'port', label: 'Port', kind: 'text', placeholder: '5432' },
      { key: 'dbName', label: 'Database Name', kind: 'text', placeholder: 'production_db' },
      { key: 'engine', label: 'Engine / Type', kind: 'text', placeholder: 'PostgreSQL / MySQL / MongoDB' },
      { key: 'username', label: 'Username', kind: 'text', placeholder: 'db_admin', coreProp: 'username' },
      { key: 'password', label: 'Password', kind: 'password', placeholder: 'Database password', sensitive: true, coreProp: 'password' },
    ],
  },
  {
    id: 'server',
    label: 'Server',
    description: 'VM, VPS, or bare-metal host credentials',
    icon: Server,
    colorClass: 'text-slate-500 dark:text-slate-300',
    showPasswordGenerator: true,
    fields: [
      { key: 'host', label: 'Hostname / IP Address', kind: 'text', placeholder: '10.0.1.24 or prod-app-01', coreProp: 'url' },
      { key: 'port', label: 'SSH / RDP Port', kind: 'text', placeholder: '22' },
      { key: 'os', label: 'OS / Region', kind: 'text', placeholder: 'Ubuntu 24.04 · ap-southeast-1' },
      { key: 'username', label: 'Username', kind: 'text', placeholder: 'root / ubuntu', coreProp: 'username' },
      { key: 'password', label: 'Password', kind: 'password', placeholder: 'Server password', colSpan: 2, sensitive: true, coreProp: 'password' },
    ],
  },
  {
    id: 'health_insurance',
    label: 'Health Insurance',
    description: 'Policy ID, group number, provider hotline',
    icon: Hospital,
    colorClass: 'text-red-500',
    fields: [
      { key: 'provider', label: 'Insurance Provider', kind: 'text', placeholder: 'Provider name' },
      { key: 'planName', label: 'Plan Name', kind: 'text', placeholder: 'Gold Corporate Plan', coreProp: 'username' },
      { key: 'policyNumber', label: 'Policy / Member ID', kind: 'password', placeholder: 'Policy ID', sensitive: true, coreProp: 'password' },
      { key: 'groupNumber', label: 'Group Number', kind: 'text', placeholder: 'GRP-10023' },
      { key: 'supportPhone', label: 'Claims / Support Phone', kind: 'text', placeholder: '+855 ...', colSpan: 2 },
    ],
  },
  {
    id: 'membership',
    label: 'Membership',
    description: 'Loyalty, gym, club, or association ID',
    icon: BadgeCheck,
    colorClass: 'text-lime-600 dark:text-lime-400',
    fields: [
      { key: 'organization', label: 'Organization', kind: 'text', placeholder: 'Airline, Club, Association' },
      { key: 'memberName', label: 'Member Name', kind: 'text', placeholder: 'Full name', coreProp: 'username' },
      { key: 'memberId', label: 'Member ID', kind: 'password', placeholder: 'Membership number', sensitive: true, coreProp: 'password' },
      { key: 'tier', label: 'Tier / Level', kind: 'text', placeholder: 'Gold / Platinum' },
      { key: 'expiryDate', label: 'Expiration Date', kind: 'date' },
      { key: 'url', label: 'Portal URL', kind: 'url', placeholder: 'https://...', coreProp: 'url' },
    ],
  },
  {
    id: 'note',
    label: 'Secure Note',
    description: 'Encrypted private text, recovery codes, or instructions',
    icon: StickyNote,
    colorClass: 'text-yellow-500',
    fields: [
      { key: 'noteContent', label: 'Secure Note Content', kind: 'textarea', placeholder: 'Write sensitive notes or recovery codes here...', colSpan: 2, sensitive: true, coreProp: 'notes' },
    ],
  },
  {
    id: 'passport',
    label: 'Passport',
    description: 'Passport number, nationality, issue & expiry dates',
    icon: BookOpen,
    colorClass: 'text-blue-600 dark:text-blue-400',
    fields: [
      { key: 'fullName', label: 'Full Name', kind: 'text', placeholder: 'Name as printed in passport', coreProp: 'username' },
      { key: 'passportNumber', label: 'Passport Number', kind: 'password', placeholder: 'N1234567', sensitive: true, coreProp: 'password' },
      { key: 'nationality', label: 'Nationality', kind: 'text', placeholder: 'Cambodian' },
      { key: 'dob', label: 'Date of Birth', kind: 'date' },
      { key: 'issueDate', label: 'Issue Date', kind: 'date' },
      { key: 'expiryDate', label: 'Expiration Date', kind: 'date' },
    ],
  },
  {
    id: 'identity_card',
    label: 'Identity Card',
    description: 'National ID card number and issuing details',
    icon: Contact,
    colorClass: 'text-orange-500',
    fields: [
      { key: 'fullName', label: 'Full Name', kind: 'text', placeholder: 'Full legal name', coreProp: 'username' },
      { key: 'idNumber', label: 'ID Number', kind: 'password', placeholder: 'National ID number', sensitive: true, coreProp: 'password' },
      { key: 'country', label: 'Issuing Country', kind: 'text', placeholder: 'Cambodia' },
      { key: 'dob', label: 'Date of Birth', kind: 'date' },
      { key: 'issueDate', label: 'Issue Date', kind: 'date' },
      { key: 'expiryDate', label: 'Expiration Date', kind: 'date' },
    ],
  },
  {
    id: 'software_license',
    label: 'Software License',
    description: 'Product serial/license key and renewal info',
    icon: Monitor,
    colorClass: 'text-purple-500',
    fields: [
      { key: 'product', label: 'Product Name', kind: 'text', placeholder: 'JetBrains / Adobe / Windows' },
      { key: 'version', label: 'Version', kind: 'text', placeholder: '2026.x' },
      { key: 'licenseKey', label: 'License Key', kind: 'password', placeholder: 'XXXXX-XXXXX-XXXXX-XXXXX', colSpan: 2, sensitive: true, coreProp: 'password' },
      { key: 'licensedEmail', label: 'Licensed Email', kind: 'email', placeholder: 'it@company.com', coreProp: 'username' },
      { key: 'expiryDate', label: 'Renewal / Expiry Date', kind: 'date' },
      { key: 'url', label: 'Vendor Portal URL', kind: 'url', placeholder: 'https://...', colSpan: 2, coreProp: 'url' },
    ],
  },
  {
    id: 'ssh_key',
    label: 'SSH Key',
    description: 'SSH public/private keypair and passphrase',
    icon: Terminal,
    colorClass: 'text-emerald-600 dark:text-emerald-400',
    showPasswordGenerator: true,
    fields: [
      { key: 'host', label: 'Host / Alias', kind: 'text', placeholder: 'github.com / prod-bastion', coreProp: 'url' },
      { key: 'username', label: 'SSH Username', kind: 'text', placeholder: 'git / deploy', coreProp: 'username' },
      { key: 'publicKey', label: 'Public Key (id_ed25519.pub)', kind: 'textarea', placeholder: 'ssh-ed25519 AAAA...', colSpan: 2 },
      { key: 'privateKey', label: 'Private Key (Encrypted)', kind: 'textarea', placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----', colSpan: 2, sensitive: true },
      { key: 'passphrase', label: 'Key Passphrase', kind: 'password', placeholder: 'Optional key passphrase', colSpan: 2, sensitive: true, coreProp: 'password' },
    ],
  },
  {
    id: 'property_file',
    label: 'Property File',
    description: 'Config files, .env secrets, JSON/YAML specs',
    icon: FileCode2,
    colorClass: 'text-fuchsia-500',
    fields: [
      { key: 'documentName', label: 'File / Document Name', kind: 'text', placeholder: 'app.env / service-account.json', coreProp: 'username' },
      { key: 'format', label: 'Format', kind: 'text', placeholder: 'ENV / JSON / YAML / TOML' },
      { key: 'content', label: 'Property / Config Content', kind: 'textarea', placeholder: 'API_KEY=...\nDB_PASS=...', colSpan: 2, sensitive: true, coreProp: 'password' },
    ],
  },
  {
    id: 'wifi',
    label: 'WiFi Login',
    description: 'Network SSID, security type, WiFi & router password',
    icon: Wifi,
    colorClass: 'text-sky-600 dark:text-sky-400',
    showPasswordGenerator: true,
    fields: [
      { key: 'ssid', label: 'Network Name (SSID)', kind: 'text', placeholder: 'Office-Corp-5G', coreProp: 'username' },
      { key: 'security', label: 'Security Protocol', kind: 'text', placeholder: 'WPA3 / WPA2-Enterprise' },
      { key: 'password', label: 'WiFi Password', kind: 'password', placeholder: 'Network password', colSpan: 2, sensitive: true, coreProp: 'password' },
      { key: 'routerUrl', label: 'Router IP / Admin URL', kind: 'url', placeholder: 'http://192.168.1.1', coreProp: 'url' },
      { key: 'routerPassword', label: 'Router Admin Password', kind: 'password', placeholder: 'Admin password', sensitive: true },
    ],
  },
];

export const RECORD_TYPE_MAP: Record<VaultCategory, RecordTypeDef> = RECORD_TYPES.reduce(
  (acc, item) => {
    acc[item.id] = item;
    return acc;
  },
  {} as Record<VaultCategory, RecordTypeDef>
);

export function getRecordTypeDef(category: VaultCategory | string): RecordTypeDef {
  return RECORD_TYPE_MAP[category as VaultCategory] ?? RECORD_TYPE_MAP.login;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function readFileAsAttachment(file: File): Promise<EncryptedAttachment> {
  return new Promise((resolve, reject) => {
    if (file.size > MAX_ATTACHMENT_BYTES) {
      reject(new Error(`File exceeds maximum size (${formatBytes(MAX_ATTACHMENT_BYTES)}).`));
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result ?? '');
      const commaIdx = result.indexOf(',');
      const dataBase64 = commaIdx >= 0 ? result.slice(commaIdx + 1) : result;
      resolve({
        name: file.name,
        mimeType: file.type || 'application/octet-stream',
        size: file.size,
        dataBase64,
      });
    };
    reader.onerror = () => reject(new Error('Failed to read file.'));
    reader.readAsDataURL(file);
  });
}

export function downloadAttachment(attachment: EncryptedAttachment): void {
  const binary = atob(attachment.dataBase64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  const blob = new Blob([bytes], { type: attachment.mimeType || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = attachment.name || 'angkorvault-file';
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Extracts a concise summary string for the Vault table Username/Summary column across all 20 types.
 */
export function getPrimarySummary(category: VaultCategory, secret: VaultItemSecret): string {
  if (secret.attachment) return `${secret.attachment.name} (${formatBytes(secret.attachment.size)})`;
  if (secret.username) return secret.username;
  if (secret.fields) {
    const def = getRecordTypeDef(category);
    for (const f of def.fields) {
      if (!f.sensitive && f.kind !== 'file' && secret.fields[f.key]) {
        return secret.fields[f.key];
      }
    }
  }
  return '';
}

/**
 * Builds an initial field map from an existing VaultItemSecret (supports legacy items with no `fields`).
 */
export function hydrateFieldsFromSecret(
  category: VaultCategory,
  secret?: VaultItemSecret
): Record<string, string> {
  if (!secret) return {};
  const map: Record<string, string> = { ...(secret.fields ?? {}) };
  const def = getRecordTypeDef(category);
  for (const field of def.fields) {
    if (map[field.key]) continue;
    if (field.coreProp && secret[field.coreProp]) {
      map[field.key] = secret[field.coreProp];
    }
  }
  return map;
}
