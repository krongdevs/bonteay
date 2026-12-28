# Bonteay — Role & Permission Reference (for AngkorGate)

ឯកសារនេះសង្ខេប **Roles**, **JWT Claims**, និង **Access Control** ពិតប្រាកដដែល `bonteay` (Spring Boot + Next.js) ប្រើសព្វថ្ងៃ ដើម្បីងាយស្រួលកំណត់ក្នុង **AngkorGate**។

> **App Code (`OIDC_CLIENT_ID`):**
> - Standard / `.env.example` / Docker default: `bonteay-web`
> - ⚠️ Local `frontend/.env.local` បច្ចុប្បន្ននៅប្រើឈ្មោះចាស់ `angkorvault-web` — ត្រូវកែឱ្យត្រូវគ្នានឹង OIDC Client ID ក្នុង AngkorGate។
> - Local URLs (ក្រោយប្តូរ port):
>   - Redirect URI: `http://localhost:9001/callback`
>   - Post-logout Redirect URI: `http://localhost:9001`
>   - Required OIDC Scope: `openid profile email` (+ `roles` បើ AngkorGate ទាមទារ scope ដើម្បី emit role claims)

---

## 1. របៀប Bonteay ផ្ទៀងផ្ទាត់សិទ្ធិពិតប្រាកដបច្ចុប្បន្ន

Bonteay ប្រើ **Zero-Knowledge Ownership Model** (`jwt.sub`) ជាមូលដ្ឋាន មិនទាន់ enforce fine-grained permission strings (`bonteay:*:*`) ក្នុងកូដនៅឡើយទេ:

1. **Public Endpoints (មិនបាច់ Login):**
   - `GET /api/v1/health`, `/actuator/health/**`
   - `GET /api/v1/share/{id}` (one-time share; decryption key នៅតែក្នុង URL `#fragment` មិនផ្ញើទៅ Server)
   - `GET /api/v1/dev/status`, `POST /api/v1/dev/token` *(តែពេល `dev` profile & `dev-auth.enabled=true`)*
2. **Global Admin Audit (`ROLE_ADMIN` ឬ `ROLE_SUPER_ADMIN`):**
   - `GET /api/v1/audit/admin` — ការពារទាំងក្នុង `SecurityConfig.java` និង `@PreAuthorize("hasAnyRole('ADMIN', 'SUPER_ADMIN')")` លើ `AuditController.java`
   - **សម្គាល់ Zero-Knowledge:** សូម្បី `ADMIN` / `SUPER_ADMIN` ក៏ **មិនអាច decrypt** password/vault របស់អ្នកប្រើដទៃបានដែរ — មើលបានតែ Global Audit Logs (metadata) ប៉ុណ្ណោះ។
3. **Authenticated User (Owner-isolated តាម `jwt.sub`):**
   - អ្នកប្រើណាដែល Login តាម AngkorGate ជោគជ័យ អាចប្រើ Vault, Folders, File Store, Shares, 2FA, Malware Scanner, និង Audit Logs **ផ្ទាល់ខ្លួន**។

---

## 2. Roles ដែលត្រូវប្រើក្នុង AngkorGate

| Role Code | Scope ក្នុង AngkorGate | ការអនុវត្តពិតក្នុង Bonteay | ត្រូវបង្កើតថ្មីទេ? |
| --- | --- | --- | --- |
| `SUPER_ADMIN` | Platform Global (`appCode: null`) | ចូលប្រើ Vault ផ្ទាល់ខ្លួន + `GET /api/v1/audit/admin` (Global Audit Logs) | **ទេ** (Built-in system role ក្នុង AngkorGate) |
| `ADMIN` | Platform Global (`appCode: null`) | ចូលប្រើ Vault ផ្ទាល់ខ្លួន + `GET /api/v1/audit/admin` (Global Audit Logs) | **ទេ** (Built-in system role ក្នុង AngkorGate) |
| `USER` *(ឬ user ធម្មតា)* | Default / Authenticated user | ចូលប្រើ Vault, Folders, Files, Shares, 2FA, Scanner, Audit ផ្ទាល់ខ្លួន (`jwt.sub`) | **ទេ** (មិនមាន backend check ទាមទារ role `USER` ក្នុង prod; ប្រើតែក្នុង `DevAuthController`) |

> **⚠️ ចំណុចសំខាន់ពីកូដពិត (Backend vs Frontend Role Claim mismatch):**
> - **Backend (`JwtRoleConverter.java`)** អាន role ពី: `roles`, `https://angkorgate.com/roles`, `groups`, `app_roles`, `https://angkorgate.com/app_roles`
> - **Frontend (`auth.tsx`)** អាន `isAdmin` ពី: `roles`, `https://angkorgate.com/roles` **តែប៉ុណ្ណោះ** (មិនទាន់អាន `app_roles` ឬ `groups` ទេ!)
> - ដូច្នេះសម្រាប់ Admin របស់ Bonteay **ត្រូវ assign Platform Global `ADMIN` ឬ `SUPER_ADMIN`** ដើម្បីឱ្យទាំង Backend API និង Frontend Admin Audit tab (`scope=admin`) ស្គាល់ដូចគ្នា។

---

## 3. Folder-Level Sharing Permissions (Stored in Bonteay DB — មិនមែន AngkorGate)

សិទ្ធិទាំង 3 នេះរក្សាទុកក្នុងតារាង `shared_folder_members` របស់ Bonteay ផ្ទាល់ (validate ដោយ `FolderDtos.java`):

| Permission | ន័យ |
| --- | --- |
| `READ` | Default — អាចមើល/អាន items ក្នុង shared folder |
| `EDIT` | អាចកែប្រែ items ក្នុង shared folder |
| `MANAGE` | អាចគ្រប់គ្រង shared folder / members |

---

## 4. API Endpoint → Auth / Role Mapping

| Endpoint | Auth / Role Required | Notes |
| --- | --- | --- |
| `GET /api/v1/health`, `/actuator/health/**` | Public | Liveness / health check |
| `GET /api/v1/share/{id}` | Public | Atomic consume; key នៅ `#fragment` |
| `GET /api/v1/dev/status`, `POST /api/v1/dev/token` | Public *(dev profile only)* | Allowed dev roles: `USER`, `ADMIN` |
| `GET /api/v1/audit/admin` | `ADMIN` or `SUPER_ADMIN` | Global metadata audit logs |
| `GET /api/v1/audit` | Authenticated (`jwt.sub`) | User's own audit logs |
| `GET /api/v1/profile`, `POST /api/v1/profile/init` | Authenticated (`jwt.sub`) | Vault KDF salt & iterations |
| `GET/POST/PUT/DELETE /api/v1/vault/**` | Authenticated (`jwt.sub`) | Encrypted vault items + batch |
| `GET/POST/PUT/DELETE /api/v1/folders/**` | Authenticated (`jwt.sub`) | Folders + member sharing (`READ`/`EDIT`/`MANAGE`) |
| `GET/POST/DELETE /api/v1/files/**` | Authenticated (`jwt.sub`) | Encrypted File Store |
| `POST /api/v1/share`, `GET /api/v1/share/mine`, `DELETE /api/v1/share/{id}` | Authenticated (`jwt.sub`) | Manage outgoing one-time shares |
| `GET /api/v1/scanner/status`, `POST /api/v1/scanner/scan` | Authenticated | Malware & spoofed-file scanner |
| `/api/v1/security/2fa/**`, `/api/v1/vault/{id}/restriction`, `/api/v1/vault/{id}/totp/**` | Authenticated (`jwt.sub`) | Step-up TOTP & per-item restrictions |

---

## 5. Optional Catalog Permissions (Future-Ready / មិនទាន់ enforce ក្នុងកូដ)

បើបងចង់ចុះបញ្ជី permission metadata របស់ `bonteay-web` ទុកក្នុង AngkorGate សម្រាប់អនាគត (ពេលបន្ថែម RBAC លម្អិតលើ Bonteay), បងអាចប្រើ [angkorgate-rbac-bundle.json](file:///Users/hengkakada/FreelaneProject/angkor-project/bonteay/docs/angkorgate-rbac-bundle.json) (`roles: []` ដើម្បីកុំឱ្យច្រឡំជាមួយ Global `ADMIN` / `SUPER_ADMIN`):

| Permission Code | Resource | Action | ការពិពណ៌នា |
| --- | --- | --- | --- |
| `bonteay:vault:read` | `vault` | `read` | Read own encrypted vault items and folders |
| `bonteay:vault:write` | `vault` | `write` | Create, update, import, and delete own vault items and folders |
| `bonteay:shares:write` | `shares` | `write` | Create and revoke one-time encrypted share links |
| `bonteay:files:write` | `files` | `write` | Upload, download, and delete own encrypted stored files |
| `bonteay:scanner:run` | `scanner` | `run` | Scan uploaded files for malware and spoofing |
| `bonteay:security:manage` | `security` | `manage` | Configure vault 2FA, item restrictions, and TOTP codes |
| `bonteay:audit:read` | `audit` | `read` | View personal audit logs |
| `bonteay:audit:admin` | `audit` | `admin` | View global metadata audit logs across all users |

> ⚠️ **កំណត់សម្គាល់:** បច្ចុប្បន្ន **ការដាក់ `bonteay:audit:admin` តែមួយមុខ មិនទាន់អាចបើក `/api/v1/audit/admin` បានទេ** — Backend នៅតែពិនិត្យ Role `ADMIN` ឬ `SUPER_ADMIN`។

---

## 6. Source of Truth
- [SecurityConfig.java](file:///Users/hengkakada/FreelaneProject/angkor-project/bonteay/backend/src/main/java/com/bonteay/config/SecurityConfig.java)
- [JwtRoleConverter.java](file:///Users/hengkakada/FreelaneProject/angkor-project/bonteay/backend/src/main/java/com/bonteay/config/JwtRoleConverter.java)
- [AuditController.java](file:///Users/hengkakada/FreelaneProject/angkor-project/bonteay/backend/src/main/java/com/bonteay/controller/AuditController.java)
- [DevAuthController.java](file:///Users/hengkakada/FreelaneProject/angkor-project/bonteay/backend/src/main/java/com/bonteay/controller/DevAuthController.java)
- [FolderDtos.java](file:///Users/hengkakada/FreelaneProject/angkor-project/bonteay/backend/src/main/java/com/bonteay/dto/FolderDtos.java)
- [auth.tsx](file:///Users/hengkakada/FreelaneProject/angkor-project/bonteay/frontend/src/lib/auth.tsx)
- Optional JSON catalog: [angkorgate-rbac-bundle.json](file:///Users/hengkakada/FreelaneProject/angkor-project/bonteay/docs/angkorgate-rbac-bundle.json)
