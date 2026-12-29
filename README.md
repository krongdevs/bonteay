# Bonteay

Zero-Knowledge Password Manager built with **Spring Boot 3 (Java 21)**, **Next.js (App Router, TypeScript, Tailwind CSS)**, native **Web Crypto API**, and **AngkorGate OIDC SSO** integration.

## Security Architecture

- **Identity (AngkorGate OIDC):** Authorization Code Flow + PKCE validates identity and issues JWTs containing `sub`, `email`, and RBAC `roles`/`groups`.
- **Zero-Knowledge Encryption (Client-Side Only):**
  - `PBKDF2` (SHA-256, `600,000` iterations) derives a **non-extractable** `AES-256-GCM` Master Key from `Master Password + salt`.
  - Master Password and Master Key never leave browser memory (never persisted to `localStorage`/`sessionStorage`, never sent to Spring Boot or AngkorGate).
  - Every vault create/update generates a fresh random **12-byte IV**.
  - Auto-lock clears the in-memory `CryptoKey` and decrypted records on inactivity timeout, lock, refresh, or logout.
- **One-Time Secure Share:**
  - Browser generates an ephemeral 256-bit `AES-GCM` key and encrypts the payload client-side.
  - Only ciphertext + IV are sent to Spring Boot.
  - The decryption key is embedded exclusively in the URL **fragment** (`#...`), which browsers never transmit to servers.
  - Server consumes view slots atomically via conditional `UPDATE` and immediately deletes the row once `maxViews` is reached or expired.

## One-Command Start (Backend + Frontend)

```bash
./start.sh
```

Or via root `npm`:

```bash
npm run dev
```

`start.sh` automatically resolves Java 21 & Maven (mise/Homebrew), builds the backend JAR only when missing or changed (pass `./start.sh --rebuild` to force rebuild), creates `frontend/.env.local` if absent, starts both Spring Boot (`http://localhost:9002`) and Next.js (`http://localhost:9001`), and cleanly shuts down both services on `Ctrl+C`.

## Manual Start (Local Dev Mode — SQLite, Offline Ready)

### 1. Backend (port 9002)

```bash
cd backend
SPRING_PROFILES_ACTIVE=dev mvn spring-boot:run
```

> Dev mode stores encrypted ciphertext in `./data/bonteay-dev.db` (SQLite + Flyway + WAL mode) and exposes `/api/v1/dev/status` + `/api/v1/dev/token` strictly under the `dev` profile. To validate live AngkorGate RS256 JWTs in dev mode, set `OIDC_ISSUER_URI` (or `OIDC_JWKS_URI`).

### 2. Frontend (port 9001)

```bash
cd frontend
cp .env.example .env.local
# Leave NEXT_PUBLIC_OIDC_AUTHORITY blank if using Local Dev Mode only, or point it to AngkorGate:
# NEXT_PUBLIC_OIDC_AUTHORITY=https://auth.thecapy.org/oidc
npm install
npm run dev
```

Open `http://localhost:9001`.

## Production Mode (PostgreSQL + AngkorGate OIDC)

Set environment variables for the backend (default profile — `dev-auth` is disabled):

- `DB_URL=jdbc:postgresql://localhost:5432/bonteay`
- `DB_USERNAME=bonteay`
- `DB_PASSWORD=<secret>`
- `OIDC_ISSUER_URI=https://auth.thecapy.org/oidc`
- `CORS_ALLOWED_ORIGINS=https://vault.example.com`

Run:

```bash
cd backend
mvn clean package
java -jar target/bonteay-backend-0.1.0.jar
```

## API Overview

| Method | Endpoint | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/v1/health` | Public | Liveness check |
| `GET` | `/api/v1/profile` | Bearer JWT | Fetch user `kdfSalt`, `kdfIterations`, optional verifier |
| `POST` | `/api/v1/profile/init` | Bearer JWT | Initialize vault profile (first login) |
| `GET` | `/api/v1/vault` | Bearer JWT | List encrypted vault items for `jwt.sub` |
| `POST` | `/api/v1/vault` | Bearer JWT | Create encrypted vault item |
| `PUT` | `/api/v1/vault/{id}` | Bearer JWT | Update encrypted vault item (new IV) |
| `DELETE` | `/api/v1/vault/{id}` | Bearer JWT | Delete encrypted vault item |
| `POST` | `/api/v1/share` | Bearer JWT | Create encrypted one-time share |
| `GET` | `/api/v1/share/mine` | Bearer JWT | List active outgoing shares |
| `DELETE` | `/api/v1/share/{id}` | Bearer JWT | Revoke outgoing share |
| `GET` | `/api/v1/share/{id}` | Public | Atomically consume & return ciphertext |
| `GET` | `/api/v1/audit` | Bearer JWT | Paginated audit logs for `jwt.sub` |
| `GET` | `/api/v1/audit/admin` | `ADMIN` / `SUPER_ADMIN` | Paginated global audit logs |

## Verification

```bash
# Backend integration tests (Flyway, Hibernate validation, isolation, atomic share, RBAC, headers)
cd backend && mvn test

# Frontend TypeScript & production build
cd frontend && npx tsc --noEmit && npm run build

# Python Malware & Spoofed-File Scanner unit tests (pure stdlib)
cd scanner && python3 -m unittest discover -s tests -v
```

## Python File Scanner (`scanner/`)

Offline static-analysis microservice (`127.0.0.1:8082`, authenticated via ephemeral `X-Scanner-Token`) protecting users from suspicious/disguised files commonly forwarded on Telegram (`.exe`, `.bat`, `.cmd`, `.scr`, `.vbs`, `.js`, `.ps1`, `.msi`, `.apk`, `.zip`, `.rar`, double extensions, Unicode RLO spoofing, macro documents, PDF scripts, zip-slip, and zip bombs).

- **Zero execution & zero retention:** files are inspected strictly in memory (max 25 MB) and never executed, extracted to disk, sent to third parties, or persisted.
- **Standalone CLI:** `python3 scanner/cli.py <path-to-file>` (pass `--json` for raw output).
- **Optional native engines:** auto-detects `clamscan`, `yara` (rules in `scanner/rules/`), and `bsdtar`/`7z` listing if installed (`brew install clamav yara`).
