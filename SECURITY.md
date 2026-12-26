# Bonteay Enterprise Security Architecture & Threat Model

This document states honestly what Bonteay **protects against**, where **residual risk** remains, and the **mandatory enterprise controls** required when deploying for a large organization.

## 1. Threat Model & Risk Matrix

| Threat / Scenario | Residual Risk | Primary Controls |
| --- | --- | --- |
| **Database leak / stolen backup** | **Very Low** | All vault records and shares are AES-256-GCM encrypted client-side with fresh 12-byte IVs. No Master Password hash or plaintext exists on PostgreSQL/SQLite. |
| **Network interception (MITM)** | **Very Low** | Enforce TLS 1.3 + HSTS in production. Share decryption keys stay strictly in URL `#fragment` (never transmitted to servers). |
| **Leaked / forwarded share link** | **Low** | Atomic `maxViews=1` destruction, anti-bot confirmation screen, and optional **out-of-band Passcode** (double-encrypted with PBKDF2-SHA256 `600,000` iterations). |
| **Slack / Teams / Email preview bots** | **Very Low** | Two-step human confirmation on `/share/[id]` prevents link unfurlers from calling `GET /api/v1/share/{id}` and burning the link. |
| **Shoulder-surfing / screen-share leak** | **Low** | Step-up 2FA for every reveal/copy/share/edit, **Copy-Only Mode** default on shares, `15s` auto-re-mask, `30s` clipboard auto-clear, `hideOnTabBlur`, and `pagehide` RAM wipe. |
| **XSS / phishing / clickjacking** | **Low** | Strict CSP, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `COOP: same-origin`, `Permissions-Policy`, `http/https`-only URL sanitizer, and exact-origin check in `extension/`. |
| **Brute-force / rate abuse / IP spoofing** | **Low** | Per-bucket rate limiting (`Retry-After`), progressive unlock backoff, TOTP lockout (5 fails → 60s), `TRUST_PROXY_HEADERS=false` by default, strict UUID validation. |
| **Malicious insider given a shared password** | **High (Inherent to static passwords)** | Once a human receives a static password via clipboard/web, they can paste and retain it. Mitigate via **SSO**, **PAM/session brokering**, **zero-clipboard autofill**, and **mandatory password rotation**. |

## 2. How to Eliminate Shared-Password Theft Risk (Enterprise Hierarchy)

1. **Level 1 — Prefer AngkorGate SSO / OIDC / SAML / Passkeys (Eliminates Risk):**
   - Never share passwords for apps that support SSO. Grant and revoke access through AngkorGate RBAC in one click during onboarding/offboarding.
2. **Level 2 — Use Zero-Clipboard Autofill (`extension/`):**
   - Load the included Manifest V3 companion extension (`extension/`) to inject shared credentials directly into matching login origins **without touching the OS clipboard** or displaying plaintext.
   - *(Note: determined users with local DevTools can still inspect `<input type="password">` — use Level 3 for crown-jewel accounts.)*
3. **Level 3 — Privileged Access Management (PAM) / Remote Browser Isolation:**
   - For banking, production root, or cloud billing consoles, broker login server-side so employees receive an authenticated session without the credential ever entering their device.
4. **Mandatory Operational Control — Password Rotation:**
   - Whenever any static shared credential is viewed or consumed (`CONSUME_SHARE` in `/audit` or `Rotate Recommended` in `/shares`), rotate that password immediately after the task completes or the recipient leaves.

## 3. Production Deployment Checklist

- Run backend behind TLS 1.3 with `DB_URL` pointing to managed PostgreSQL (encrypted at rest).
- Set `DEV_AUTH_ENABLED=false` (default outside `dev` profile).
- Set `bonteay.security.totp.encryption-key` via a vault/KMS secret (do not rely on local key file in multi-replica clusters).
- Keep the Python file scanner (`scanner/`) bound strictly to `127.0.0.1` with a strong `SCANNER_INTERNAL_TOKEN`, never expose port `8082` publicly, and optionally install `clamav` + `yara` for signature-based detection alongside Bonteay's built-in static analyzers.
- Only set `TRUST_PROXY_HEADERS=true` when strictly behind a trusted reverse proxy that strips/overwrites client `X-Forwarded-For`.
- Configure Redis-backed rate limiting at the API gateway for multi-replica deployments.
- Restrict `CORS_ALLOWED_ORIGINS` to your exact HTTPS frontend origin (and extension origin if serving the autofill companion).
- Enable AngkorGate Passkeys/WebAuthn + MFA for all admin accounts and review `/audit/admin` regularly.
