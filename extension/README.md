# AngkorVault Zero-Clipboard Autofill Extension (Manifest V3)

Decrypts AngkorVault one-time share links locally in popup memory and injects username/password directly into the matching login tab **without writing to the OS clipboard** or rendering plaintext on screen.

## Security Design

- **Minimal permissions:** `activeTab`, `scripting`, `storage` only (no `<all_urls>`, no `clipboardRead`, no background snooping).
- **Strict phishing protection:** Verifies exact `origin` match between the active browser tab and the credential's stored `url` before autofilling.
- **Share Envelope v2 compatible:** Supports optional out-of-band Passcode double-encryption (`PBKDF2-SHA256`, `600,000` iterations) and legacy v1 shares.
- **Zero persistence:** Inputs and decrypted secret references are cleared immediately after injection.

## Load Locally (Chrome / Edge / Brave)

1. Open `chrome://extensions`.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select this `extension/` folder.
4. Open the target website login page (e.g., `https://accounts.google.com`).
5. Click the **AngkorVault Autofill** extension icon, paste the share URL (`http://localhost:3000/share/{id}#{key}`), enter the passcode if set, and click **Decrypt & Autofill Active Tab**.

> **Note:** For production API domains, add the API origin to `CORS_ALLOWED_ORIGINS` (or extend `host_permissions` in `manifest.json` with your exact API HTTPS origin).
