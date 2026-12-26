-- AngkorVault SQLite V2: Dual-layer 2FA (Global Vault + Per-Item Restricted 2FA)
-- TOTP secrets are encrypted at rest with AES-256-GCM; recovery codes are SHA-256 hashed.

ALTER TABLE vault_profiles ADD COLUMN totp_enabled BOOLEAN NOT NULL DEFAULT 0;
ALTER TABLE vault_profiles ADD COLUMN totp_secret_enc TEXT;
ALTER TABLE vault_profiles ADD COLUMN totp_pending_secret_enc TEXT;
ALTER TABLE vault_profiles ADD COLUMN totp_last_step BIGINT;
ALTER TABLE vault_profiles ADD COLUMN recovery_codes_json TEXT;

ALTER TABLE vault_items ADD COLUMN is_restricted BOOLEAN NOT NULL DEFAULT 0;
ALTER TABLE vault_items ADD COLUMN item_totp_enabled BOOLEAN NOT NULL DEFAULT 0;
ALTER TABLE vault_items ADD COLUMN item_totp_secret_enc TEXT;
ALTER TABLE vault_items ADD COLUMN item_totp_pending_secret_enc TEXT;
ALTER TABLE vault_items ADD COLUMN item_totp_label VARCHAR(64);
ALTER TABLE vault_items ADD COLUMN item_totp_last_step BIGINT;
