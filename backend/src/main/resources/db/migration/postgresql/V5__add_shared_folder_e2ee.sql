-- Bonteay PostgreSQL V5: Zero-Knowledge Multi-User Shared Folders (RSA-OAEP + per-folder AES-256-GCM key wrapping)
-- Private keys are encrypted client-side with the user's Master Key (AES-256-GCM).
-- Folder Data Keys (FK) are wrapped client-side per user via RSA-OAEP-256 public key.

ALTER TABLE vault_profiles
    ADD COLUMN public_key_spki       TEXT,
    ADD COLUMN encrypted_private_key TEXT,
    ADD COLUMN private_key_iv        VARCHAR(64);

ALTER TABLE vault_folders
    ADD COLUMN owner_wrapped_key     TEXT;

ALTER TABLE shared_folder_members
    ADD COLUMN wrapped_folder_key    TEXT,
    ADD COLUMN member_oidc_sub       VARCHAR(255);

CREATE INDEX idx_shared_folder_members_sub ON shared_folder_members(member_oidc_sub);
