-- AngkorVault SQLite initial schema (Dev mode — Zero-Knowledge)
-- No Master Password hash or plaintext vault data is ever stored here.

CREATE TABLE vault_profiles (
    oidc_sub        TEXT PRIMARY KEY,
    email           TEXT NOT NULL UNIQUE,
    kdf_salt        TEXT NOT NULL,
    kdf_iterations  INTEGER NOT NULL DEFAULT 600000 CHECK (kdf_iterations >= 600000),
    kdf_verifier    TEXT,
    kdf_verifier_iv TEXT,
    created_at      TIMESTAMP NOT NULL,
    updated_at      TIMESTAMP NOT NULL
);

CREATE TABLE vault_items (
    id              TEXT PRIMARY KEY,
    oidc_sub        TEXT NOT NULL,
    encrypted_data  TEXT NOT NULL,
    iv              TEXT NOT NULL,
    category        TEXT NOT NULL DEFAULT 'login',
    created_at      TIMESTAMP NOT NULL,
    updated_at      TIMESTAMP NOT NULL,
    FOREIGN KEY (oidc_sub) REFERENCES vault_profiles(oidc_sub) ON DELETE CASCADE
);

CREATE INDEX idx_vault_items_oidc_sub ON vault_items(oidc_sub);
CREATE INDEX idx_vault_items_updated_at ON vault_items(oidc_sub, updated_at DESC);

CREATE TABLE share_links (
    id              TEXT PRIMARY KEY,
    oidc_sub        TEXT NOT NULL,
    encrypted_data  TEXT NOT NULL,
    iv              TEXT NOT NULL,
    expires_at      TIMESTAMP NOT NULL,
    max_views       INTEGER NOT NULL DEFAULT 1 CHECK (max_views >= 1 AND max_views <= 100),
    view_count      INTEGER NOT NULL DEFAULT 0 CHECK (view_count >= 0),
    created_at      TIMESTAMP NOT NULL,
    FOREIGN KEY (oidc_sub) REFERENCES vault_profiles(oidc_sub) ON DELETE CASCADE
);

CREATE INDEX idx_share_links_oidc_sub ON share_links(oidc_sub);
CREATE INDEX idx_share_links_expires_at ON share_links(expires_at);

CREATE TABLE audit_logs (
    id              TEXT PRIMARY KEY,
    oidc_sub        TEXT NOT NULL,
    action          TEXT NOT NULL,
    ip_address      TEXT,
    user_agent      TEXT,
    created_at      TIMESTAMP NOT NULL,
    FOREIGN KEY (oidc_sub) REFERENCES vault_profiles(oidc_sub) ON DELETE CASCADE
);

CREATE INDEX idx_audit_logs_oidc_sub_created ON audit_logs(oidc_sub, created_at DESC);
