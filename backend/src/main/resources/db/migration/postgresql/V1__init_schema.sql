-- AngkorVault PostgreSQL initial schema (Zero-Knowledge)
-- No Master Password hash or plaintext vault data is ever stored here.

CREATE TABLE vault_profiles (
    oidc_sub        VARCHAR(255) PRIMARY KEY,
    email           VARCHAR(320) NOT NULL UNIQUE,
    kdf_salt        VARCHAR(255) NOT NULL,
    kdf_iterations  INT          NOT NULL DEFAULT 600000 CHECK (kdf_iterations >= 600000),
    kdf_verifier    TEXT,
    kdf_verifier_iv VARCHAR(64),
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE vault_items (
    id              VARCHAR(36)  PRIMARY KEY,
    oidc_sub        VARCHAR(255) NOT NULL REFERENCES vault_profiles(oidc_sub) ON DELETE CASCADE,
    encrypted_data  TEXT         NOT NULL,
    iv              VARCHAR(64)  NOT NULL,
    category        VARCHAR(32)  NOT NULL DEFAULT 'login',
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_vault_items_oidc_sub ON vault_items(oidc_sub);
CREATE INDEX idx_vault_items_updated_at ON vault_items(oidc_sub, updated_at DESC);

CREATE TABLE share_links (
    id              VARCHAR(36)  PRIMARY KEY,
    oidc_sub        VARCHAR(255) NOT NULL REFERENCES vault_profiles(oidc_sub) ON DELETE CASCADE,
    encrypted_data  TEXT         NOT NULL,
    iv              VARCHAR(64)  NOT NULL,
    expires_at      TIMESTAMPTZ  NOT NULL,
    max_views       INT          NOT NULL DEFAULT 1 CHECK (max_views >= 1 AND max_views <= 100),
    view_count      INT          NOT NULL DEFAULT 0 CHECK (view_count >= 0),
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_share_links_oidc_sub ON share_links(oidc_sub);
CREATE INDEX idx_share_links_expires_at ON share_links(expires_at);

CREATE TABLE audit_logs (
    id              VARCHAR(36)  PRIMARY KEY,
    oidc_sub        VARCHAR(255) NOT NULL REFERENCES vault_profiles(oidc_sub) ON DELETE CASCADE,
    action          VARCHAR(64)  NOT NULL,
    ip_address      VARCHAR(64),
    user_agent      TEXT,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_audit_logs_oidc_sub_created ON audit_logs(oidc_sub, created_at DESC);
