-- Bonteay PostgreSQL V4: Per-User File Store (7-day auto-delete + cascading One-Time Share revocation)
-- Physical files live in isolated per-user directories under ./data/file-store/<sha256(sub)>/<id>.bin

CREATE TABLE stored_files (
    id                VARCHAR(36)  PRIMARY KEY,
    oidc_sub          VARCHAR(255) NOT NULL REFERENCES vault_profiles(oidc_sub) ON DELETE CASCADE,
    original_filename VARCHAR(255) NOT NULL,
    content_type      VARCHAR(128) NOT NULL,
    size_bytes        BIGINT       NOT NULL,
    sha256            VARCHAR(64)  NOT NULL,
    storage_rel_path  VARCHAR(160) NOT NULL,
    scan_verdict      VARCHAR(32),
    scan_risk_score   INTEGER,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at        TIMESTAMPTZ  NOT NULL
);

CREATE INDEX idx_stored_files_owner_created ON stored_files(oidc_sub, created_at DESC);
CREATE INDEX idx_stored_files_expires_at ON stored_files(expires_at);

ALTER TABLE share_links
    ADD COLUMN stored_file_id VARCHAR(36) REFERENCES stored_files(id) ON DELETE CASCADE;

CREATE INDEX idx_share_links_stored_file ON share_links(stored_file_id);
