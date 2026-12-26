-- Bonteay SQLite V4: Per-User File Store (7-day auto-delete + cascading One-Time Share revocation)
-- Physical files live in isolated per-user directories under ./data/file-store/<sha256(sub)>/<id>.bin

CREATE TABLE stored_files (
    id                TEXT PRIMARY KEY,
    oidc_sub          TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    content_type      TEXT NOT NULL,
    size_bytes        BIGINT NOT NULL,
    sha256            TEXT NOT NULL,
    storage_rel_path  TEXT NOT NULL,
    scan_verdict      TEXT,
    scan_risk_score   INTEGER,
    created_at        TIMESTAMP NOT NULL,
    expires_at        TIMESTAMP NOT NULL,
    FOREIGN KEY (oidc_sub) REFERENCES vault_profiles(oidc_sub) ON DELETE CASCADE
);

CREATE INDEX idx_stored_files_owner_created ON stored_files(oidc_sub, created_at DESC);
CREATE INDEX idx_stored_files_expires_at ON stored_files(expires_at);

ALTER TABLE share_links ADD COLUMN stored_file_id TEXT REFERENCES stored_files(id) ON DELETE CASCADE;
CREATE INDEX idx_share_links_stored_file ON share_links(stored_file_id);
