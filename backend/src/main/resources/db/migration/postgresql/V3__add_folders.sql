-- AngkorVault PostgreSQL V3: Encrypted Folders, Subfolders, and Shared Folder Members
-- Folder names are AES-256-GCM encrypted client-side (zero-knowledge).

CREATE TABLE vault_folders (
    id              VARCHAR(36)  PRIMARY KEY,
    oidc_sub        VARCHAR(255) NOT NULL REFERENCES vault_profiles(oidc_sub) ON DELETE CASCADE,
    parent_id       VARCHAR(36)  REFERENCES vault_folders(id) ON DELETE CASCADE,
    encrypted_name  TEXT         NOT NULL,
    iv              VARCHAR(64)  NOT NULL,
    is_shared       BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_vault_folders_oidc_sub ON vault_folders(oidc_sub);
CREATE INDEX idx_vault_folders_parent_id ON vault_folders(parent_id);

CREATE TABLE shared_folder_members (
    id              VARCHAR(36)  PRIMARY KEY,
    folder_id       VARCHAR(36)  NOT NULL REFERENCES vault_folders(id) ON DELETE CASCADE,
    member_email    VARCHAR(320) NOT NULL,
    permission      VARCHAR(16)  NOT NULL DEFAULT 'READ',
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (folder_id, member_email)
);

CREATE INDEX idx_shared_folder_members_folder ON shared_folder_members(folder_id);
CREATE INDEX idx_shared_folder_members_email ON shared_folder_members(member_email);

ALTER TABLE vault_items ADD COLUMN folder_id VARCHAR(36) REFERENCES vault_folders(id) ON DELETE SET NULL;
CREATE INDEX idx_vault_items_folder_id ON vault_items(folder_id);
