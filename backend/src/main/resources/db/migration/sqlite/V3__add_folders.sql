-- AngkorVault SQLite V3: Encrypted Folders, Subfolders, and Shared Folder Members
-- Folder names are AES-256-GCM encrypted client-side (zero-knowledge).

CREATE TABLE vault_folders (
    id              TEXT PRIMARY KEY,
    oidc_sub        TEXT NOT NULL,
    parent_id       TEXT,
    encrypted_name  TEXT NOT NULL,
    iv              TEXT NOT NULL,
    is_shared       BOOLEAN NOT NULL DEFAULT 0,
    created_at      TIMESTAMP NOT NULL,
    updated_at      TIMESTAMP NOT NULL,
    FOREIGN KEY (oidc_sub) REFERENCES vault_profiles(oidc_sub) ON DELETE CASCADE,
    FOREIGN KEY (parent_id) REFERENCES vault_folders(id) ON DELETE CASCADE
);

CREATE INDEX idx_vault_folders_oidc_sub ON vault_folders(oidc_sub);
CREATE INDEX idx_vault_folders_parent_id ON vault_folders(parent_id);

CREATE TABLE shared_folder_members (
    id              TEXT PRIMARY KEY,
    folder_id       TEXT NOT NULL,
    member_email    TEXT NOT NULL,
    permission      TEXT NOT NULL DEFAULT 'READ',
    created_at      TIMESTAMP NOT NULL,
    UNIQUE (folder_id, member_email),
    FOREIGN KEY (folder_id) REFERENCES vault_folders(id) ON DELETE CASCADE
);

CREATE INDEX idx_shared_folder_members_folder ON shared_folder_members(folder_id);
CREATE INDEX idx_shared_folder_members_email ON shared_folder_members(member_email);

ALTER TABLE vault_items ADD COLUMN folder_id TEXT;
CREATE INDEX idx_vault_items_folder_id ON vault_items(folder_id);
