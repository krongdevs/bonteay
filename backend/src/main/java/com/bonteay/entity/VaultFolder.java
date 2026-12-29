package com.bonteay.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "vault_folders")
public class VaultFolder {

    @Id
    @Column(name = "id", length = 36, nullable = false, updatable = false)
    private String id;

    @Column(name = "oidc_sub", length = 255, nullable = false, updatable = false)
    private String oidcSub;

    @Column(name = "parent_id", length = 36)
    private String parentId;

    @Column(name = "encrypted_name", columnDefinition = "TEXT", nullable = false)
    private String encryptedName;

    @Column(name = "iv", length = 64, nullable = false)
    private String iv;

    @Column(name = "is_shared", nullable = false)
    private boolean isShared = false;

    @Column(name = "owner_wrapped_key", columnDefinition = "TEXT")
    private String ownerWrappedKey;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected VaultFolder() {
    }

    public VaultFolder(String oidcSub, String parentId, String encryptedName, String iv, boolean isShared) {
        this.id = UUID.randomUUID().toString();
        this.oidcSub = oidcSub;
        this.parentId = parentId;
        this.encryptedName = encryptedName;
        this.iv = iv;
        this.isShared = isShared;
    }

    @PrePersist
    void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID().toString();
        }
        Instant now = Instant.now();
        this.createdAt = now;
        this.updatedAt = now;
    }

    @PreUpdate
    void onUpdate() {
        this.updatedAt = Instant.now();
    }

    public String getId() {
        return id;
    }

    public String getOidcSub() {
        return oidcSub;
    }

    public String getParentId() {
        return parentId;
    }

    public void setParentId(String parentId) {
        this.parentId = parentId;
    }

    public String getEncryptedName() {
        return encryptedName;
    }

    public void setEncryptedName(String encryptedName) {
        this.encryptedName = encryptedName;
    }

    public String getIv() {
        return iv;
    }

    public void setIv(String iv) {
        this.iv = iv;
    }

    public boolean isShared() {
        return isShared;
    }

    public void setShared(boolean shared) {
        isShared = shared;
    }

    public String getOwnerWrappedKey() {
        return ownerWrappedKey;
    }

    public void setOwnerWrappedKey(String ownerWrappedKey) {
        this.ownerWrappedKey = ownerWrappedKey;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }
}
