package com.angkorvault.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "vault_items")
public class VaultItem {

    @Id
    @Column(name = "id", length = 36, nullable = false, updatable = false)
    private String id;

    @Column(name = "oidc_sub", length = 255, nullable = false, updatable = false)
    private String oidcSub;

    @Column(name = "encrypted_data", columnDefinition = "TEXT", nullable = false)
    private String encryptedData;

    @Column(name = "iv", length = 64, nullable = false)
    private String iv;

    @Column(name = "category", length = 32, nullable = false)
    private String category = "login";

    @Column(name = "folder_id", length = 36)
    private String folderId;

    @Column(name = "is_restricted", nullable = false)
    private boolean isRestricted = false;

    @Column(name = "item_totp_enabled", nullable = false)
    private boolean itemTotpEnabled = false;

    @Column(name = "item_totp_secret_enc", columnDefinition = "TEXT")
    private String itemTotpSecretEnc;

    @Column(name = "item_totp_pending_secret_enc", columnDefinition = "TEXT")
    private String itemTotpPendingSecretEnc;

    @Column(name = "item_totp_label", length = 64)
    private String itemTotpLabel;

    @Column(name = "item_totp_last_step")
    private Long itemTotpLastStep;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected VaultItem() {
    }

    public VaultItem(String oidcSub, String encryptedData, String iv, String category) {
        this.id = UUID.randomUUID().toString();
        this.oidcSub = oidcSub;
        this.encryptedData = encryptedData;
        this.iv = iv;
        this.category = category;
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

    public String getEncryptedData() {
        return encryptedData;
    }

    public void setEncryptedData(String encryptedData) {
        this.encryptedData = encryptedData;
    }

    public String getIv() {
        return iv;
    }

    public void setIv(String iv) {
        this.iv = iv;
    }

    public String getCategory() {
        return category;
    }

    public void setCategory(String category) {
        this.category = category;
    }

    public String getFolderId() {
        return folderId;
    }

    public void setFolderId(String folderId) {
        this.folderId = folderId;
    }

    public boolean isRestricted() {
        return isRestricted;
    }

    public void setRestricted(boolean restricted) {
        isRestricted = restricted;
    }

    public boolean isItemTotpEnabled() {
        return itemTotpEnabled;
    }

    public void setItemTotpEnabled(boolean itemTotpEnabled) {
        this.itemTotpEnabled = itemTotpEnabled;
    }

    public String getItemTotpSecretEnc() {
        return itemTotpSecretEnc;
    }

    public void setItemTotpSecretEnc(String itemTotpSecretEnc) {
        this.itemTotpSecretEnc = itemTotpSecretEnc;
    }

    public String getItemTotpPendingSecretEnc() {
        return itemTotpPendingSecretEnc;
    }

    public void setItemTotpPendingSecretEnc(String itemTotpPendingSecretEnc) {
        this.itemTotpPendingSecretEnc = itemTotpPendingSecretEnc;
    }

    public String getItemTotpLabel() {
        return itemTotpLabel;
    }

    public void setItemTotpLabel(String itemTotpLabel) {
        this.itemTotpLabel = itemTotpLabel;
    }

    public Long getItemTotpLastStep() {
        return itemTotpLastStep;
    }

    public void setItemTotpLastStep(Long itemTotpLastStep) {
        this.itemTotpLastStep = itemTotpLastStep;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }
}
