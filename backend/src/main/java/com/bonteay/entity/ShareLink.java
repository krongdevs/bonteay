package com.bonteay.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "share_links")
public class ShareLink {

    @Id
    @Column(name = "id", length = 36, nullable = false, updatable = false)
    private String id;

    @Column(name = "oidc_sub", length = 255, nullable = false, updatable = false)
    private String oidcSub;

    @Column(name = "encrypted_data", columnDefinition = "TEXT", nullable = false)
    private String encryptedData;

    @Column(name = "iv", length = 64, nullable = false)
    private String iv;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "max_views", nullable = false)
    private int maxViews = 1;

    @Column(name = "view_count", nullable = false)
    private int viewCount = 0;

    @Column(name = "stored_file_id", length = 36)
    private String storedFileId;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected ShareLink() {
    }

    public ShareLink(String oidcSub, String encryptedData, String iv, Instant expiresAt, int maxViews) {
        this(oidcSub, encryptedData, iv, expiresAt, maxViews, null);
    }

    public ShareLink(
            String oidcSub,
            String encryptedData,
            String iv,
            Instant expiresAt,
            int maxViews,
            String storedFileId
    ) {
        this.id = UUID.randomUUID().toString();
        this.oidcSub = oidcSub;
        this.encryptedData = encryptedData;
        this.iv = iv;
        this.expiresAt = expiresAt;
        this.maxViews = maxViews;
        this.viewCount = 0;
        this.storedFileId = storedFileId;
    }

    @PrePersist
    void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID().toString();
        }
        this.createdAt = Instant.now();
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

    public String getIv() {
        return iv;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public int getMaxViews() {
        return maxViews;
    }

    public int getViewCount() {
        return viewCount;
    }

    public String getStoredFileId() {
        return storedFileId;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
