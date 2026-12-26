package com.bonteay.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "stored_files")
public class StoredFile {

    @Id
    @Column(name = "id", length = 36, nullable = false, updatable = false)
    private String id;

    @Column(name = "oidc_sub", length = 255, nullable = false, updatable = false)
    private String oidcSub;

    @Column(name = "original_filename", length = 255, nullable = false)
    private String originalFilename;

    @Column(name = "content_type", length = 128, nullable = false)
    private String contentType;

    @Column(name = "size_bytes", nullable = false)
    private long sizeBytes;

    @Column(name = "sha256", length = 64, nullable = false)
    private String sha256;

    @Column(name = "storage_rel_path", length = 160, nullable = false)
    private String storageRelPath;

    @Column(name = "scan_verdict", length = 32)
    private String scanVerdict;

    @Column(name = "scan_risk_score")
    private Integer scanRiskScore;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    protected StoredFile() {
    }

    public StoredFile(
            String id,
            String oidcSub,
            String originalFilename,
            String contentType,
            long sizeBytes,
            String sha256,
            String storageRelPath,
            String scanVerdict,
            Integer scanRiskScore,
            Instant expiresAt
    ) {
        this.id = id != null ? id : UUID.randomUUID().toString();
        this.oidcSub = oidcSub;
        this.originalFilename = originalFilename;
        this.contentType = contentType;
        this.sizeBytes = sizeBytes;
        this.sha256 = sha256;
        this.storageRelPath = storageRelPath;
        this.scanVerdict = scanVerdict;
        this.scanRiskScore = scanRiskScore;
        this.expiresAt = expiresAt;
    }

    @PrePersist
    void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID().toString();
        }
        if (this.createdAt == null) {
            this.createdAt = Instant.now();
        }
    }

    public String getId() {
        return id;
    }

    public String getOidcSub() {
        return oidcSub;
    }

    public String getOriginalFilename() {
        return originalFilename;
    }

    public String getContentType() {
        return contentType;
    }

    public long getSizeBytes() {
        return sizeBytes;
    }

    public String getSha256() {
        return sha256;
    }

    public String getStorageRelPath() {
        return storageRelPath;
    }

    public String getScanVerdict() {
        return scanVerdict;
    }

    public Integer getScanRiskScore() {
        return scanRiskScore;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }
}
