package com.bonteay.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(name = "vault_profiles")
public class VaultProfile {

    @Id
    @Column(name = "oidc_sub", length = 255, nullable = false, updatable = false)
    private String oidcSub;

    @Column(name = "email", length = 320, nullable = false, unique = true)
    private String email;

    @Column(name = "kdf_salt", length = 255, nullable = false)
    private String kdfSalt;

    @Column(name = "kdf_iterations", nullable = false)
    private int kdfIterations = 600_000;

    @Column(name = "kdf_verifier", columnDefinition = "TEXT")
    private String kdfVerifier;

    @Column(name = "kdf_verifier_iv", length = 64)
    private String kdfVerifierIv;

    @Column(name = "totp_enabled", nullable = false)
    private boolean totpEnabled = false;

    @Column(name = "totp_secret_enc", columnDefinition = "TEXT")
    private String totpSecretEnc;

    @Column(name = "totp_pending_secret_enc", columnDefinition = "TEXT")
    private String totpPendingSecretEnc;

    @Column(name = "totp_last_step")
    private Long totpLastStep;

    @Column(name = "recovery_codes_json", columnDefinition = "TEXT")
    private String recoveryCodesJson;

    @Column(name = "public_key_spki", columnDefinition = "TEXT")
    private String publicKeySpki;

    @Column(name = "encrypted_private_key", columnDefinition = "TEXT")
    private String encryptedPrivateKey;

    @Column(name = "private_key_iv", length = 64)
    private String privateKeyIv;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected VaultProfile() {
    }

    public VaultProfile(String oidcSub, String email, String kdfSalt, int kdfIterations,
                        String kdfVerifier, String kdfVerifierIv) {
        this.oidcSub = oidcSub;
        this.email = email;
        this.kdfSalt = kdfSalt;
        this.kdfIterations = kdfIterations;
        this.kdfVerifier = kdfVerifier;
        this.kdfVerifierIv = kdfVerifierIv;
    }

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        this.createdAt = now;
        this.updatedAt = now;
    }

    @PreUpdate
    void onUpdate() {
        this.updatedAt = Instant.now();
    }

    public String getOidcSub() {
        return oidcSub;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getKdfSalt() {
        return kdfSalt;
    }

    public int getKdfIterations() {
        return kdfIterations;
    }

    public String getKdfVerifier() {
        return kdfVerifier;
    }

    public String getKdfVerifierIv() {
        return kdfVerifierIv;
    }

    public boolean isTotpEnabled() {
        return totpEnabled;
    }

    public void setTotpEnabled(boolean totpEnabled) {
        this.totpEnabled = totpEnabled;
    }

    public String getTotpSecretEnc() {
        return totpSecretEnc;
    }

    public void setTotpSecretEnc(String totpSecretEnc) {
        this.totpSecretEnc = totpSecretEnc;
    }

    public String getTotpPendingSecretEnc() {
        return totpPendingSecretEnc;
    }

    public void setTotpPendingSecretEnc(String totpPendingSecretEnc) {
        this.totpPendingSecretEnc = totpPendingSecretEnc;
    }

    public Long getTotpLastStep() {
        return totpLastStep;
    }

    public void setTotpLastStep(Long totpLastStep) {
        this.totpLastStep = totpLastStep;
    }

    public String getRecoveryCodesJson() {
        return recoveryCodesJson;
    }

    public void setRecoveryCodesJson(String recoveryCodesJson) {
        this.recoveryCodesJson = recoveryCodesJson;
    }

    public String getPublicKeySpki() {
        return publicKeySpki;
    }

    public void setPublicKeySpki(String publicKeySpki) {
        this.publicKeySpki = publicKeySpki;
    }

    public String getEncryptedPrivateKey() {
        return encryptedPrivateKey;
    }

    public void setEncryptedPrivateKey(String encryptedPrivateKey) {
        this.encryptedPrivateKey = encryptedPrivateKey;
    }

    public String getPrivateKeyIv() {
        return privateKeyIv;
    }

    public void setPrivateKeyIv(String privateKeyIv) {
        this.privateKeyIv = privateKeyIv;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }
}
