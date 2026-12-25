package com.angkorvault.controller;

import com.angkorvault.dto.TotpDtos.ItemRestrictionRequest;
import com.angkorvault.dto.TotpDtos.ItemRestrictionResponse;
import com.angkorvault.dto.TotpDtos.ItemTotpEnableResponse;
import com.angkorvault.dto.TotpDtos.ItemTotpSetupRequest;
import com.angkorvault.dto.TotpDtos.ItemTotpVerifyResponse;
import com.angkorvault.dto.TotpDtos.TotpCodeRequest;
import com.angkorvault.dto.TotpDtos.TotpEnableResponse;
import com.angkorvault.dto.TotpDtos.TotpSetupResponse;
import com.angkorvault.dto.TotpDtos.TotpStatusResponse;
import com.angkorvault.dto.TotpDtos.TotpVerifyResponse;
import com.angkorvault.entity.AuditAction;
import com.angkorvault.entity.VaultItem;
import com.angkorvault.entity.VaultProfile;
import com.angkorvault.exception.BadRequestException;
import com.angkorvault.exception.ConflictException;
import com.angkorvault.exception.ResourceNotFoundException;
import com.angkorvault.repository.VaultItemRepository;
import com.angkorvault.repository.VaultProfileRepository;
import com.angkorvault.service.AuditService;
import com.angkorvault.service.CryptoPayloadValidator;
import com.angkorvault.service.TotpService;
import com.angkorvault.service.TotpService.IssuedToken;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
public class SecurityController {

    private final VaultProfileRepository profileRepository;
    private final VaultItemRepository vaultItemRepository;
    private final TotpService totpService;
    private final AuditService auditService;
    private final CryptoPayloadValidator validator;

    public SecurityController(VaultProfileRepository profileRepository,
                              VaultItemRepository vaultItemRepository,
                              TotpService totpService,
                              AuditService auditService,
                              CryptoPayloadValidator validator) {
        this.profileRepository = profileRepository;
        this.vaultItemRepository = vaultItemRepository;
        this.totpService = totpService;
        this.auditService = auditService;
        this.validator = validator;
    }

    // ─── Global Vault 2FA (Setup once, protects all vault items) ───

    @GetMapping("/api/v1/security/2fa/status")
    @Transactional(readOnly = true)
    public TotpStatusResponse getGlobalStatus(@AuthenticationPrincipal Jwt jwt) {
        String sub = jwt.getSubject();
        VaultProfile profile = requireProfile(sub);
        long lockSec = totpService.getLockoutSecondsRemaining("global:" + sub);
        return new TotpStatusResponse(
                profile.isTotpEnabled(),
                totpService.countRecoveryCodes(profile.getRecoveryCodesJson()),
                lockSec > 0,
                lockSec
        );
    }

    @PostMapping("/api/v1/security/2fa/setup")
    @Transactional
    public TotpSetupResponse setupGlobal2fa(@AuthenticationPrincipal Jwt jwt) {
        String sub = jwt.getSubject();
        VaultProfile profile = requireProfile(sub);
        if (profile.isTotpEnabled()) {
            throw new ConflictException("Global Vault 2FA is already enabled.");
        }
        String secret = totpService.generateBase32Secret();
        profile.setTotpPendingSecretEnc(totpService.encryptSecret(secret));
        profileRepository.save(profile);

        String accountLabel = profile.getEmail() != null ? profile.getEmail() : sub;
        String otpauthUri = totpService.buildOtpauthUri(TotpService.ISSUER, accountLabel, secret);
        return new TotpSetupResponse(secret, otpauthUri, TotpService.ISSUER, accountLabel);
    }

    @PostMapping("/api/v1/security/2fa/enable")
    @Transactional
    public TotpEnableResponse enableGlobal2fa(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody TotpCodeRequest req,
            HttpServletRequest httpRequest
    ) {
        String sub = jwt.getSubject();
        VaultProfile profile = requireProfile(sub);
        if (profile.isTotpEnabled()) {
            throw new ConflictException("Global Vault 2FA is already enabled.");
        }
        if (profile.getTotpPendingSecretEnc() == null) {
            throw new BadRequestException("Run 2FA setup first before verifying a code.");
        }

        String bucket = "global:" + sub;
        totpService.assertNotLockedOut(bucket);
        String pendingSecret = totpService.decryptSecret(profile.getTotpPendingSecretEnc());
        Long matchedStep = totpService.verifyCode(pendingSecret, req.code(), null);
        if (matchedStep == null) {
            totpService.recordFailure(bucket);
            auditService.record(sub, AuditAction.FAIL_2FA, httpRequest);
            throw new BadRequestException("Invalid 6-digit verification code.");
        }

        totpService.clearFailures(bucket);
        List<String> recoveryCodes = totpService.generateRecoveryCodes();
        profile.setTotpEnabled(true);
        profile.setTotpSecretEnc(profile.getTotpPendingSecretEnc());
        profile.setTotpPendingSecretEnc(null);
        profile.setTotpLastStep(matchedStep);
        profile.setRecoveryCodesJson(totpService.hashRecoveryCodesJson(recoveryCodes));
        profileRepository.save(profile);

        IssuedToken issued = totpService.issueGlobalToken(sub);
        auditService.record(sub, AuditAction.ENABLE_2FA, httpRequest);
        return new TotpEnableResponse(true, recoveryCodes, issued.token(), issued.expiresAt());
    }

    @PostMapping("/api/v1/security/2fa/verify")
    @Transactional
    public TotpVerifyResponse verifyGlobal2fa(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody TotpCodeRequest req,
            HttpServletRequest httpRequest
    ) {
        String sub = jwt.getSubject();
        VaultProfile profile = requireProfile(sub);
        if (!profile.isTotpEnabled() || profile.getTotpSecretEnc() == null) {
            throw new BadRequestException("Global Vault 2FA is not enabled.");
        }

        String bucket = "global:" + sub;
        totpService.assertNotLockedOut(bucket);

        String secret = totpService.decryptSecret(profile.getTotpSecretEnc());
        Long matchedStep = totpService.verifyCode(secret, req.code(), profile.getTotpLastStep());
        boolean usedRecovery = false;

        if (matchedStep != null) {
            profile.setTotpLastStep(matchedStep);
            profileRepository.save(profile);
            auditService.record(sub, AuditAction.VERIFY_2FA, httpRequest);
        } else {
            String nextRecoveryJson = totpService.consumeRecoveryCode(
                    profile.getRecoveryCodesJson(), req.code());
            if (nextRecoveryJson == null) {
                totpService.recordFailure(bucket);
                auditService.record(sub, AuditAction.FAIL_2FA, httpRequest);
                throw new BadRequestException("Invalid 2FA or recovery code.");
            }
            usedRecovery = true;
            profile.setRecoveryCodesJson(nextRecoveryJson);
            profileRepository.save(profile);
            auditService.record(sub, AuditAction.USE_RECOVERY_CODE, httpRequest);
        }

        totpService.clearFailures(bucket);
        IssuedToken issued = totpService.issueGlobalToken(sub);
        return new TotpVerifyResponse(
                true,
                usedRecovery,
                totpService.countRecoveryCodes(profile.getRecoveryCodesJson()),
                issued.token(),
                issued.expiresAt()
        );
    }

    @PostMapping("/api/v1/security/2fa/disable")
    @Transactional
    public TotpStatusResponse disableGlobal2fa(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody TotpCodeRequest req,
            HttpServletRequest httpRequest
    ) {
        String sub = jwt.getSubject();
        VaultProfile profile = requireProfile(sub);
        if (!profile.isTotpEnabled() || profile.getTotpSecretEnc() == null) {
            throw new BadRequestException("Global Vault 2FA is not enabled.");
        }

        String bucket = "global:" + sub;
        totpService.assertNotLockedOut(bucket);
        String secret = totpService.decryptSecret(profile.getTotpSecretEnc());
        Long matchedStep = totpService.verifyCode(secret, req.code(), profile.getTotpLastStep());
        boolean valid = matchedStep != null;

        if (!valid) {
            String nextRecoveryJson = totpService.consumeRecoveryCode(
                    profile.getRecoveryCodesJson(), req.code());
            valid = nextRecoveryJson != null;
        }
        if (!valid) {
            totpService.recordFailure(bucket);
            auditService.record(sub, AuditAction.FAIL_2FA, httpRequest);
            throw new BadRequestException("Invalid 2FA or recovery code.");
        }

        totpService.clearFailures(bucket);
        profile.setTotpEnabled(false);
        profile.setTotpSecretEnc(null);
        profile.setTotpPendingSecretEnc(null);
        profile.setTotpLastStep(null);
        profile.setRecoveryCodesJson(null);
        profileRepository.save(profile);

        auditService.record(sub, AuditAction.DISABLE_2FA, httpRequest);
        return new TotpStatusResponse(false, 0, false, 0);
    }

    // ─── Per-Item Restriction & Dedicated 2FA ───

    @PutMapping("/api/v1/vault/{id}/restriction")
    @Transactional
    public ItemRestrictionResponse updateRestriction(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            @Valid @RequestBody ItemRestrictionRequest req,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        String sub = jwt.getSubject();
        validator.requireValidUuid(id, "id");
        assertGlobal2faIfEnabled(sub, vault2faToken);
        VaultItem item = requireItem(sub, id);

        if (!req.restricted() && item.isItemTotpEnabled()) {
            // Removing restriction on an item with dedicated 2FA requires verifying that item's code
            verifyItemCodeOrThrow(sub, item, req.code(), httpRequest);
            item.setItemTotpEnabled(false);
            item.setItemTotpSecretEnc(null);
            item.setItemTotpPendingSecretEnc(null);
            item.setItemTotpLastStep(null);
            item.setItemTotpLabel(null);
        }

        item.setRestricted(req.restricted());
        VaultItem saved = vaultItemRepository.save(item);
        auditService.record(sub, AuditAction.RESTRICT_ITEM, httpRequest);
        return new ItemRestrictionResponse(
                saved.getId(),
                saved.isRestricted(),
                saved.isItemTotpEnabled(),
                saved.getItemTotpLabel()
        );
    }

    @PostMapping("/api/v1/vault/{id}/totp/setup")
    @Transactional
    public TotpSetupResponse setupItem2fa(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            @Valid @RequestBody(required = false) ItemTotpSetupRequest req,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken
    ) {
        String sub = jwt.getSubject();
        validator.requireValidUuid(id, "id");
        assertGlobal2faIfEnabled(sub, vault2faToken);
        VaultItem item = requireItem(sub, id);
        if (item.isItemTotpEnabled()) {
            throw new ConflictException("Dedicated 2FA is already enabled for this vault item.");
        }

        String label = (req != null && req.label() != null && !req.label().isBlank())
                ? req.label().trim()
                : "Item-" + item.getId().substring(0, 8);
        String secret = totpService.generateBase32Secret();
        item.setItemTotpPendingSecretEnc(totpService.encryptSecret(secret));
        item.setItemTotpLabel(label);
        vaultItemRepository.save(item);

        String issuer = TotpService.ISSUER + " (Restricted)";
        String otpauthUri = totpService.buildOtpauthUri(issuer, label, secret);
        return new TotpSetupResponse(secret, otpauthUri, issuer, label);
    }

    @PostMapping("/api/v1/vault/{id}/totp/enable")
    @Transactional
    public ItemTotpEnableResponse enableItem2fa(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            @Valid @RequestBody TotpCodeRequest req,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        String sub = jwt.getSubject();
        validator.requireValidUuid(id, "id");
        assertGlobal2faIfEnabled(sub, vault2faToken);
        VaultItem item = requireItem(sub, id);
        if (item.getItemTotpPendingSecretEnc() == null) {
            throw new BadRequestException("Run item 2FA setup first before verifying a code.");
        }

        String bucket = "item:" + sub + ":" + item.getId();
        totpService.assertNotLockedOut(bucket);
        String pendingSecret = totpService.decryptSecret(item.getItemTotpPendingSecretEnc());
        Long matchedStep = totpService.verifyCode(pendingSecret, req.code(), null);
        if (matchedStep == null) {
            totpService.recordFailure(bucket);
            auditService.record(sub, AuditAction.FAIL_2FA, httpRequest);
            throw new BadRequestException("Invalid 6-digit item verification code.");
        }

        totpService.clearFailures(bucket);
        item.setRestricted(true);
        item.setItemTotpEnabled(true);
        item.setItemTotpSecretEnc(item.getItemTotpPendingSecretEnc());
        item.setItemTotpPendingSecretEnc(null);
        item.setItemTotpLastStep(matchedStep);
        VaultItem saved = vaultItemRepository.save(item);

        IssuedToken issued = totpService.issueItemToken(sub, saved.getId());
        auditService.record(sub, AuditAction.ENABLE_ITEM_2FA, httpRequest);
        return new ItemTotpEnableResponse(
                saved.getId(),
                saved.isRestricted(),
                saved.isItemTotpEnabled(),
                saved.getItemTotpLabel(),
                issued.token(),
                issued.expiresAt()
        );
    }

    @PostMapping("/api/v1/vault/{id}/totp/verify")
    @Transactional
    public ItemTotpVerifyResponse verifyItem2fa(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            @Valid @RequestBody TotpCodeRequest req,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        String sub = jwt.getSubject();
        validator.requireValidUuid(id, "id");
        assertGlobal2faIfEnabled(sub, vault2faToken);
        VaultItem item = requireItem(sub, id);
        if (!item.isItemTotpEnabled() || item.getItemTotpSecretEnc() == null) {
            throw new BadRequestException("This item does not have dedicated 2FA enabled.");
        }

        verifyItemCodeOrThrow(sub, item, req.code(), httpRequest);
        IssuedToken issued = totpService.issueItemToken(sub, item.getId());
        auditService.record(sub, AuditAction.UNLOCK_RESTRICTED_ITEM, httpRequest);
        return new ItemTotpVerifyResponse(item.getId(), true, issued.token(), issued.expiresAt());
    }

    @PostMapping("/api/v1/vault/{id}/totp/disable")
    @Transactional
    public ItemRestrictionResponse disableItem2fa(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            @Valid @RequestBody TotpCodeRequest req,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        String sub = jwt.getSubject();
        validator.requireValidUuid(id, "id");
        assertGlobal2faIfEnabled(sub, vault2faToken);
        VaultItem item = requireItem(sub, id);
        if (!item.isItemTotpEnabled() || item.getItemTotpSecretEnc() == null) {
            throw new BadRequestException("This item does not have dedicated 2FA enabled.");
        }

        verifyItemCodeOrThrow(sub, item, req.code(), httpRequest);
        item.setItemTotpEnabled(false);
        item.setItemTotpSecretEnc(null);
        item.setItemTotpPendingSecretEnc(null);
        item.setItemTotpLastStep(null);
        item.setItemTotpLabel(null);
        VaultItem saved = vaultItemRepository.save(item);

        auditService.record(sub, AuditAction.DISABLE_ITEM_2FA, httpRequest);
        return new ItemRestrictionResponse(
                saved.getId(),
                saved.isRestricted(),
                saved.isItemTotpEnabled(),
                saved.getItemTotpLabel()
        );
    }

    private void verifyItemCodeOrThrow(String sub, VaultItem item, String code, HttpServletRequest httpRequest) {
        String bucket = "item:" + sub + ":" + item.getId();
        totpService.assertNotLockedOut(bucket);
        String secret = totpService.decryptSecret(item.getItemTotpSecretEnc());
        Long matchedStep = totpService.verifyCode(secret, code, item.getItemTotpLastStep());
        if (matchedStep == null) {
            totpService.recordFailure(bucket);
            auditService.record(sub, AuditAction.FAIL_2FA, httpRequest);
            throw new BadRequestException("Invalid item 6-digit 2FA code.");
        }
        totpService.clearFailures(bucket);
        item.setItemTotpLastStep(matchedStep);
        vaultItemRepository.save(item);
    }

    private void assertGlobal2faIfEnabled(String sub, String vault2faToken) {
        VaultProfile profile = requireProfile(sub);
        if (profile.isTotpEnabled()) {
            totpService.assertValidGlobalToken(vault2faToken, sub);
        }
    }

    private VaultProfile requireProfile(String sub) {
        return profileRepository.findById(sub)
                .orElseThrow(() -> new ResourceNotFoundException("Vault profile not initialized"));
    }

    private VaultItem requireItem(String sub, String id) {
        return vaultItemRepository.findByIdAndOidcSub(id.trim(), sub)
                .orElseThrow(() -> new ResourceNotFoundException("Vault item not found"));
    }
}
