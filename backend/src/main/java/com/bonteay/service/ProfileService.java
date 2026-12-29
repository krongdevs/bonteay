package com.bonteay.service;

import com.bonteay.config.JwtRoleConverter;
import com.bonteay.dto.ProfileDtos.InitProfileRequest;
import com.bonteay.dto.ProfileDtos.ProfileResponse;
import com.bonteay.dto.ProfileDtos.SaveUserKeysRequest;
import com.bonteay.entity.AuditAction;
import com.bonteay.entity.SharedFolderMember;
import com.bonteay.entity.VaultProfile;
import com.bonteay.exception.BadRequestException;
import com.bonteay.exception.ConflictException;
import com.bonteay.exception.ResourceNotFoundException;
import com.bonteay.repository.SharedFolderMemberRepository;
import com.bonteay.repository.VaultProfileRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class ProfileService {

    private final VaultProfileRepository profileRepository;
    private final SharedFolderMemberRepository memberRepository;
    private final AuditService auditService;
    private final CryptoPayloadValidator validator;
    private final TotpService totpService;

    public ProfileService(VaultProfileRepository profileRepository,
                          SharedFolderMemberRepository memberRepository,
                          AuditService auditService,
                          CryptoPayloadValidator validator,
                          TotpService totpService) {
        this.profileRepository = profileRepository;
        this.memberRepository = memberRepository;
        this.auditService = auditService;
        this.validator = validator;
        this.totpService = totpService;
    }

    @Transactional(readOnly = true)
    public ProfileResponse getProfile(Jwt jwt) {
        String sub = jwt.getSubject();
        VaultProfile profile = profileRepository.findById(sub)
                .orElseThrow(() -> new ResourceNotFoundException("Vault profile not initialized"));
        return toResponse(profile, JwtRoleConverter.extractRoleNames(jwt));
    }

    @Transactional
    public ProfileResponse initProfile(Jwt jwt, InitProfileRequest req, HttpServletRequest httpRequest) {
        String sub = jwt.getSubject();
        if (profileRepository.existsById(sub)) {
            throw new ConflictException("Vault profile is already initialized");
        }

        String email = extractEmail(jwt);
        if (profileRepository.findByEmailIgnoreCase(email).isPresent()) {
            throw new ConflictException("A vault profile already exists for this email");
        }

        validator.requireValidSalt(req.kdfSalt());

        String verifier = blankToNull(req.kdfVerifier());
        String verifierIv = blankToNull(req.kdfVerifierIv());
        if ((verifier == null) != (verifierIv == null)) {
            throw new BadRequestException("kdfVerifier and kdfVerifierIv must be provided together");
        }
        if (verifier != null) {
            validator.requireValidCiphertext(verifier, "kdfVerifier");
            validator.requireValidIv(verifierIv, "kdfVerifierIv");
        }

        VaultProfile newProfile = new VaultProfile(
                sub,
                email,
                req.kdfSalt().trim(),
                req.kdfIterations(),
                verifier,
                verifierIv
        );
        applyOptionalKeypair(newProfile, req.publicKeySpki(), req.encryptedPrivateKey(), req.privateKeyIv());

        VaultProfile profile = profileRepository.save(newProfile);

        // Link any pending shared folder invitations addressed to this email
        List<SharedFolderMember> pendingInvites =
                memberRepository.findByMemberEmailIgnoreCaseAndMemberOidcSubIsNull(email);
        if (!pendingInvites.isEmpty()) {
            for (SharedFolderMember invite : pendingInvites) {
                invite.setMemberOidcSub(sub);
            }
            memberRepository.saveAll(pendingInvites);
        }

        auditService.record(sub, AuditAction.INIT_VAULT, httpRequest);
        return toResponse(profile, JwtRoleConverter.extractRoleNames(jwt));
    }

    @Transactional
    public ProfileResponse saveUserKeys(Jwt jwt, SaveUserKeysRequest req) {
        String sub = jwt.getSubject();
        VaultProfile profile = profileRepository.findById(sub)
                .orElseThrow(() -> new ResourceNotFoundException("Vault profile not initialized"));

        if (profile.getPublicKeySpki() != null && !profile.getPublicKeySpki().isBlank()) {
            throw new ConflictException("Asymmetric encryption keypair is already configured for this vault");
        }

        applyOptionalKeypair(profile, req.publicKeySpki(), req.encryptedPrivateKey(), req.privateKeyIv());
        VaultProfile saved = profileRepository.save(profile);
        return toResponse(saved, JwtRoleConverter.extractRoleNames(jwt));
    }

    private void applyOptionalKeypair(VaultProfile profile, String pubRaw, String encPrivRaw, String privIvRaw) {
        String pub = blankToNull(pubRaw);
        String encPriv = blankToNull(encPrivRaw);
        String privIv = blankToNull(privIvRaw);
        int present = (pub != null ? 1 : 0) + (encPriv != null ? 1 : 0) + (privIv != null ? 1 : 0);
        if (present == 0) {
            return;
        }
        if (present != 3) {
            throw new BadRequestException("publicKeySpki, encryptedPrivateKey, and privateKeyIv must be provided together");
        }
        byte[] pubBytes = validator.requireValidBase64(pub, "publicKeySpki");
        if (pubBytes.length < 32) {
            throw new BadRequestException("publicKeySpki is too short to be a valid SPKI public key");
        }
        validator.requireValidCiphertext(encPriv, "encryptedPrivateKey");
        validator.requireValidIv(privIv, "privateKeyIv");
        profile.setPublicKeySpki(pub);
        profile.setEncryptedPrivateKey(encPriv);
        profile.setPrivateKeyIv(privIv);
    }

    private String extractEmail(Jwt jwt) {
        String email = jwt.getClaimAsString("email");
        if (email == null || email.isBlank()) {
            // Fallback for minimal OIDC tokens that omit email scope
            return jwt.getSubject() + "@oidc.local";
        }
        return email.trim().toLowerCase();
    }

    private static String blankToNull(String value) {
        return (value == null || value.isBlank()) ? null : value.trim();
    }

    private ProfileResponse toResponse(VaultProfile profile, List<String> roles) {
        return new ProfileResponse(
                profile.getOidcSub(),
                profile.getEmail(),
                profile.getKdfSalt(),
                profile.getKdfIterations(),
                profile.getKdfVerifier(),
                profile.getKdfVerifierIv(),
                profile.getPublicKeySpki(),
                profile.getEncryptedPrivateKey(),
                profile.getPrivateKeyIv(),
                roles,
                profile.isTotpEnabled(),
                totpService.countRecoveryCodes(profile.getRecoveryCodesJson()),
                profile.getCreatedAt(),
                profile.getUpdatedAt()
        );
    }
}
