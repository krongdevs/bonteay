package com.angkorvault.service;

import com.angkorvault.config.JwtRoleConverter;
import com.angkorvault.dto.ProfileDtos.InitProfileRequest;
import com.angkorvault.dto.ProfileDtos.ProfileResponse;
import com.angkorvault.entity.AuditAction;
import com.angkorvault.entity.VaultProfile;
import com.angkorvault.exception.BadRequestException;
import com.angkorvault.exception.ConflictException;
import com.angkorvault.exception.ResourceNotFoundException;
import com.angkorvault.repository.VaultProfileRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class ProfileService {

    private final VaultProfileRepository profileRepository;
    private final AuditService auditService;
    private final CryptoPayloadValidator validator;
    private final TotpService totpService;

    public ProfileService(VaultProfileRepository profileRepository,
                          AuditService auditService,
                          CryptoPayloadValidator validator,
                          TotpService totpService) {
        this.profileRepository = profileRepository;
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

        VaultProfile profile = profileRepository.save(new VaultProfile(
                sub,
                email,
                req.kdfSalt().trim(),
                req.kdfIterations(),
                verifier,
                verifierIv
        ));

        auditService.record(sub, AuditAction.INIT_VAULT, httpRequest);
        return toResponse(profile, JwtRoleConverter.extractRoleNames(jwt));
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
                roles,
                profile.isTotpEnabled(),
                totpService.countRecoveryCodes(profile.getRecoveryCodesJson()),
                profile.getCreatedAt(),
                profile.getUpdatedAt()
        );
    }
}
