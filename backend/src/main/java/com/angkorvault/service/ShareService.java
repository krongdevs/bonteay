package com.angkorvault.service;

import com.angkorvault.dto.ShareDtos.ConsumeShareResponse;
import com.angkorvault.dto.ShareDtos.CreateShareRequest;
import com.angkorvault.dto.ShareDtos.CreateShareResponse;
import com.angkorvault.dto.ShareDtos.ShareSummaryResponse;
import com.angkorvault.entity.AuditAction;
import com.angkorvault.entity.ShareLink;
import com.angkorvault.exception.BadRequestException;
import com.angkorvault.exception.GoneException;
import com.angkorvault.exception.ResourceNotFoundException;
import com.angkorvault.repository.ShareLinkRepository;
import com.angkorvault.repository.VaultProfileRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

@Service
public class ShareService {

    private static final Logger log = LoggerFactory.getLogger(ShareService.class);
    private static final Duration MAX_TTL = Duration.ofDays(30);

    private final ShareLinkRepository shareLinkRepository;
    private final VaultProfileRepository profileRepository;
    private final AuditService auditService;
    private final CryptoPayloadValidator validator;

    public ShareService(ShareLinkRepository shareLinkRepository,
                        VaultProfileRepository profileRepository,
                        AuditService auditService,
                        CryptoPayloadValidator validator) {
        this.shareLinkRepository = shareLinkRepository;
        this.profileRepository = profileRepository;
        this.auditService = auditService;
        this.validator = validator;
    }

    @Transactional
    public CreateShareResponse createShare(String oidcSub, CreateShareRequest req, HttpServletRequest httpRequest) {
        if (!profileRepository.existsById(oidcSub)) {
            throw new ResourceNotFoundException("Vault profile must be initialized before sharing items");
        }

        Instant now = Instant.now();
        if (!req.expiresAt().isAfter(now)) {
            throw new BadRequestException("expiresAt must be in the future");
        }
        if (req.expiresAt().isAfter(now.plus(MAX_TTL))) {
            throw new BadRequestException("Share expiration cannot exceed 30 days");
        }

        validator.requireValidCiphertext(req.encryptedData(), "encryptedData");
        validator.requireValidIv(req.iv(), "iv");

        ShareLink share = shareLinkRepository.save(new ShareLink(
                oidcSub,
                req.encryptedData().trim(),
                req.iv().trim(),
                req.expiresAt(),
                req.maxViews()
        ));

        auditService.record(oidcSub, AuditAction.CREATE_SHARE, httpRequest);
        return new CreateShareResponse(share.getId(), share.getExpiresAt(), share.getMaxViews(), share.getCreatedAt());
    }

    @Transactional(readOnly = true)
    public List<ShareSummaryResponse> listActiveShares(String oidcSub) {
        return shareLinkRepository.findByOidcSubAndExpiresAtAfterOrderByCreatedAtDesc(oidcSub, Instant.now())
                .stream()
                .map(s -> new ShareSummaryResponse(
                        s.getId(), s.getExpiresAt(), s.getMaxViews(), s.getViewCount(), s.getCreatedAt()))
                .toList();
    }

    @Transactional
    public void revokeShare(String oidcSub, String shareId, HttpServletRequest httpRequest) {
        validator.requireValidUuid(shareId, "shareId");
        ShareLink share = shareLinkRepository.findByIdAndOidcSub(shareId.trim(), oidcSub)
                .orElseThrow(() -> new ResourceNotFoundException("Share link not found"));
        shareLinkRepository.delete(share);
        auditService.record(oidcSub, AuditAction.REVOKE_SHARE, httpRequest);
    }

    /**
     * Atomically consumes a share view slot using a single conditional UPDATE statement.
     * Deletes the ciphertext immediately when the final allowed view is consumed or if expired.
     * Records a CONSUME_SHARE audit event against the share owner (never logging ciphertext or keys).
     */
    @Transactional
    public ConsumeShareResponse consumeShare(String shareId, HttpServletRequest httpRequest) {
        validator.requireValidUuid(shareId, "shareId");
        String safeId = shareId.trim();
        Instant now = Instant.now();
        int updated = shareLinkRepository.incrementViewCountAtomically(safeId, now);

        if (updated == 0) {
            // Either missing or expired/exhausted. Purge if stale so ciphertext doesn't linger.
            ShareLink existing = shareLinkRepository.findById(safeId).orElse(null);
            if (existing == null) {
                throw new ResourceNotFoundException("Share link not found or already destroyed");
            }
            shareLinkRepository.delete(existing);
            throw new GoneException("Share link has expired or reached its maximum view count");
        }

        ShareLink share = shareLinkRepository.findById(safeId)
                .orElseThrow(() -> new GoneException("Share link is no longer available"));

        auditService.record(share.getOidcSub(), AuditAction.CONSUME_SHARE, httpRequest);

        int remaining = Math.max(0, share.getMaxViews() - share.getViewCount());
        ConsumeShareResponse response = new ConsumeShareResponse(
                share.getId(),
                share.getEncryptedData(),
                share.getIv(),
                share.getExpiresAt(),
                remaining
        );

        if (remaining == 0) {
            shareLinkRepository.delete(share);
        }
        return response;
    }

    @Scheduled(fixedDelay = 300_000)
    @Transactional
    public void purgeExpiredShares() {
        int removed = shareLinkRepository.deleteExpiredOrExhausted(Instant.now());
        if (removed > 0) {
            log.debug("Purged {} expired or exhausted share link(s)", removed);
        }
    }
}
