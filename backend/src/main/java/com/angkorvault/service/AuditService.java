package com.angkorvault.service;

import com.angkorvault.dto.AuditDtos.AuditLogResponse;
import com.angkorvault.dto.AuditDtos.PagedAuditResponse;
import com.angkorvault.entity.AuditAction;
import com.angkorvault.entity.AuditLog;
import com.angkorvault.repository.AuditLogRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {

    private static final int MAX_PAGE_SIZE = 100;

    private final AuditLogRepository auditLogRepository;

    public AuditService(AuditLogRepository auditLogRepository) {
        this.auditLogRepository = auditLogRepository;
    }

    @Transactional
    public void record(String oidcSub, AuditAction action, HttpServletRequest request) {
        String ip = CryptoPayloadValidator.extractClientIp(request);
        String ua = CryptoPayloadValidator.extractUserAgent(request);
        auditLogRepository.save(new AuditLog(oidcSub, action, ip, ua));
    }

    @Transactional(readOnly = true)
    public PagedAuditResponse getLogsForUser(String oidcSub, AuditAction action, int page, int size) {
        int safePage = Math.max(0, page);
        int safeSize = Math.min(Math.max(1, size), MAX_PAGE_SIZE);
        PageRequest pageable = PageRequest.of(safePage, safeSize);

        Page<AuditLog> result = action == null
                ? auditLogRepository.findByOidcSubOrderByCreatedAtDesc(oidcSub, pageable)
                : auditLogRepository.findByOidcSubAndActionOrderByCreatedAtDesc(oidcSub, action, pageable);

        return toPagedResponse(result);
    }

    @Transactional(readOnly = true)
    public PagedAuditResponse getAllLogs(int page, int size) {
        int safePage = Math.max(0, page);
        int safeSize = Math.min(Math.max(1, size), MAX_PAGE_SIZE);
        PageRequest pageable = PageRequest.of(safePage, safeSize);

        return toPagedResponse(auditLogRepository.findAllByOrderByCreatedAtDesc(pageable));
    }

    private PagedAuditResponse toPagedResponse(Page<AuditLog> result) {
        return new PagedAuditResponse(
                result.getContent().stream().map(this::toResponse).toList(),
                result.getNumber(),
                result.getSize(),
                result.getTotalElements(),
                result.getTotalPages()
        );
    }

    private AuditLogResponse toResponse(AuditLog log) {
        return new AuditLogResponse(
                log.getId(),
                log.getAction(),
                log.getIpAddress(),
                log.getUserAgent(),
                log.getCreatedAt()
        );
    }
}
