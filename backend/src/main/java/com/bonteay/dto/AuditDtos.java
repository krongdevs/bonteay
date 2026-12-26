package com.bonteay.dto;

import com.bonteay.entity.AuditAction;

import java.time.Instant;
import java.util.List;

public final class AuditDtos {

    private AuditDtos() {
    }

    public record AuditLogResponse(
            String id,
            AuditAction action,
            String ipAddress,
            String userAgent,
            Instant createdAt
    ) {
    }

    public record PagedAuditResponse(
            List<AuditLogResponse> content,
            int page,
            int size,
            long totalElements,
            int totalPages
    ) {
    }
}
