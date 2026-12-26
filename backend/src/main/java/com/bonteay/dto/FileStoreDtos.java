package com.bonteay.dto;

import java.time.Instant;
import java.util.List;

public final class FileStoreDtos {

    private FileStoreDtos() {
    }

    public record StoredFileDto(
            String id,
            String originalFilename,
            String contentType,
            long sizeBytes,
            String sha256,
            String scanVerdict,
            Integer scanRiskScore,
            long activeShareCount,
            Instant createdAt,
            Instant expiresAt
    ) {
    }

    public record FileStoreSummaryDto(
            List<StoredFileDto> files,
            long totalBytes,
            long quotaBytes,
            long maxFileBytes,
            int retentionDays
    ) {
    }
}
