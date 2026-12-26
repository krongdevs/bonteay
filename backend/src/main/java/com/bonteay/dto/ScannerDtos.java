package com.bonteay.dto;

import java.util.List;

public final class ScannerDtos {

    private ScannerDtos() {
    }

    public record ScannerStatusDto(
            boolean enabled,
            boolean online,
            String version,
            List<String> engines,
            long maxFileBytes
    ) {
    }

    public record ScanFindingDto(
            String code,
            String severity,
            String title,
            String titleKm,
            String detail,
            String detailKm,
            String recommendation,
            String recommendationKm,
            int scoreImpact
    ) {
    }

    public record ArchiveEntryDto(
            String name,
            long size,
            long compressedSize,
            boolean isEncrypted,
            boolean isDangerous,
            String reason
    ) {
    }

    public record ScanReportDto(
            String filename,
            long sizeBytes,
            String sha256,
            String detectedType,
            String detectedMime,
            double entropy,
            int riskScore,
            String verdict,
            String summary,
            String summaryKm,
            String scannerVersion,
            List<String> enginesUsed,
            List<ScanFindingDto> findings,
            List<ArchiveEntryDto> archiveEntries,
            long scanDurationMs
    ) {
    }
}
