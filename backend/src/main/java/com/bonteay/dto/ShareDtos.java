package com.bonteay.dto;

import jakarta.validation.constraints.Future;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;

public final class ShareDtos {

    private ShareDtos() {
    }

    public record CreateShareRequest(
            @NotBlank(message = "encryptedData is required")
            @Size(max = 3_145_728, message = "encryptedData exceeds maximum allowed size (3 MB)")
            String encryptedData,

            @NotBlank(message = "iv is required")
            @Size(min = 12, max = 64, message = "iv length is invalid")
            String iv,

            @NotNull(message = "expiresAt is required")
            @Future(message = "expiresAt must be in the future")
            Instant expiresAt,

            @Min(value = 1, message = "maxViews must be at least 1")
            @Max(value = 100, message = "maxViews cannot exceed 100")
            int maxViews,

            @Size(max = 36, message = "storedFileId length is invalid")
            String storedFileId
    ) {
    }

    public record CreateShareResponse(
            String shareId,
            Instant expiresAt,
            int maxViews,
            Instant createdAt
    ) {
    }

    public record ShareSummaryResponse(
            String id,
            Instant expiresAt,
            int maxViews,
            int viewCount,
            String storedFileId,
            Instant createdAt
    ) {
    }

    public record ConsumeShareResponse(
            String id,
            String encryptedData,
            String iv,
            Instant expiresAt,
            int remainingViews
    ) {
    }
}
