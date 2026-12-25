package com.angkorvault.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;

public final class ProfileDtos {

    private ProfileDtos() {
    }

    public record InitProfileRequest(
            @NotBlank(message = "kdfSalt is required")
            @Size(min = 16, max = 255, message = "kdfSalt length is invalid")
            String kdfSalt,

            @Min(value = 600_000, message = "kdfIterations must be at least 600000")
            @Max(value = 5_000_000, message = "kdfIterations exceeds safe upper bound")
            int kdfIterations,

            @Size(max = 2048, message = "kdfVerifier is too large")
            String kdfVerifier,

            @Size(max = 64, message = "kdfVerifierIv is too large")
            String kdfVerifierIv
    ) {
    }

    public record ProfileResponse(
            String oidcSub,
            String email,
            String kdfSalt,
            int kdfIterations,
            String kdfVerifier,
            String kdfVerifierIv,
            List<String> roles,
            boolean totpEnabled,
            int recoveryCodesRemaining,
            Instant createdAt,
            Instant updatedAt
    ) {
    }
}
