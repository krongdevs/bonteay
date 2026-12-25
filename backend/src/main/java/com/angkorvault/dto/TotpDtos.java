package com.angkorvault.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;

public final class TotpDtos {

    private TotpDtos() {
    }

    public record TotpStatusResponse(
            boolean enabled,
            int recoveryCodesRemaining,
            boolean lockedOut,
            long lockoutSecondsRemaining
    ) {
    }

    public record TotpSetupResponse(
            String secret,
            String otpauthUri,
            String issuer,
            String account
    ) {
    }

    public record TotpCodeRequest(
            @NotBlank(message = "code is required")
            @Size(min = 6, max = 32, message = "code length is invalid")
            String code
    ) {
    }

    public record TotpEnableResponse(
            boolean enabled,
            List<String> recoveryCodes,
            String vault2faToken,
            Instant expiresAt
    ) {
    }

    public record TotpVerifyResponse(
            boolean verified,
            boolean usedRecoveryCode,
            int recoveryCodesRemaining,
            String vault2faToken,
            Instant expiresAt
    ) {
    }

    public record ItemRestrictionRequest(
            boolean restricted,
            @Size(max = 32, message = "code length is invalid")
            String code
    ) {
    }

    public record ItemTotpSetupRequest(
            @Size(max = 64, message = "label must be 64 characters or fewer")
            String label
    ) {
    }

    public record ItemTotpEnableResponse(
            String itemId,
            boolean isRestricted,
            boolean itemTotpEnabled,
            String itemTotpLabel,
            String itemToken,
            Instant expiresAt
    ) {
    }

    public record ItemTotpVerifyResponse(
            String itemId,
            boolean verified,
            String itemToken,
            Instant expiresAt
    ) {
    }

    public record ItemRestrictionResponse(
            String itemId,
            boolean isRestricted,
            boolean itemTotpEnabled,
            String itemTotpLabel
    ) {
    }
}
