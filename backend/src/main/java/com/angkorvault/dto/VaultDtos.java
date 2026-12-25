package com.angkorvault.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;

public final class VaultDtos {

    private VaultDtos() {
    }

    public record SaveVaultItemRequest(
            @NotBlank(message = "encryptedData is required")
            @Size(max = 131_072, message = "encryptedData exceeds maximum allowed size")
            String encryptedData,

            @NotBlank(message = "iv is required")
            @Size(min = 12, max = 64, message = "iv length is invalid")
            String iv,

            @NotBlank(message = "category is required")
            @Pattern(regexp = "^(login|card|note)$", message = "category must be login, card, or note")
            String category,

            Boolean isRestricted
    ) {
    }

    public record VaultItemResponse(
            String id,
            String encryptedData,
            String iv,
            String category,
            boolean isRestricted,
            boolean itemTotpEnabled,
            String itemTotpLabel,
            Instant createdAt,
            Instant updatedAt
    ) {
    }
}
