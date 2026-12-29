package com.bonteay.dto;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;

public final class VaultDtos {

    private VaultDtos() {
    }

    public record SaveVaultItemRequest(
            @NotBlank(message = "encryptedData is required")
            @Size(max = 3_145_728, message = "encryptedData exceeds maximum allowed size (3 MB)")
            String encryptedData,

            @NotBlank(message = "iv is required")
            @Size(min = 12, max = 64, message = "iv length is invalid")
            String iv,

            @NotBlank(message = "category is required")
            @Pattern(
                    regexp = "^(login|card|note|contact|address|bank_account|file|photo|drivers_license|birth_certificate|database|server|health_insurance|membership|passport|identity_card|software_license|ssh_key|property_file|wifi)$",
                    message = "category must be a supported record type"
            )
            String category,

            Boolean isRestricted,

            @Size(max = 36, message = "folderId length is invalid")
            String folderId
    ) {
    }

    public record BatchImportRequest(
            @NotEmpty(message = "items must not be empty")
            @Size(max = 500, message = "Cannot import more than 500 items per batch")
            List<@Valid SaveVaultItemRequest> items
    ) {
    }

    public record VaultItemResponse(
            String id,
            String encryptedData,
            String iv,
            String category,
            String folderId,
            String accessRole,
            String ownerEmail,
            boolean isRestricted,
            boolean itemTotpEnabled,
            String itemTotpLabel,
            Instant createdAt,
            Instant updatedAt
    ) {
    }

    public record BatchImportResponse(
            int importedCount,
            List<VaultItemResponse> items
    ) {
    }
}
