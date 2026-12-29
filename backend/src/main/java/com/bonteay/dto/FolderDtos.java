package com.bonteay.dto;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;

public final class FolderDtos {

    private FolderDtos() {
    }

    public record InitialMemberRequest(
            @NotBlank(message = "email is required")
            @Email(message = "email must be valid")
            @Size(max = 320, message = "email is too long")
            String email,

            @Pattern(regexp = "^(READ|EDIT|MANAGE)$", message = "permission must be READ, EDIT, or MANAGE")
            String permission,

            @Size(max = 2048, message = "wrappedFolderKey exceeds maximum allowed size")
            String wrappedFolderKey
    ) {
    }

    public record SaveFolderRequest(
            @NotBlank(message = "encryptedName is required")
            @Size(max = 4096, message = "encryptedName exceeds maximum allowed size")
            String encryptedName,

            @NotBlank(message = "iv is required")
            @Size(min = 12, max = 64, message = "iv length is invalid")
            String iv,

            @Size(max = 36, message = "parentId length is invalid")
            String parentId,

            Boolean isShared,

            @Size(max = 2048, message = "ownerWrappedKey exceeds maximum allowed size")
            String ownerWrappedKey,

            @Valid
            InitialMemberRequest initialMember
    ) {
    }

    public record AddFolderMemberRequest(
            @NotBlank(message = "email is required")
            @Email(message = "email must be valid")
            @Size(max = 320, message = "email is too long")
            String email,

            @Pattern(regexp = "^(READ|EDIT|MANAGE)$", message = "permission must be READ, EDIT, or MANAGE")
            String permission,

            @Size(max = 2048, message = "wrappedFolderKey exceeds maximum allowed size")
            String wrappedFolderKey
    ) {
    }

    public record RecipientKeyResponse(
            String email,
            boolean hasVault,
            String publicKeySpki
    ) {
    }

    public record FolderMemberResponse(
            String id,
            String email,
            String permission,
            boolean hasKey,
            Instant createdAt
    ) {
    }

    public record FolderResponse(
            String id,
            String parentId,
            String encryptedName,
            String iv,
            boolean isShared,
            String accessRole,
            String ownerEmail,
            String wrappedFolderKey,
            List<FolderMemberResponse> members,
            Instant createdAt,
            Instant updatedAt
    ) {
    }
}
