package com.angkorvault.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;

public final class FolderDtos {

    private FolderDtos() {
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

            Boolean isShared
    ) {
    }

    public record AddFolderMemberRequest(
            @NotBlank(message = "email is required")
            @Email(message = "email must be valid")
            @Size(max = 320, message = "email is too long")
            String email,

            @Pattern(regexp = "^(READ|EDIT|MANAGE)$", message = "permission must be READ, EDIT, or MANAGE")
            String permission
    ) {
    }

    public record FolderMemberResponse(
            String id,
            String email,
            String permission,
            Instant createdAt
    ) {
    }

    public record FolderResponse(
            String id,
            String parentId,
            String encryptedName,
            String iv,
            boolean isShared,
            List<FolderMemberResponse> members,
            Instant createdAt,
            Instant updatedAt
    ) {
    }
}
