package com.bonteay.controller;

import com.bonteay.dto.FolderDtos.AddFolderMemberRequest;
import com.bonteay.dto.FolderDtos.FolderResponse;
import com.bonteay.dto.FolderDtos.RecipientKeyResponse;
import com.bonteay.dto.FolderDtos.SaveFolderRequest;
import com.bonteay.service.FolderService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/folders")
public class FolderController {

    private final FolderService folderService;

    public FolderController(FolderService folderService) {
        this.folderService = folderService;
    }

    @GetMapping
    public List<FolderResponse> listFolders(
            @AuthenticationPrincipal Jwt jwt,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken
    ) {
        return folderService.listFolders(jwt.getSubject(), vault2faToken);
    }

    @GetMapping("/recipient-key")
    public RecipientKeyResponse lookupRecipientKey(
            @AuthenticationPrincipal Jwt jwt,
            @RequestParam("email") String email,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken
    ) {
        return folderService.lookupRecipientKey(jwt.getSubject(), email, vault2faToken);
    }

    @PostMapping
    public ResponseEntity<FolderResponse> createFolder(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody SaveFolderRequest request,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        FolderResponse created = folderService.createFolder(jwt.getSubject(), request, vault2faToken, httpRequest);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PutMapping("/{id}")
    public FolderResponse updateFolder(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            @Valid @RequestBody SaveFolderRequest request,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        return folderService.updateFolder(jwt.getSubject(), id, request, vault2faToken, httpRequest);
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteFolder(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        folderService.deleteFolder(jwt.getSubject(), id, vault2faToken, httpRequest);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/{id}/members")
    public FolderResponse addMember(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            @Valid @RequestBody AddFolderMemberRequest request,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        return folderService.addMember(jwt.getSubject(), id, request, vault2faToken, httpRequest);
    }

    @DeleteMapping("/{id}/members/{memberId}")
    public FolderResponse removeMember(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            @PathVariable String memberId,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        return folderService.removeMember(jwt.getSubject(), id, memberId, vault2faToken, httpRequest);
    }
}
