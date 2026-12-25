package com.angkorvault.controller;

import com.angkorvault.dto.VaultDtos.BatchImportRequest;
import com.angkorvault.dto.VaultDtos.BatchImportResponse;
import com.angkorvault.dto.VaultDtos.SaveVaultItemRequest;
import com.angkorvault.dto.VaultDtos.VaultItemResponse;
import com.angkorvault.service.VaultService;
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
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/vault")
public class VaultController {

    private final VaultService vaultService;

    public VaultController(VaultService vaultService) {
        this.vaultService = vaultService;
    }

    @GetMapping
    public List<VaultItemResponse> listItems(
            @AuthenticationPrincipal Jwt jwt,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken
    ) {
        return vaultService.listItems(jwt.getSubject(), vault2faToken);
    }

    @PostMapping
    public ResponseEntity<VaultItemResponse> createItem(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody SaveVaultItemRequest request,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        VaultItemResponse created = vaultService.createItem(
                jwt.getSubject(), request, vault2faToken, httpRequest);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PostMapping("/batch")
    public ResponseEntity<BatchImportResponse> batchImport(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody BatchImportRequest request,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        BatchImportResponse imported = vaultService.batchImport(
                jwt.getSubject(), request, vault2faToken, httpRequest);
        return ResponseEntity.status(HttpStatus.CREATED).body(imported);
    }

    @PutMapping("/{id}")
    public VaultItemResponse updateItem(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            @Valid @RequestBody SaveVaultItemRequest request,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        return vaultService.updateItem(jwt.getSubject(), id, request, vault2faToken, httpRequest);
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteItem(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            @RequestHeader(value = "X-Vault-2FA-Token", required = false) String vault2faToken,
            HttpServletRequest httpRequest
    ) {
        vaultService.deleteItem(jwt.getSubject(), id, vault2faToken, httpRequest);
        return ResponseEntity.noContent().build();
    }
}
