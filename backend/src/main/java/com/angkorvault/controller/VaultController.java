package com.angkorvault.controller;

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
    public List<VaultItemResponse> listItems(@AuthenticationPrincipal Jwt jwt) {
        return vaultService.listItems(jwt.getSubject());
    }

    @PostMapping
    public ResponseEntity<VaultItemResponse> createItem(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody SaveVaultItemRequest request,
            HttpServletRequest httpRequest
    ) {
        VaultItemResponse created = vaultService.createItem(jwt.getSubject(), request, httpRequest);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PutMapping("/{id}")
    public VaultItemResponse updateItem(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            @Valid @RequestBody SaveVaultItemRequest request,
            HttpServletRequest httpRequest
    ) {
        return vaultService.updateItem(jwt.getSubject(), id, request, httpRequest);
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteItem(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            HttpServletRequest httpRequest
    ) {
        vaultService.deleteItem(jwt.getSubject(), id, httpRequest);
        return ResponseEntity.noContent().build();
    }
}
