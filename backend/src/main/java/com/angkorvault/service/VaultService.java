package com.angkorvault.service;

import com.angkorvault.dto.VaultDtos.BatchImportRequest;
import com.angkorvault.dto.VaultDtos.BatchImportResponse;
import com.angkorvault.dto.VaultDtos.SaveVaultItemRequest;
import com.angkorvault.dto.VaultDtos.VaultItemResponse;
import com.angkorvault.entity.AuditAction;
import com.angkorvault.entity.VaultItem;
import com.angkorvault.entity.VaultProfile;
import com.angkorvault.exception.ResourceNotFoundException;
import com.angkorvault.repository.VaultFolderRepository;
import com.angkorvault.repository.VaultItemRepository;
import com.angkorvault.repository.VaultProfileRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class VaultService {

    private final VaultItemRepository vaultItemRepository;
    private final VaultFolderRepository folderRepository;
    private final VaultProfileRepository profileRepository;
    private final AuditService auditService;
    private final CryptoPayloadValidator validator;
    private final TotpService totpService;

    public VaultService(VaultItemRepository vaultItemRepository,
                        VaultFolderRepository folderRepository,
                        VaultProfileRepository profileRepository,
                        AuditService auditService,
                        CryptoPayloadValidator validator,
                        TotpService totpService) {
        this.vaultItemRepository = vaultItemRepository;
        this.folderRepository = folderRepository;
        this.profileRepository = profileRepository;
        this.auditService = auditService;
        this.validator = validator;
        this.totpService = totpService;
    }

    public void assertGlobal2faIfEnabled(String oidcSub, String vault2faToken) {
        VaultProfile profile = profileRepository.findById(oidcSub).orElse(null);
        if (profile != null && profile.isTotpEnabled()) {
            totpService.assertValidGlobalToken(vault2faToken, oidcSub);
        }
    }

    @Transactional(readOnly = true)
    public List<VaultItemResponse> listItems(String oidcSub, String vault2faToken) {
        assertGlobal2faIfEnabled(oidcSub, vault2faToken);
        return vaultItemRepository.findByOidcSubOrderByUpdatedAtDesc(oidcSub)
                .stream()
                .map(this::toResponse)
                .toList();
    }

    @Transactional
    public VaultItemResponse createItem(String oidcSub, SaveVaultItemRequest req,
                                        String vault2faToken, HttpServletRequest httpRequest) {
        ensureProfileExists(oidcSub);
        assertGlobal2faIfEnabled(oidcSub, vault2faToken);
        validatePayload(req);

        String folderId = resolveAndValidateFolder(oidcSub, req.folderId());
        VaultItem item = new VaultItem(
                oidcSub,
                req.encryptedData().trim(),
                req.iv().trim(),
                req.category().trim()
        );
        item.setFolderId(folderId);
        if (Boolean.TRUE.equals(req.isRestricted())) {
            item.setRestricted(true);
        }
        VaultItem saved = vaultItemRepository.save(item);
        auditService.record(oidcSub, AuditAction.CREATE_ITEM, httpRequest);
        return toResponse(saved);
    }

    @Transactional
    public BatchImportResponse batchImport(String oidcSub, BatchImportRequest req,
                                           String vault2faToken, HttpServletRequest httpRequest) {
        ensureProfileExists(oidcSub);
        assertGlobal2faIfEnabled(oidcSub, vault2faToken);

        List<VaultItem> toSave = req.items().stream().map(itemReq -> {
            validatePayload(itemReq);
            String folderId = resolveAndValidateFolder(oidcSub, itemReq.folderId());
            VaultItem item = new VaultItem(
                    oidcSub,
                    itemReq.encryptedData().trim(),
                    itemReq.iv().trim(),
                    itemReq.category().trim()
            );
            item.setFolderId(folderId);
            if (Boolean.TRUE.equals(itemReq.isRestricted())) {
                item.setRestricted(true);
            }
            return item;
        }).toList();

        List<VaultItemResponse> saved = vaultItemRepository.saveAll(toSave)
                .stream()
                .map(this::toResponse)
                .toList();
        auditService.record(oidcSub, AuditAction.IMPORT_ITEMS, httpRequest);
        return new BatchImportResponse(saved.size(), saved);
    }

    @Transactional
    public VaultItemResponse updateItem(String oidcSub, String itemId, SaveVaultItemRequest req,
                                        String vault2faToken, HttpServletRequest httpRequest) {
        validator.requireValidUuid(itemId, "id");
        assertGlobal2faIfEnabled(oidcSub, vault2faToken);
        validatePayload(req);
        VaultItem item = vaultItemRepository.findByIdAndOidcSub(itemId.trim(), oidcSub)
                .orElseThrow(() -> new ResourceNotFoundException("Vault item not found"));

        item.setEncryptedData(req.encryptedData().trim());
        item.setIv(req.iv().trim());
        item.setCategory(req.category().trim());
        if (req.folderId() != null) {
            item.setFolderId(resolveAndValidateFolder(oidcSub, req.folderId()));
        }
        if (req.isRestricted() != null && !item.isItemTotpEnabled()) {
            item.setRestricted(req.isRestricted());
        }

        VaultItem saved = vaultItemRepository.save(item);
        auditService.record(oidcSub, AuditAction.UPDATE_ITEM, httpRequest);
        return toResponse(saved);
    }

    @Transactional
    public void deleteItem(String oidcSub, String itemId, String vault2faToken, HttpServletRequest httpRequest) {
        validator.requireValidUuid(itemId, "id");
        assertGlobal2faIfEnabled(oidcSub, vault2faToken);
        VaultItem item = vaultItemRepository.findByIdAndOidcSub(itemId.trim(), oidcSub)
                .orElseThrow(() -> new ResourceNotFoundException("Vault item not found"));
        vaultItemRepository.delete(item);
        auditService.record(oidcSub, AuditAction.DELETE_ITEM, httpRequest);
    }

    private void ensureProfileExists(String oidcSub) {
        if (!profileRepository.existsById(oidcSub)) {
            throw new ResourceNotFoundException("Vault profile must be initialized before adding items");
        }
    }

    private void validatePayload(SaveVaultItemRequest req) {
        validator.requireValidCiphertext(req.encryptedData(), "encryptedData");
        validator.requireValidIv(req.iv(), "iv");
    }

    private String resolveAndValidateFolder(String oidcSub, String rawFolderId) {
        if (rawFolderId == null || rawFolderId.isBlank()) {
            return null;
        }
        String clean = rawFolderId.trim();
        validator.requireValidUuid(clean, "folderId");
        if (!folderRepository.existsByIdAndOidcSub(clean, oidcSub)) {
            throw new ResourceNotFoundException("Folder not found");
        }
        return clean;
    }

    private VaultItemResponse toResponse(VaultItem item) {
        return new VaultItemResponse(
                item.getId(),
                item.getEncryptedData(),
                item.getIv(),
                item.getCategory(),
                item.getFolderId(),
                item.isRestricted(),
                item.isItemTotpEnabled(),
                item.getItemTotpLabel(),
                item.getCreatedAt(),
                item.getUpdatedAt()
        );
    }
}
