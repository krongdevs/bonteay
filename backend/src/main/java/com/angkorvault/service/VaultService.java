package com.angkorvault.service;

import com.angkorvault.dto.VaultDtos.SaveVaultItemRequest;
import com.angkorvault.dto.VaultDtos.VaultItemResponse;
import com.angkorvault.entity.AuditAction;
import com.angkorvault.entity.VaultItem;
import com.angkorvault.exception.ResourceNotFoundException;
import com.angkorvault.repository.VaultItemRepository;
import com.angkorvault.repository.VaultProfileRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class VaultService {

    private final VaultItemRepository vaultItemRepository;
    private final VaultProfileRepository profileRepository;
    private final AuditService auditService;
    private final CryptoPayloadValidator validator;

    public VaultService(VaultItemRepository vaultItemRepository,
                        VaultProfileRepository profileRepository,
                        AuditService auditService,
                        CryptoPayloadValidator validator) {
        this.vaultItemRepository = vaultItemRepository;
        this.profileRepository = profileRepository;
        this.auditService = auditService;
        this.validator = validator;
    }

    @Transactional(readOnly = true)
    public List<VaultItemResponse> listItems(String oidcSub) {
        return vaultItemRepository.findByOidcSubOrderByUpdatedAtDesc(oidcSub)
                .stream()
                .map(this::toResponse)
                .toList();
    }

    @Transactional
    public VaultItemResponse createItem(String oidcSub, SaveVaultItemRequest req, HttpServletRequest httpRequest) {
        ensureProfileExists(oidcSub);
        validatePayload(req);

        VaultItem item = vaultItemRepository.save(new VaultItem(
                oidcSub,
                req.encryptedData().trim(),
                req.iv().trim(),
                req.category().trim()
        ));
        auditService.record(oidcSub, AuditAction.CREATE_ITEM, httpRequest);
        return toResponse(item);
    }

    @Transactional
    public VaultItemResponse updateItem(String oidcSub, String itemId, SaveVaultItemRequest req,
                                        HttpServletRequest httpRequest) {
        validator.requireValidUuid(itemId, "id");
        validatePayload(req);
        VaultItem item = vaultItemRepository.findByIdAndOidcSub(itemId.trim(), oidcSub)
                .orElseThrow(() -> new ResourceNotFoundException("Vault item not found"));

        item.setEncryptedData(req.encryptedData().trim());
        item.setIv(req.iv().trim());
        item.setCategory(req.category().trim());

        VaultItem saved = vaultItemRepository.save(item);
        auditService.record(oidcSub, AuditAction.UPDATE_ITEM, httpRequest);
        return toResponse(saved);
    }

    @Transactional
    public void deleteItem(String oidcSub, String itemId, HttpServletRequest httpRequest) {
        validator.requireValidUuid(itemId, "id");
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

    private VaultItemResponse toResponse(VaultItem item) {
        return new VaultItemResponse(
                item.getId(),
                item.getEncryptedData(),
                item.getIv(),
                item.getCategory(),
                item.getCreatedAt(),
                item.getUpdatedAt()
        );
    }
}
