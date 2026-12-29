package com.bonteay.service;

import com.bonteay.dto.VaultDtos.BatchImportRequest;
import com.bonteay.dto.VaultDtos.BatchImportResponse;
import com.bonteay.dto.VaultDtos.SaveVaultItemRequest;
import com.bonteay.dto.VaultDtos.VaultItemResponse;
import com.bonteay.entity.AuditAction;
import com.bonteay.entity.SharedFolderMember;
import com.bonteay.entity.VaultFolder;
import com.bonteay.entity.VaultItem;
import com.bonteay.entity.VaultProfile;
import com.bonteay.exception.ForbiddenException;
import com.bonteay.exception.ResourceNotFoundException;
import com.bonteay.repository.SharedFolderMemberRepository;
import com.bonteay.repository.VaultFolderRepository;
import com.bonteay.repository.VaultItemRepository;
import com.bonteay.repository.VaultProfileRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
public class VaultService {

    private final VaultItemRepository vaultItemRepository;
    private final VaultFolderRepository folderRepository;
    private final SharedFolderMemberRepository memberRepository;
    private final VaultProfileRepository profileRepository;
    private final AuditService auditService;
    private final CryptoPayloadValidator validator;
    private final TotpService totpService;

    public VaultService(VaultItemRepository vaultItemRepository,
                        VaultFolderRepository folderRepository,
                        SharedFolderMemberRepository memberRepository,
                        VaultProfileRepository profileRepository,
                        AuditService auditService,
                        CryptoPayloadValidator validator,
                        TotpService totpService) {
        this.vaultItemRepository = vaultItemRepository;
        this.folderRepository = folderRepository;
        this.memberRepository = memberRepository;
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

        String userEmail = profileRepository.findById(oidcSub)
                .map(VaultProfile::getEmail)
                .orElse(null);

        Map<String, String> folderRoles = new HashMap<>();
        for (VaultFolder owned : folderRepository.findByOidcSubOrderByCreatedAtAsc(oidcSub)) {
            folderRoles.put(owned.getId(), "OWNER");
        }

        Set<String> sharedFolderIds = new HashSet<>();
        List<SharedFolderMember> memberships = userEmail != null
                ? memberRepository.findByMemberOidcSubOrMemberEmailIgnoreCase(oidcSub, userEmail)
                : memberRepository.findByMemberOidcSubOrMemberEmailIgnoreCase(oidcSub, "__no_email__");

        for (SharedFolderMember m : memberships) {
            if (m.getMemberOidcSub() != null && !m.getMemberOidcSub().equals(oidcSub)) {
                continue;
            }
            if (!folderRoles.containsKey(m.getFolderId())) {
                folderRoles.put(m.getFolderId(), normalizeRole(m.getPermission()));
                sharedFolderIds.add(m.getFolderId());
            }
        }

        Map<String, VaultItem> merged = new LinkedHashMap<>();
        for (VaultItem ownItem : vaultItemRepository.findByOidcSubOrderByUpdatedAtDesc(oidcSub)) {
            if (ownItem.getFolderId() != null && !folderRoles.containsKey(ownItem.getFolderId())) {
                // Skip items belonging to a shared folder the user is no longer a member of
                continue;
            }
            merged.put(ownItem.getId(), ownItem);
        }

        // Also include items inside folders owned by me (e.g. created by EDIT/MANAGE collaborators)
        // or shared with me via membership.
        Set<String> allAccessibleFolders = new HashSet<>(sharedFolderIds);
        for (Map.Entry<String, String> e : folderRoles.entrySet()) {
            if ("OWNER".equals(e.getValue())) {
                allAccessibleFolders.add(e.getKey());
            }
        }
        if (!allAccessibleFolders.isEmpty()) {
            for (VaultItem sharedItem : vaultItemRepository.findByFolderIdInOrderByUpdatedAtDesc(allAccessibleFolders)) {
                merged.putIfAbsent(sharedItem.getId(), sharedItem);
            }
        }

        Set<String> creatorSubs = new HashSet<>();
        for (VaultItem item : merged.values()) {
            creatorSubs.add(item.getOidcSub());
        }
        Map<String, String> emailBySub = new HashMap<>();
        if (!creatorSubs.isEmpty()) {
            for (VaultProfile p : profileRepository.findAllById(creatorSubs)) {
                emailBySub.put(p.getOidcSub(), p.getEmail());
            }
        }

        return merged.values().stream()
                .sorted(Comparator.comparing(VaultItem::getUpdatedAt).reversed())
                .map(item -> {
                    String role = resolveEffectiveItemRole(oidcSub, item, folderRoles);
                    String ownerEmail = item.getOidcSub().equals(oidcSub)
                            ? null
                            : emailBySub.getOrDefault(item.getOidcSub(), null);
                    return toResponse(item, role, ownerEmail);
                })
                .toList();
    }

    @Transactional
    public VaultItemResponse createItem(String oidcSub, SaveVaultItemRequest req,
                                        String vault2faToken, HttpServletRequest httpRequest) {
        ensureProfileExists(oidcSub);
        assertGlobal2faIfEnabled(oidcSub, vault2faToken);
        validatePayload(req);

        String folderId = resolveAndValidateWritableFolder(oidcSub, req.folderId());
        String role = folderId == null ? "OWNER" : resolveFolderRole(oidcSub, folderId);

        VaultItem item = new VaultItem(
                oidcSub,
                req.encryptedData().trim(),
                req.iv().trim(),
                req.category().trim()
        );
        item.setFolderId(folderId);
        // Only item owners in personal or owned folders should lock items behind personal restriction/2FA
        if (Boolean.TRUE.equals(req.isRestricted()) && "OWNER".equals(role)) {
            item.setRestricted(true);
        }
        VaultItem saved = vaultItemRepository.save(item);
        auditService.record(oidcSub, AuditAction.CREATE_ITEM, httpRequest);
        return toResponse(saved, role, null);
    }

    @Transactional
    public BatchImportResponse batchImport(String oidcSub, BatchImportRequest req,
                                           String vault2faToken, HttpServletRequest httpRequest) {
        ensureProfileExists(oidcSub);
        assertGlobal2faIfEnabled(oidcSub, vault2faToken);

        List<VaultItemResponse> saved = req.items().stream().map(itemReq -> {
            validatePayload(itemReq);
            String folderId = resolveAndValidateWritableFolder(oidcSub, itemReq.folderId());
            String role = folderId == null ? "OWNER" : resolveFolderRole(oidcSub, folderId);
            VaultItem item = new VaultItem(
                    oidcSub,
                    itemReq.encryptedData().trim(),
                    itemReq.iv().trim(),
                    itemReq.category().trim()
            );
            item.setFolderId(folderId);
            if (Boolean.TRUE.equals(itemReq.isRestricted()) && "OWNER".equals(role)) {
                item.setRestricted(true);
            }
            return toResponse(vaultItemRepository.save(item), role, null);
        }).toList();

        auditService.record(oidcSub, AuditAction.IMPORT_ITEMS, httpRequest);
        return new BatchImportResponse(saved.size(), saved);
    }

    @Transactional
    public VaultItemResponse updateItem(String oidcSub, String itemId, SaveVaultItemRequest req,
                                        String vault2faToken, HttpServletRequest httpRequest) {
        validator.requireValidUuid(itemId, "id");
        assertGlobal2faIfEnabled(oidcSub, vault2faToken);
        validatePayload(req);

        VaultItem item = vaultItemRepository.findById(itemId.trim())
                .orElseThrow(() -> new ResourceNotFoundException("Vault item not found"));

        String currentRole = resolveSingleItemRole(oidcSub, item);
        if (currentRole == null) {
            throw new ResourceNotFoundException("Vault item not found");
        }
        if ("READ".equals(currentRole)) {
            throw new ForbiddenException("You only have read-only access to this shared folder item");
        }

        String nextFolderId = item.getFolderId();
        if (req.folderId() != null) {
            String candidate = resolveAndValidateWritableFolder(oidcSub, req.folderId());
            // Collaborators who do not own the item or folder cannot extract it outside the shared folder
            if (!"OWNER".equals(currentRole) && !java.util.Objects.equals(candidate, item.getFolderId())) {
                throw new ForbiddenException("Only the folder owner can move items out of a shared folder");
            }
            nextFolderId = candidate;
        }

        item.setEncryptedData(req.encryptedData().trim());
        item.setIv(req.iv().trim());
        item.setCategory(req.category().trim());
        item.setFolderId(nextFolderId);
        if (req.isRestricted() != null && !item.isItemTotpEnabled() && item.getOidcSub().equals(oidcSub)) {
            item.setRestricted(req.isRestricted());
        }

        VaultItem saved = vaultItemRepository.save(item);
        auditService.record(oidcSub, AuditAction.UPDATE_ITEM, httpRequest);
        String ownerEmail = saved.getOidcSub().equals(oidcSub)
                ? null
                : profileRepository.findById(saved.getOidcSub()).map(VaultProfile::getEmail).orElse(null);
        String updatedRole = nextFolderId == null ? "OWNER" : resolveFolderRole(oidcSub, nextFolderId);
        return toResponse(saved, updatedRole != null ? updatedRole : currentRole, ownerEmail);
    }

    @Transactional
    public void deleteItem(String oidcSub, String itemId, String vault2faToken, HttpServletRequest httpRequest) {
        validator.requireValidUuid(itemId, "id");
        assertGlobal2faIfEnabled(oidcSub, vault2faToken);

        VaultItem item = vaultItemRepository.findById(itemId.trim())
                .orElseThrow(() -> new ResourceNotFoundException("Vault item not found"));

        String role = resolveSingleItemRole(oidcSub, item);
        if (role == null) {
            throw new ResourceNotFoundException("Vault item not found");
        }
        if ("READ".equals(role)) {
            throw new ForbiddenException("You only have read-only access to this shared folder item");
        }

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

    private String resolveAndValidateWritableFolder(String oidcSub, String rawFolderId) {
        if (rawFolderId == null || rawFolderId.isBlank()) {
            return null;
        }
        String clean = rawFolderId.trim();
        validator.requireValidUuid(clean, "folderId");
        String role = resolveFolderRole(oidcSub, clean);
        if (role == null) {
            throw new ResourceNotFoundException("Folder not found");
        }
        if ("READ".equals(role)) {
            throw new ForbiddenException("You only have read-only access to this shared folder");
        }
        return clean;
    }

    private String resolveFolderRole(String oidcSub, String folderId) {
        VaultFolder folder = folderRepository.findById(folderId).orElse(null);
        if (folder == null) {
            return null;
        }
        if (folder.getOidcSub().equals(oidcSub)) {
            return "OWNER";
        }
        String userEmail = profileRepository.findById(oidcSub)
                .map(VaultProfile::getEmail)
                .orElse(null);
        if (userEmail == null) {
            return null;
        }
        SharedFolderMember m = memberRepository
                .findByFolderIdAndMemberEmailIgnoreCase(folderId, userEmail)
                .orElse(null);
        if (m == null || (m.getMemberOidcSub() != null && !m.getMemberOidcSub().equals(oidcSub))) {
            return null;
        }
        return normalizeRole(m.getPermission());
    }

    private String resolveSingleItemRole(String oidcSub, VaultItem item) {
        if (item.getFolderId() != null) {
            String folderRole = resolveFolderRole(oidcSub, item.getFolderId());
            if (folderRole != null) {
                return folderRole;
            }
            // If the folder still exists, user lost access to it (removed member)
            if (folderRepository.existsById(item.getFolderId())) {
                return null;
            }
        }
        if (item.getOidcSub().equals(oidcSub)) {
            return "OWNER";
        }
        return null;
    }

    private String resolveEffectiveItemRole(String oidcSub, VaultItem item, Map<String, String> folderRoles) {
        if (item.getFolderId() != null) {
            String folderRole = folderRoles.get(item.getFolderId());
            if (folderRole != null) {
                return folderRole;
            }
        }
        return item.getOidcSub().equals(oidcSub) ? "OWNER" : "READ";
    }

    private String normalizeRole(String raw) {
        if (raw == null || raw.isBlank()) {
            return "READ";
        }
        return switch (raw.trim().toUpperCase()) {
            case "EDIT" -> "EDIT";
            case "MANAGE" -> "MANAGE";
            default -> "READ";
        };
    }

    private VaultItemResponse toResponse(VaultItem item, String accessRole, String ownerEmail) {
        return new VaultItemResponse(
                item.getId(),
                item.getEncryptedData(),
                item.getIv(),
                item.getCategory(),
                item.getFolderId(),
                accessRole,
                ownerEmail,
                item.isRestricted(),
                item.isItemTotpEnabled(),
                item.getItemTotpLabel(),
                item.getCreatedAt(),
                item.getUpdatedAt()
        );
    }
}
