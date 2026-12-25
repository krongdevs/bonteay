package com.angkorvault.service;

import com.angkorvault.dto.FolderDtos.AddFolderMemberRequest;
import com.angkorvault.dto.FolderDtos.FolderMemberResponse;
import com.angkorvault.dto.FolderDtos.FolderResponse;
import com.angkorvault.dto.FolderDtos.SaveFolderRequest;
import com.angkorvault.entity.AuditAction;
import com.angkorvault.entity.SharedFolderMember;
import com.angkorvault.entity.VaultFolder;
import com.angkorvault.exception.BadRequestException;
import com.angkorvault.exception.ResourceNotFoundException;
import com.angkorvault.repository.SharedFolderMemberRepository;
import com.angkorvault.repository.VaultFolderRepository;
import com.angkorvault.repository.VaultItemRepository;
import com.angkorvault.repository.VaultProfileRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
public class FolderService {

    private final VaultFolderRepository folderRepository;
    private final SharedFolderMemberRepository memberRepository;
    private final VaultItemRepository vaultItemRepository;
    private final VaultProfileRepository profileRepository;
    private final VaultService vaultService;
    private final AuditService auditService;
    private final CryptoPayloadValidator validator;

    public FolderService(VaultFolderRepository folderRepository,
                         SharedFolderMemberRepository memberRepository,
                         VaultItemRepository vaultItemRepository,
                         VaultProfileRepository profileRepository,
                         VaultService vaultService,
                         AuditService auditService,
                         CryptoPayloadValidator validator) {
        this.folderRepository = folderRepository;
        this.memberRepository = memberRepository;
        this.vaultItemRepository = vaultItemRepository;
        this.profileRepository = profileRepository;
        this.vaultService = vaultService;
        this.auditService = auditService;
        this.validator = validator;
    }

    @Transactional(readOnly = true)
    public List<FolderResponse> listFolders(String oidcSub, String vault2faToken) {
        vaultService.assertGlobal2faIfEnabled(oidcSub, vault2faToken);
        return folderRepository.findByOidcSubOrderByCreatedAtAsc(oidcSub)
                .stream()
                .map(this::toResponse)
                .toList();
    }

    @Transactional
    public FolderResponse createFolder(String oidcSub, SaveFolderRequest req,
                                       String vault2faToken, HttpServletRequest httpRequest) {
        if (!profileRepository.existsById(oidcSub)) {
            throw new ResourceNotFoundException("Vault profile must be initialized before creating folders");
        }
        vaultService.assertGlobal2faIfEnabled(oidcSub, vault2faToken);
        validator.requireValidCiphertext(req.encryptedName(), "encryptedName");
        validator.requireValidIv(req.iv(), "iv");

        String parentId = normalizeOptionalId(req.parentId());
        if (parentId != null) {
            validator.requireValidUuid(parentId, "parentId");
            if (!folderRepository.existsByIdAndOidcSub(parentId, oidcSub)) {
                throw new ResourceNotFoundException("Parent folder not found");
            }
        }

        VaultFolder folder = folderRepository.save(new VaultFolder(
                oidcSub,
                parentId,
                req.encryptedName().trim(),
                req.iv().trim(),
                Boolean.TRUE.equals(req.isShared())
        ));
        auditService.record(oidcSub, AuditAction.CREATE_FOLDER, httpRequest);
        return toResponse(folder);
    }

    @Transactional
    public FolderResponse updateFolder(String oidcSub, String folderId, SaveFolderRequest req,
                                       String vault2faToken, HttpServletRequest httpRequest) {
        validator.requireValidUuid(folderId, "id");
        vaultService.assertGlobal2faIfEnabled(oidcSub, vault2faToken);
        validator.requireValidCiphertext(req.encryptedName(), "encryptedName");
        validator.requireValidIv(req.iv(), "iv");

        VaultFolder folder = folderRepository.findByIdAndOidcSub(folderId.trim(), oidcSub)
                .orElseThrow(() -> new ResourceNotFoundException("Folder not found"));

        String nextParentId = normalizeOptionalId(req.parentId());
        if (nextParentId != null) {
            validator.requireValidUuid(nextParentId, "parentId");
            if (nextParentId.equals(folder.getId())) {
                throw new BadRequestException("A folder cannot be its own parent");
            }
            if (!folderRepository.existsByIdAndOidcSub(nextParentId, oidcSub)) {
                throw new ResourceNotFoundException("Parent folder not found");
            }
            // Prevent circular nesting
            Set<String> descendants = collectDescendants(oidcSub, folder.getId());
            if (descendants.contains(nextParentId)) {
                throw new BadRequestException("Cannot move a folder inside one of its own subfolders");
            }
        }

        folder.setParentId(nextParentId);
        folder.setEncryptedName(req.encryptedName().trim());
        folder.setIv(req.iv().trim());
        if (req.isShared() != null) {
            folder.setShared(req.isShared());
        }

        VaultFolder saved = folderRepository.save(folder);
        auditService.record(oidcSub, AuditAction.UPDATE_FOLDER, httpRequest);
        return toResponse(saved);
    }

    @Transactional
    public void deleteFolder(String oidcSub, String folderId,
                             String vault2faToken, HttpServletRequest httpRequest) {
        validator.requireValidUuid(folderId, "id");
        vaultService.assertGlobal2faIfEnabled(oidcSub, vault2faToken);

        VaultFolder folder = folderRepository.findByIdAndOidcSub(folderId.trim(), oidcSub)
                .orElseThrow(() -> new ResourceNotFoundException("Folder not found"));

        // Collect folder + all nested subfolders so vault items are safely moved to Root (never deleted!)
        Set<String> toRemove = collectDescendants(oidcSub, folder.getId());
        toRemove.add(folder.getId());
        vaultItemRepository.clearFolderIds(oidcSub, toRemove);

        folderRepository.delete(folder);
        auditService.record(oidcSub, AuditAction.DELETE_FOLDER, httpRequest);
    }

    @Transactional
    public FolderResponse addMember(String oidcSub, String folderId, AddFolderMemberRequest req,
                                    String vault2faToken, HttpServletRequest httpRequest) {
        validator.requireValidUuid(folderId, "id");
        vaultService.assertGlobal2faIfEnabled(oidcSub, vault2faToken);

        VaultFolder folder = folderRepository.findByIdAndOidcSub(folderId.trim(), oidcSub)
                .orElseThrow(() -> new ResourceNotFoundException("Folder not found"));

        String email = req.email().trim().toLowerCase();
        String permission = (req.permission() == null || req.permission().isBlank())
                ? "READ"
                : req.permission().trim().toUpperCase();

        SharedFolderMember existing = memberRepository
                .findByFolderIdAndMemberEmailIgnoreCase(folder.getId(), email)
                .orElse(null);

        if (existing != null) {
            existing.setPermission(permission);
            memberRepository.save(existing);
        } else {
            memberRepository.save(new SharedFolderMember(folder.getId(), email, permission));
        }

        if (!folder.isShared()) {
            folder.setShared(true);
            folderRepository.save(folder);
        }

        auditService.record(oidcSub, AuditAction.SHARE_FOLDER, httpRequest);
        return toResponse(folder);
    }

    @Transactional
    public FolderResponse removeMember(String oidcSub, String folderId, String memberId,
                                       String vault2faToken, HttpServletRequest httpRequest) {
        validator.requireValidUuid(folderId, "id");
        validator.requireValidUuid(memberId, "memberId");
        vaultService.assertGlobal2faIfEnabled(oidcSub, vault2faToken);

        VaultFolder folder = folderRepository.findByIdAndOidcSub(folderId.trim(), oidcSub)
                .orElseThrow(() -> new ResourceNotFoundException("Folder not found"));

        SharedFolderMember member = memberRepository.findByIdAndFolderId(memberId.trim(), folder.getId())
                .orElseThrow(() -> new ResourceNotFoundException("Folder member not found"));
        memberRepository.delete(member);

        auditService.record(oidcSub, AuditAction.SHARE_FOLDER, httpRequest);
        return toResponse(folder);
    }

    private Set<String> collectDescendants(String oidcSub, String rootId) {
        List<VaultFolder> all = folderRepository.findByOidcSubOrderByCreatedAtAsc(oidcSub);
        Map<String, List<String>> childrenByParent = new HashMap<>();
        for (VaultFolder f : all) {
            if (f.getParentId() != null) {
                childrenByParent.computeIfAbsent(f.getParentId(), k -> new java.util.ArrayList<>()).add(f.getId());
            }
        }
        Set<String> result = new HashSet<>();
        java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
        queue.add(rootId);
        while (!queue.isEmpty()) {
            String current = queue.poll();
            for (String child : childrenByParent.getOrDefault(current, List.of())) {
                if (result.add(child)) {
                    queue.add(child);
                }
            }
        }
        return result;
    }

    private String normalizeOptionalId(String raw) {
        return (raw == null || raw.isBlank()) ? null : raw.trim();
    }

    private FolderResponse toResponse(VaultFolder folder) {
        List<FolderMemberResponse> members = memberRepository.findByFolderIdOrderByCreatedAtAsc(folder.getId())
                .stream()
                .map(m -> new FolderMemberResponse(m.getId(), m.getMemberEmail(), m.getPermission(), m.getCreatedAt()))
                .toList();
        return new FolderResponse(
                folder.getId(),
                folder.getParentId(),
                folder.getEncryptedName(),
                folder.getIv(),
                folder.isShared(),
                members,
                folder.getCreatedAt(),
                folder.getUpdatedAt()
        );
    }
}
