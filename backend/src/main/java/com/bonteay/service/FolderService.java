package com.bonteay.service;

import com.bonteay.dto.FolderDtos.AddFolderMemberRequest;
import com.bonteay.dto.FolderDtos.FolderMemberResponse;
import com.bonteay.dto.FolderDtos.FolderResponse;
import com.bonteay.dto.FolderDtos.InitialMemberRequest;
import com.bonteay.dto.FolderDtos.RecipientKeyResponse;
import com.bonteay.dto.FolderDtos.SaveFolderRequest;
import com.bonteay.entity.AuditAction;
import com.bonteay.entity.SharedFolderMember;
import com.bonteay.entity.VaultFolder;
import com.bonteay.entity.VaultProfile;
import com.bonteay.exception.BadRequestException;
import com.bonteay.exception.ForbiddenException;
import com.bonteay.exception.ResourceNotFoundException;
import com.bonteay.repository.SharedFolderMemberRepository;
import com.bonteay.repository.VaultFolderRepository;
import com.bonteay.repository.VaultItemRepository;
import com.bonteay.repository.VaultProfileRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

@Service
public class FolderService {

    private static final Pattern SIMPLE_EMAIL_PATTERN =
            Pattern.compile("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$");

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
    public RecipientKeyResponse lookupRecipientKey(String oidcSub, String email, String vault2faToken) {
        vaultService.assertGlobal2faIfEnabled(oidcSub, vault2faToken);
        String cleanEmail = email == null ? "" : email.trim().toLowerCase();
        if (cleanEmail.isEmpty() || !SIMPLE_EMAIL_PATTERN.matcher(cleanEmail).matches()) {
            throw new BadRequestException("A valid recipient email address is required");
        }
        VaultProfile target = profileRepository.findByEmailIgnoreCase(cleanEmail).orElse(null);
        if (target == null) {
            return new RecipientKeyResponse(cleanEmail, false, null);
        }
        String pubKey = blankToNull(target.getPublicKeySpki());
        return new RecipientKeyResponse(target.getEmail(), true, pubKey);
    }

    @Transactional(readOnly = true)
    public List<FolderResponse> listFolders(String oidcSub, String vault2faToken) {
        vaultService.assertGlobal2faIfEnabled(oidcSub, vault2faToken);

        String userEmail = profileRepository.findById(oidcSub)
                .map(VaultProfile::getEmail)
                .orElse(null);

        Map<String, VaultFolder> foldersById = new LinkedHashMap<>();
        Map<String, String> roleByFolderId = new HashMap<>();
        Map<String, String> myWrappedKeyByFolderId = new HashMap<>();

        for (VaultFolder owned : folderRepository.findByOidcSubOrderByCreatedAtAsc(oidcSub)) {
            foldersById.put(owned.getId(), owned);
            roleByFolderId.put(owned.getId(), "OWNER");
            myWrappedKeyByFolderId.put(owned.getId(), owned.getOwnerWrappedKey());
        }

        List<SharedFolderMember> memberships = userEmail != null
                ? memberRepository.findByMemberOidcSubOrMemberEmailIgnoreCase(oidcSub, userEmail)
                : memberRepository.findByMemberOidcSubOrMemberEmailIgnoreCase(oidcSub, "__no_email__");

        Map<String, SharedFolderMember> validMemberships = new HashMap<>();
        for (SharedFolderMember m : memberships) {
            if (m.getMemberOidcSub() != null && !m.getMemberOidcSub().equals(oidcSub)) {
                continue;
            }
            if (!foldersById.containsKey(m.getFolderId())) {
                validMemberships.put(m.getFolderId(), m);
            }
        }

        if (!validMemberships.isEmpty()) {
            for (VaultFolder shared : folderRepository.findByIdInOrderByCreatedAtAsc(validMemberships.keySet())) {
                SharedFolderMember m = validMemberships.get(shared.getId());
                if (m != null) {
                    foldersById.put(shared.getId(), shared);
                    roleByFolderId.put(shared.getId(), normalizePermission(m.getPermission()));
                    myWrappedKeyByFolderId.put(shared.getId(), m.getWrappedFolderKey());
                }
            }
        }

        if (foldersById.isEmpty()) {
            return List.of();
        }

        // Batch-load owner emails and member lists to avoid N+1 queries
        Set<String> ownerSubs = new HashSet<>();
        for (VaultFolder f : foldersById.values()) {
            ownerSubs.add(f.getOidcSub());
        }
        Map<String, String> ownerEmailBySub = new HashMap<>();
        for (VaultProfile p : profileRepository.findAllById(ownerSubs)) {
            ownerEmailBySub.put(p.getOidcSub(), p.getEmail());
        }

        Map<String, List<SharedFolderMember>> membersByFolderId = new HashMap<>();
        for (SharedFolderMember m : memberRepository.findByFolderIdIn(foldersById.keySet())) {
            membersByFolderId.computeIfAbsent(m.getFolderId(), k -> new ArrayList<>()).add(m);
        }

        List<FolderResponse> responses = new ArrayList<>(foldersById.size());
        for (VaultFolder f : foldersById.values()) {
            String role = roleByFolderId.getOrDefault(f.getId(), "READ");
            String wrappedKey = myWrappedKeyByFolderId.get(f.getId());
            String ownerEmail = ownerEmailBySub.getOrDefault(f.getOidcSub(), null);
            List<SharedFolderMember> members = membersByFolderId.getOrDefault(f.getId(), List.of());
            responses.add(toResponse(f, role, ownerEmail, wrappedKey, members));
        }
        return responses;
    }

    @Transactional
    public FolderResponse createFolder(String oidcSub, SaveFolderRequest req,
                                       String vault2faToken, HttpServletRequest httpRequest) {
        VaultProfile ownerProfile = profileRepository.findById(oidcSub)
                .orElseThrow(() -> new ResourceNotFoundException("Vault profile must be initialized before creating folders"));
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

        boolean isShared = Boolean.TRUE.equals(req.isShared()) || req.initialMember() != null;
        String ownerWrappedKey = normalizeOptionalWrappedKey(req.ownerWrappedKey(), "ownerWrappedKey");

        VaultFolder folder = new VaultFolder(
                oidcSub,
                parentId,
                req.encryptedName().trim(),
                req.iv().trim(),
                isShared
        );
        folder.setOwnerWrappedKey(ownerWrappedKey);
        folder = folderRepository.save(folder);

        // Atomic initial member attachment so partial failures never leave orphan folders
        InitialMemberRequest initMember = req.initialMember();
        if (initMember != null) {
            upsertMemberInternal(folder, ownerProfile, initMember.email(), initMember.permission(), initMember.wrappedFolderKey());
            auditService.record(oidcSub, AuditAction.SHARE_FOLDER, httpRequest);
        }

        auditService.record(oidcSub, AuditAction.CREATE_FOLDER, httpRequest);
        return buildSingleResponse(folder, oidcSub, "OWNER", ownerWrappedKey);
    }

    @Transactional
    public FolderResponse updateFolder(String oidcSub, String folderId, SaveFolderRequest req,
                                       String vault2faToken, HttpServletRequest httpRequest) {
        validator.requireValidUuid(folderId, "id");
        vaultService.assertGlobal2faIfEnabled(oidcSub, vault2faToken);
        validator.requireValidCiphertext(req.encryptedName(), "encryptedName");
        validator.requireValidIv(req.iv(), "iv");

        FolderAccess access = resolveFolderAccess(folderId.trim(), oidcSub);
        VaultFolder folder = access.folder();

        if (!"OWNER".equals(access.role()) && !"MANAGE".equals(access.role())) {
            throw new ForbiddenException("You do not have permission to edit this shared folder");
        }

        if ("OWNER".equals(access.role())) {
            String nextParentId = normalizeOptionalId(req.parentId());
            if (nextParentId != null) {
                validator.requireValidUuid(nextParentId, "parentId");
                if (nextParentId.equals(folder.getId())) {
                    throw new BadRequestException("A folder cannot be its own parent");
                }
                if (!folderRepository.existsByIdAndOidcSub(nextParentId, oidcSub)) {
                    throw new ResourceNotFoundException("Parent folder not found");
                }
                Set<String> descendants = collectDescendants(oidcSub, folder.getId());
                if (descendants.contains(nextParentId)) {
                    throw new BadRequestException("Cannot move a folder inside one of its own subfolders");
                }
            }
            folder.setParentId(nextParentId);
            if (req.isShared() != null) {
                folder.setShared(req.isShared());
            }
            String nextOwnerWrappedKey = normalizeOptionalWrappedKey(req.ownerWrappedKey(), "ownerWrappedKey");
            if (nextOwnerWrappedKey != null) {
                folder.setOwnerWrappedKey(nextOwnerWrappedKey);
            }
        }

        folder.setEncryptedName(req.encryptedName().trim());
        folder.setIv(req.iv().trim());

        VaultFolder saved = folderRepository.save(folder);
        auditService.record(oidcSub, AuditAction.UPDATE_FOLDER, httpRequest);
        return buildSingleResponse(saved, oidcSub, access.role(), access.wrappedKey());
    }

    @Transactional
    public void deleteFolder(String oidcSub, String folderId,
                             String vault2faToken, HttpServletRequest httpRequest) {
        validator.requireValidUuid(folderId, "id");
        vaultService.assertGlobal2faIfEnabled(oidcSub, vault2faToken);

        FolderAccess access = resolveFolderAccess(folderId.trim(), oidcSub);
        if (!"OWNER".equals(access.role())) {
            throw new ForbiddenException("Only the folder owner can delete a shared folder");
        }

        VaultFolder folder = access.folder();

        // Safely unassign all items inside the folder + subfolders (never delete records!)
        Set<String> toRemove = collectDescendants(oidcSub, folder.getId());
        toRemove.add(folder.getId());
        vaultItemRepository.clearAllItemsInFolders(toRemove);

        folderRepository.delete(folder);
        auditService.record(oidcSub, AuditAction.DELETE_FOLDER, httpRequest);
    }

    @Transactional
    public FolderResponse addMember(String oidcSub, String folderId, AddFolderMemberRequest req,
                                    String vault2faToken, HttpServletRequest httpRequest) {
        validator.requireValidUuid(folderId, "id");
        vaultService.assertGlobal2faIfEnabled(oidcSub, vault2faToken);

        FolderAccess access = resolveFolderAccess(folderId.trim(), oidcSub);
        if (!"OWNER".equals(access.role()) && !"MANAGE".equals(access.role())) {
            throw new ForbiddenException("You do not have permission to manage members of this folder");
        }

        VaultFolder folder = access.folder();
        VaultProfile ownerProfile = profileRepository.findById(folder.getOidcSub())
                .orElseThrow(() -> new ResourceNotFoundException("Folder owner profile not found"));

        upsertMemberInternal(folder, ownerProfile, req.email(), req.permission(), req.wrappedFolderKey());

        if (!folder.isShared()) {
            folder.setShared(true);
            folderRepository.save(folder);
        }

        auditService.record(oidcSub, AuditAction.SHARE_FOLDER, httpRequest);
        return buildSingleResponse(folder, oidcSub, access.role(), access.wrappedKey());
    }

    @Transactional
    public FolderResponse removeMember(String oidcSub, String folderId, String memberId,
                                       String vault2faToken, HttpServletRequest httpRequest) {
        validator.requireValidUuid(folderId, "id");
        validator.requireValidUuid(memberId, "memberId");
        vaultService.assertGlobal2faIfEnabled(oidcSub, vault2faToken);

        FolderAccess access = resolveFolderAccess(folderId.trim(), oidcSub);
        if (!"OWNER".equals(access.role()) && !"MANAGE".equals(access.role())) {
            throw new ForbiddenException("You do not have permission to remove members from this folder");
        }

        VaultFolder folder = access.folder();
        SharedFolderMember member = memberRepository.findByIdAndFolderId(memberId.trim(), folder.getId())
                .orElseThrow(() -> new ResourceNotFoundException("Folder member not found"));
        memberRepository.delete(member);

        auditService.record(oidcSub, AuditAction.SHARE_FOLDER, httpRequest);
        return buildSingleResponse(folder, oidcSub, access.role(), access.wrappedKey());
    }

    private void upsertMemberInternal(VaultFolder folder, VaultProfile ownerProfile,
                                      String rawEmail, String rawPermission, String rawWrappedKey) {
        String email = rawEmail.trim().toLowerCase();
        if (ownerProfile.getEmail() != null && ownerProfile.getEmail().equalsIgnoreCase(email)) {
            throw new BadRequestException("The folder owner already has full access");
        }
        String permission = normalizePermission(rawPermission);
        String wrappedKey = normalizeOptionalWrappedKey(rawWrappedKey, "wrappedFolderKey");

        VaultProfile targetProfile = profileRepository.findByEmailIgnoreCase(email).orElse(null);
        String targetSub = targetProfile != null ? targetProfile.getOidcSub() : null;

        SharedFolderMember existing = memberRepository
                .findByFolderIdAndMemberEmailIgnoreCase(folder.getId(), email)
                .orElse(null);

        if (existing != null) {
            existing.setPermission(permission);
            if (wrappedKey != null) {
                existing.setWrappedFolderKey(wrappedKey);
            }
            if (targetSub != null && existing.getMemberOidcSub() == null) {
                existing.setMemberOidcSub(targetSub);
            }
            memberRepository.save(existing);
        } else {
            SharedFolderMember created = new SharedFolderMember(folder.getId(), email, permission);
            created.setWrappedFolderKey(wrappedKey);
            created.setMemberOidcSub(targetSub);
            memberRepository.save(created);
        }
    }

    private FolderAccess resolveFolderAccess(String folderId, String oidcSub) {
        VaultFolder folder = folderRepository.findById(folderId)
                .orElseThrow(() -> new ResourceNotFoundException("Folder not found"));

        if (folder.getOidcSub().equals(oidcSub)) {
            return new FolderAccess(folder, "OWNER", folder.getOwnerWrappedKey());
        }

        String userEmail = profileRepository.findById(oidcSub)
                .map(VaultProfile::getEmail)
                .orElse(null);

        if (userEmail != null) {
            SharedFolderMember membership = memberRepository
                    .findByFolderIdAndMemberEmailIgnoreCase(folder.getId(), userEmail)
                    .orElse(null);
            if (membership != null && (membership.getMemberOidcSub() == null
                    || membership.getMemberOidcSub().equals(oidcSub))) {
                return new FolderAccess(
                        folder,
                        normalizePermission(membership.getPermission()),
                        membership.getWrappedFolderKey()
                );
            }
        }

        throw new ResourceNotFoundException("Folder not found");
    }

    private Set<String> collectDescendants(String oidcSub, String rootId) {
        List<VaultFolder> all = folderRepository.findByOidcSubOrderByCreatedAtAsc(oidcSub);
        Map<String, List<String>> childrenByParent = new HashMap<>();
        for (VaultFolder f : all) {
            if (f.getParentId() != null) {
                childrenByParent.computeIfAbsent(f.getParentId(), k -> new ArrayList<>()).add(f.getId());
            }
        }
        Set<String> result = new HashSet<>();
        ArrayDeque<String> queue = new ArrayDeque<>();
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

    private String normalizeOptionalWrappedKey(String raw, String fieldName) {
        String clean = blankToNull(raw);
        if (clean == null) {
            return null;
        }
        byte[] decoded = validator.requireValidBase64(clean, fieldName);
        if (decoded.length < 16) {
            throw new BadRequestException(fieldName + " is too short to be a valid wrapped key");
        }
        return clean;
    }

    private String normalizePermission(String raw) {
        if (raw == null || raw.isBlank()) {
            return "READ";
        }
        String upper = raw.trim().toUpperCase();
        return switch (upper) {
            case "READ", "EDIT", "MANAGE" -> upper;
            default -> throw new BadRequestException("permission must be READ, EDIT, or MANAGE");
        };
    }

    private String normalizeOptionalId(String raw) {
        return blankToNull(raw);
    }

    private String blankToNull(String raw) {
        return (raw == null || raw.isBlank()) ? null : raw.trim();
    }

    private FolderResponse buildSingleResponse(VaultFolder folder, String requesterSub,
                                               String role, String wrappedKey) {
        String ownerEmail = profileRepository.findById(folder.getOidcSub())
                .map(VaultProfile::getEmail)
                .orElse(null);
        List<SharedFolderMember> members = memberRepository.findByFolderIdOrderByCreatedAtAsc(folder.getId());
        return toResponse(folder, role, ownerEmail, wrappedKey, members);
    }

    private FolderResponse toResponse(VaultFolder folder, String role, String ownerEmail,
                                      String wrappedKey, List<SharedFolderMember> memberEntities) {
        List<FolderMemberResponse> members = memberEntities.stream()
                .map(m -> new FolderMemberResponse(
                        m.getId(),
                        m.getMemberEmail(),
                        m.getPermission(),
                        m.getWrappedFolderKey() != null && !m.getWrappedFolderKey().isBlank(),
                        m.getCreatedAt()
                ))
                .toList();
        return new FolderResponse(
                folder.getId(),
                folder.getParentId(),
                folder.getEncryptedName(),
                folder.getIv(),
                folder.isShared(),
                role,
                ownerEmail,
                wrappedKey,
                members,
                folder.getCreatedAt(),
                folder.getUpdatedAt()
        );
    }

    private record FolderAccess(VaultFolder folder, String role, String wrappedKey) {
    }
}
