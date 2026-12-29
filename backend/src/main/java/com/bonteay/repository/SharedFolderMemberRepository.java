package com.bonteay.repository;

import com.bonteay.entity.SharedFolderMember;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface SharedFolderMemberRepository extends JpaRepository<SharedFolderMember, String> {
    List<SharedFolderMember> findByFolderIdOrderByCreatedAtAsc(String folderId);

    Optional<SharedFolderMember> findByFolderIdAndMemberEmailIgnoreCase(String folderId, String memberEmail);

    Optional<SharedFolderMember> findByIdAndFolderId(String id, String folderId);

    List<SharedFolderMember> findByMemberOidcSubOrMemberEmailIgnoreCase(String memberOidcSub, String memberEmail);

    List<SharedFolderMember> findByMemberEmailIgnoreCaseAndMemberOidcSubIsNull(String memberEmail);

    List<SharedFolderMember> findByFolderIdIn(Collection<String> folderIds);
}
