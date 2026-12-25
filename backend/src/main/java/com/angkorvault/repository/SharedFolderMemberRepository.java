package com.angkorvault.repository;

import com.angkorvault.entity.SharedFolderMember;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface SharedFolderMemberRepository extends JpaRepository<SharedFolderMember, String> {
    List<SharedFolderMember> findByFolderIdOrderByCreatedAtAsc(String folderId);

    Optional<SharedFolderMember> findByFolderIdAndMemberEmailIgnoreCase(String folderId, String memberEmail);

    Optional<SharedFolderMember> findByIdAndFolderId(String id, String folderId);
}
