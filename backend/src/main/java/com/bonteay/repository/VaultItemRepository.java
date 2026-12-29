package com.bonteay.repository;

import com.bonteay.entity.VaultItem;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface VaultItemRepository extends JpaRepository<VaultItem, String> {
    List<VaultItem> findByOidcSubOrderByUpdatedAtDesc(String oidcSub);

    List<VaultItem> findByFolderIdInOrderByUpdatedAtDesc(Collection<String> folderIds);

    Optional<VaultItem> findByIdAndOidcSub(String id, String oidcSub);

    long countByOidcSub(String oidcSub);

    @Modifying(flushAutomatically = true)
    @Query("UPDATE VaultItem v SET v.folderId = NULL WHERE v.oidcSub = :oidcSub AND v.folderId IN :folderIds")
    int clearFolderIds(@Param("oidcSub") String oidcSub, @Param("folderIds") Collection<String> folderIds);

    @Modifying(flushAutomatically = true)
    @Query("UPDATE VaultItem v SET v.folderId = NULL WHERE v.folderId IN :folderIds")
    int clearAllItemsInFolders(@Param("folderIds") Collection<String> folderIds);
}
