package com.bonteay.repository;

import com.bonteay.entity.VaultFolder;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface VaultFolderRepository extends JpaRepository<VaultFolder, String> {
    List<VaultFolder> findByOidcSubOrderByCreatedAtAsc(String oidcSub);

    List<VaultFolder> findByIdInOrderByCreatedAtAsc(Collection<String> ids);

    Optional<VaultFolder> findByIdAndOidcSub(String id, String oidcSub);

    boolean existsByIdAndOidcSub(String id, String oidcSub);
}
