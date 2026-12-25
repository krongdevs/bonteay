package com.angkorvault.repository;

import com.angkorvault.entity.VaultFolder;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface VaultFolderRepository extends JpaRepository<VaultFolder, String> {
    List<VaultFolder> findByOidcSubOrderByCreatedAtAsc(String oidcSub);

    Optional<VaultFolder> findByIdAndOidcSub(String id, String oidcSub);

    boolean existsByIdAndOidcSub(String id, String oidcSub);
}
