package com.angkorvault.repository;

import com.angkorvault.entity.VaultItem;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface VaultItemRepository extends JpaRepository<VaultItem, String> {
    List<VaultItem> findByOidcSubOrderByUpdatedAtDesc(String oidcSub);

    Optional<VaultItem> findByIdAndOidcSub(String id, String oidcSub);

    long countByOidcSub(String oidcSub);
}
