package com.angkorvault.repository;

import com.angkorvault.entity.VaultProfile;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface VaultProfileRepository extends JpaRepository<VaultProfile, String> {
    Optional<VaultProfile> findByEmailIgnoreCase(String email);
}
