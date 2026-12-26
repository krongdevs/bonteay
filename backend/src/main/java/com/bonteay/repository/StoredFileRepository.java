package com.bonteay.repository;

import com.bonteay.entity.StoredFile;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface StoredFileRepository extends JpaRepository<StoredFile, String> {

    List<StoredFile> findByOidcSubAndExpiresAtAfterOrderByCreatedAtDesc(String oidcSub, Instant now);

    Optional<StoredFile> findByIdAndOidcSub(String id, String oidcSub);

    List<StoredFile> findByExpiresAtLessThanEqual(Instant now);

    @Query("SELECT COALESCE(SUM(f.sizeBytes), 0) FROM StoredFile f WHERE f.oidcSub = :oidcSub AND f.expiresAt > :now")
    long sumActiveBytesByOidcSub(@Param("oidcSub") String oidcSub, @Param("now") Instant now);
}
