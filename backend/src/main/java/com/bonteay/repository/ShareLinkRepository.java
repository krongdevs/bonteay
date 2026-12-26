package com.bonteay.repository;

import com.bonteay.entity.ShareLink;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface ShareLinkRepository extends JpaRepository<ShareLink, String> {

    List<ShareLink> findByOidcSubAndExpiresAtAfterOrderByCreatedAtDesc(String oidcSub, Instant now);

    Optional<ShareLink> findByIdAndOidcSub(String id, String oidcSub);

    /**
     * Atomically claims one view slot if and only if the share is unexpired and has remaining views.
     * Returns 1 when claimed, 0 when missing, expired, or exhausted.
     */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            UPDATE ShareLink s
            SET s.viewCount = s.viewCount + 1
            WHERE s.id = :id
              AND s.expiresAt > :now
              AND s.viewCount < s.maxViews
            """)
    int incrementViewCountAtomically(@Param("id") String id, @Param("now") Instant now);

    @Modifying(flushAutomatically = true)
    @Query("DELETE FROM ShareLink s WHERE s.expiresAt <= :now OR s.viewCount >= s.maxViews")
    int deleteExpiredOrExhausted(@Param("now") Instant now);

    long countByStoredFileIdAndExpiresAtAfter(String storedFileId, Instant now);

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("DELETE FROM ShareLink s WHERE s.storedFileId = :storedFileId")
    int deleteByStoredFileId(@Param("storedFileId") String storedFileId);

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("DELETE FROM ShareLink s WHERE s.storedFileId IN :storedFileIds")
    int deleteByStoredFileIdIn(@Param("storedFileIds") List<String> storedFileIds);
}
