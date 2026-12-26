package com.bonteay.repository;

import com.bonteay.entity.AuditAction;
import com.bonteay.entity.AuditLog;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditLogRepository extends JpaRepository<AuditLog, String> {
    Page<AuditLog> findByOidcSubOrderByCreatedAtDesc(String oidcSub, Pageable pageable);

    Page<AuditLog> findByOidcSubAndActionOrderByCreatedAtDesc(String oidcSub, AuditAction action, Pageable pageable);

    Page<AuditLog> findAllByOrderByCreatedAtDesc(Pageable pageable);
}
