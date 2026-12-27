package com.bonteay.controller;

import com.bonteay.dto.ScannerDtos.ScanReportDto;
import com.bonteay.dto.ScannerDtos.ScannerStatusDto;
import com.bonteay.entity.AuditAction;
import com.bonteay.repository.VaultProfileRepository;
import com.bonteay.service.AuditService;
import com.bonteay.service.ScannerService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/v1/scanner")
public class ScannerController {

    private final ScannerService scannerService;
    private final AuditService auditService;
    private final VaultProfileRepository profileRepository;

    public ScannerController(
            ScannerService scannerService,
            AuditService auditService,
            VaultProfileRepository profileRepository
    ) {
        this.scannerService = scannerService;
        this.auditService = auditService;
        this.profileRepository = profileRepository;
    }

    @GetMapping("/status")
    public ScannerStatusDto status() {
        return scannerService.getStatus();
    }

    @PostMapping(value = "/scan", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ScanReportDto scan(
            @AuthenticationPrincipal Jwt jwt,
            @RequestPart("file") MultipartFile file,
            HttpServletRequest httpRequest
    ) {
        ScanReportDto report = scannerService.scanFile(file);
        // Record metadata-only audit event when vault profile exists (audit_logs.oidc_sub FK -> vault_profiles)
        String sub = jwt.getSubject();
        if (profileRepository.existsById(sub)) {
            auditService.record(sub, AuditAction.SCAN_FILE, httpRequest);
        }
        return report;
    }
}
