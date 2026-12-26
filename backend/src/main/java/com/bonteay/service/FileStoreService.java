package com.bonteay.service;

import com.bonteay.dto.FileStoreDtos.FileStoreSummaryDto;
import com.bonteay.dto.FileStoreDtos.StoredFileDto;
import com.bonteay.dto.ScannerDtos.ScanReportDto;
import com.bonteay.entity.AuditAction;
import com.bonteay.entity.StoredFile;
import com.bonteay.exception.BadRequestException;
import com.bonteay.exception.GoneException;
import com.bonteay.exception.ResourceNotFoundException;
import com.bonteay.exception.ScannerUnavailableException;
import com.bonteay.repository.ShareLinkRepository;
import com.bonteay.repository.StoredFileRepository;
import com.bonteay.repository.VaultProfileRepository;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

/**
 * Per-user isolated File Store with AES-256-GCM encryption at rest, 7-day auto-expiry,
 * optional Python scanner pre-check, and cascading destruction of linked One-Time Share links.
 */
@Service
public class FileStoreService {

    private static final Logger log = LoggerFactory.getLogger(FileStoreService.class);
    private static final SecureRandom RNG = new SecureRandom();
    private static final int GCM_IV_LEN = 12;
    private static final int GCM_TAG_BITS = 128;

    private final StoredFileRepository storedFileRepository;
    private final ShareLinkRepository shareLinkRepository;
    private final VaultProfileRepository profileRepository;
    private final ScannerService scannerService;
    private final AuditService auditService;
    private final CryptoPayloadValidator validator;

    private final Path rootDir;
    private final int retentionDays;
    private final long maxFileBytes;
    private final long maxUserBytes;
    private final boolean blockMalicious;
    private final String configuredEncryptionKey;
    private final String keyFilePath;

    private SecretKeySpec aesKey;

    public FileStoreService(
            StoredFileRepository storedFileRepository,
            ShareLinkRepository shareLinkRepository,
            VaultProfileRepository profileRepository,
            ScannerService scannerService,
            AuditService auditService,
            CryptoPayloadValidator validator,
            @Value("${bonteay.file-store.root-dir:./data/file-store}") String rootDir,
            @Value("${bonteay.file-store.retention-days:7}") int retentionDays,
            @Value("${bonteay.file-store.max-file-bytes:26214400}") long maxFileBytes,
            @Value("${bonteay.file-store.max-user-bytes:209715200}") long maxUserBytes,
            @Value("${bonteay.file-store.block-malicious:true}") boolean blockMalicious,
            @Value("${bonteay.file-store.encryption-key:}") String configuredEncryptionKey,
            @Value("${bonteay.file-store.key-file:./data/.filestore.key}") String keyFilePath
    ) {
        this.storedFileRepository = storedFileRepository;
        this.shareLinkRepository = shareLinkRepository;
        this.profileRepository = profileRepository;
        this.scannerService = scannerService;
        this.auditService = auditService;
        this.validator = validator;
        this.rootDir = Path.of(rootDir).toAbsolutePath().normalize();
        this.retentionDays = Math.max(1, retentionDays);
        this.maxFileBytes = maxFileBytes;
        this.maxUserBytes = maxUserBytes;
        this.blockMalicious = blockMalicious;
        this.configuredEncryptionKey = configuredEncryptionKey;
        this.keyFilePath = keyFilePath;
    }

    @PostConstruct
    void init() {
        try {
            Files.createDirectories(rootDir);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to initialize file-store root directory", ex);
        }
        byte[] keyBytes = loadOrCreateEncryptionKey();
        this.aesKey = new SecretKeySpec(sha256Bytes(concat("FILESTORE:".getBytes(StandardCharsets.UTF_8), keyBytes)), "AES");
    }

    @EventListener(ApplicationReadyEvent.class)
    public void purgeOnStartup() {
        purgeExpiredFiles();
    }

    @Transactional(readOnly = true)
    public FileStoreSummaryDto listFiles(String oidcSub) {
        Instant now = Instant.now();
        List<StoredFile> active = storedFileRepository
                .findByOidcSubAndExpiresAtAfterOrderByCreatedAtDesc(oidcSub, now);
        long totalBytes = 0L;
        List<StoredFileDto> items = new java.util.ArrayList<>(active.size());
        for (StoredFile f : active) {
            totalBytes += f.getSizeBytes();
            long shareCount = shareLinkRepository.countByStoredFileIdAndExpiresAtAfter(f.getId(), now);
            items.add(toDto(f, shareCount));
        }
        return new FileStoreSummaryDto(items, totalBytes, maxUserBytes, maxFileBytes, retentionDays);
    }

    @Transactional
    public StoredFileDto uploadFile(String oidcSub, MultipartFile file, HttpServletRequest httpRequest) {
        if (!profileRepository.existsById(oidcSub)) {
            throw new ResourceNotFoundException("Vault profile must be initialized before uploading files");
        }
        if (file == null || file.isEmpty()) {
            throw new BadRequestException("Please select a non-empty file to upload.");
        }
        if (file.getSize() > maxFileBytes) {
            throw new BadRequestException("File exceeds maximum upload size (" + (maxFileBytes / (1024 * 1024)) + " MB).");
        }

        Instant now = Instant.now();
        long usedBytes = storedFileRepository.sumActiveBytesByOidcSub(oidcSub, now);
        if (usedBytes + file.getSize() > maxUserBytes) {
            throw new BadRequestException(
                    "Storage quota exceeded (max " + (maxUserBytes / (1024 * 1024)) + " MB per user)."
            );
        }

        final byte[] rawBytes;
        try {
            rawBytes = file.getBytes();
        } catch (IOException ex) {
            throw new BadRequestException("Unable to read uploaded file.");
        }
        if (rawBytes.length == 0) {
            throw new BadRequestException("Uploaded file is empty.");
        }
        if (rawBytes.length > maxFileBytes) {
            throw new BadRequestException("File exceeds maximum upload size (" + (maxFileBytes / (1024 * 1024)) + " MB).");
        }

        // Pre-scan via local Python scanner when online (never blocks upload solely because scanner is offline)
        String scanVerdict = null;
        Integer scanScore = null;
        try {
            ScanReportDto report = scannerService.scanFile(file);
            scanVerdict = report.verdict();
            scanScore = report.riskScore();
            if (blockMalicious && "MALICIOUS".equalsIgnoreCase(scanVerdict)) {
                auditService.record(oidcSub, AuditAction.SCAN_FILE, httpRequest);
                throw new BadRequestException(
                        "Upload blocked: file flagged as MALICIOUS (" + scanScore + "/100) by Bonteay File Scanner."
                );
            }
        } catch (ScannerUnavailableException ex) {
            log.debug("File scanner offline during File Store upload; continuing without scan verdict");
        }

        String fileId = UUID.randomUUID().toString();
        String userDirName = sha256Hex(oidcSub.getBytes(StandardCharsets.UTF_8)).substring(0, 32);
        String relPath = userDirName + "/" + fileId + ".bin";
        Path targetPath = resolveSafePath(relPath);

        byte[] encrypted = encryptAtRest(rawBytes);
        try {
            Files.createDirectories(targetPath.getParent());
            Files.write(targetPath, encrypted);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to persist encrypted file to isolated user folder", ex);
        }

        String safeFilename = sanitizeFilename(file.getOriginalFilename());
        String contentType = sanitizeContentType(file.getContentType());
        String sha256 = sha256Hex(rawBytes);
        Instant expiresAt = now.plus(Duration.ofDays(retentionDays));

        StoredFile saved = storedFileRepository.save(new StoredFile(
                fileId,
                oidcSub,
                safeFilename,
                contentType,
                rawBytes.length,
                sha256,
                relPath,
                scanVerdict,
                scanScore,
                expiresAt
        ));

        auditService.record(oidcSub, AuditAction.UPLOAD_FILE, httpRequest);
        return toDto(saved, 0L);
    }

    @Transactional
    public DownloadedFile downloadFile(String oidcSub, String fileId, HttpServletRequest httpRequest) {
        validator.requireValidUuid(fileId, "fileId");
        StoredFile stored = storedFileRepository.findByIdAndOidcSub(fileId.trim(), oidcSub)
                .orElseThrow(() -> new ResourceNotFoundException("Stored file not found"));
        if (!stored.getExpiresAt().isAfter(Instant.now())) {
            deleteSingleFileInternal(stored);
            throw new GoneException("This file has expired and was automatically deleted.");
        }

        Path path = resolveSafePath(stored.getStorageRelPath());
        if (!Files.exists(path)) {
            deleteSingleFileInternal(stored);
            throw new ResourceNotFoundException("Stored file content is no longer available.");
        }

        final byte[] decrypted;
        try {
            byte[] encrypted = Files.readAllBytes(path);
            decrypted = decryptAtRest(encrypted);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to read stored file", ex);
        }

        auditService.record(oidcSub, AuditAction.DOWNLOAD_FILE, httpRequest);
        return new DownloadedFile(stored.getOriginalFilename(), stored.getContentType(), decrypted);
    }

    @Transactional
    public DeleteResult deleteFile(String oidcSub, String fileId, HttpServletRequest httpRequest) {
        validator.requireValidUuid(fileId, "fileId");
        StoredFile stored = storedFileRepository.findByIdAndOidcSub(fileId.trim(), oidcSub)
                .orElseThrow(() -> new ResourceNotFoundException("Stored file not found"));

        int destroyedShares = deleteSingleFileInternal(stored);
        auditService.record(oidcSub, AuditAction.DELETE_FILE, httpRequest);
        if (destroyedShares > 0) {
            auditService.record(oidcSub, AuditAction.REVOKE_SHARE, httpRequest);
        }
        return new DeleteResult(destroyedShares);
    }

    /**
     * Automatically purges all stored files older than 7 days (retentionDays),
     * atomically destroying every linked One-Time Share link and wiping disk files.
     */
    @Scheduled(fixedDelay = 3_600_000)
    @Transactional
    public int purgeExpiredFiles() {
        Instant now = Instant.now();
        List<StoredFile> expired = storedFileRepository.findByExpiresAtLessThanEqual(now);
        if (expired.isEmpty()) {
            return 0;
        }
        List<String> ids = expired.stream().map(StoredFile::getId).toList();
        int destroyedShares = shareLinkRepository.deleteByStoredFileIdIn(ids);
        storedFileRepository.deleteAll(expired);
        for (StoredFile f : expired) {
            deletePhysicalFile(f.getStorageRelPath());
        }
        log.info("Auto-purged {} expired stored file(s) and {} linked share link(s)",
                expired.size(), destroyedShares);
        return expired.size();
    }

    private int deleteSingleFileInternal(StoredFile stored) {
        // Explicit cascade guarantees linked One-Time Shares disappear immediately on all DB engines
        int destroyedShares = shareLinkRepository.deleteByStoredFileId(stored.getId());
        storedFileRepository.delete(stored);
        deletePhysicalFile(stored.getStorageRelPath());
        return destroyedShares;
    }

    private void deletePhysicalFile(String relPath) {
        try {
            Path target = resolveSafePath(relPath);
            Files.deleteIfExists(target);
            Path parent = target.getParent();
            if (parent != null && !parent.equals(rootDir) && Files.isDirectory(parent)) {
                try (var stream = Files.list(parent)) {
                    if (stream.findAny().isEmpty()) {
                        Files.deleteIfExists(parent);
                    }
                }
            }
        } catch (IOException ex) {
            log.warn("Failed to delete physical file {}: {}", relPath, ex.getMessage());
        }
    }

    private Path resolveSafePath(String relPath) {
        Path resolved = rootDir.resolve(relPath).normalize();
        if (!resolved.startsWith(rootDir)) {
            throw new BadRequestException("Invalid storage path");
        }
        return resolved;
    }

    private byte[] encryptAtRest(byte[] plaintext) {
        try {
            byte[] iv = new byte[GCM_IV_LEN];
            RNG.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext);
            return concat(iv, ciphertext);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to encrypt file at rest", ex);
        }
    }

    private byte[] decryptAtRest(byte[] packed) {
        try {
            if (packed.length <= GCM_IV_LEN) {
                throw new IllegalStateException("Invalid encrypted file payload");
            }
            byte[] iv = new byte[GCM_IV_LEN];
            byte[] ciphertext = new byte[packed.length - GCM_IV_LEN];
            System.arraycopy(packed, 0, iv, 0, GCM_IV_LEN);
            System.arraycopy(packed, GCM_IV_LEN, ciphertext, 0, ciphertext.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            return cipher.doFinal(ciphertext);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to decrypt stored file", ex);
        }
    }

    private byte[] loadOrCreateEncryptionKey() {
        if (configuredEncryptionKey != null && !configuredEncryptionKey.isBlank()) {
            try {
                byte[] decoded = Base64.getDecoder().decode(configuredEncryptionKey.trim());
                if (decoded.length >= 32) {
                    return decoded;
                }
            } catch (IllegalArgumentException ignored) {
            }
            return sha256Bytes(configuredEncryptionKey.trim().getBytes(StandardCharsets.UTF_8));
        }
        try {
            Path path = Path.of(keyFilePath);
            if (Files.exists(path)) {
                byte[] decoded = Base64.getDecoder().decode(Files.readString(path, StandardCharsets.UTF_8).trim());
                if (decoded.length >= 32) {
                    return decoded;
                }
            }
            if (path.getParent() != null) {
                Files.createDirectories(path.getParent());
            }
            byte[] fresh = new byte[32];
            RNG.nextBytes(fresh);
            Files.writeString(path, Base64.getEncoder().encodeToString(fresh), StandardCharsets.UTF_8);
            log.info("Generated local File Store encryption key at {}", path.toAbsolutePath());
            return fresh;
        } catch (IOException ex) {
            log.warn("Unable to persist File Store key file; using ephemeral in-memory key");
            byte[] ephemeral = new byte[32];
            RNG.nextBytes(ephemeral);
            return ephemeral;
        }
    }

    private StoredFileDto toDto(StoredFile f, long activeShareCount) {
        return new StoredFileDto(
                f.getId(),
                f.getOriginalFilename(),
                f.getContentType(),
                f.getSizeBytes(),
                f.getSha256(),
                f.getScanVerdict(),
                f.getScanRiskScore(),
                activeShareCount,
                f.getCreatedAt(),
                f.getExpiresAt()
        );
    }

    private static String sanitizeFilename(String raw) {
        if (raw == null || raw.isBlank()) return "file";
        String base = raw.replace('\\', '/');
        int slash = base.lastIndexOf('/');
        if (slash >= 0) base = base.substring(slash + 1);
        base = base.replaceAll("[\\x00-\\x1F\\x7F\"\\r\\n]", "").trim();
        if (base.isEmpty()) return "file";
        return base.length() > 200 ? base.substring(0, 200) : base;
    }

    private static String sanitizeContentType(String raw) {
        if (raw == null || raw.isBlank()) return "application/octet-stream";
        String clean = raw.trim().replaceAll("[\\r\\n]", "");
        return clean.length() > 120 ? "application/octet-stream" : clean;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] merged = new byte[a.length + b.length];
        System.arraycopy(a, 0, merged, 0, a.length);
        System.arraycopy(b, 0, merged, a.length, b.length);
        return merged;
    }

    private static byte[] sha256Bytes(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static String sha256Hex(byte[] data) {
        byte[] digest = sha256Bytes(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    public record DownloadedFile(String filename, String contentType, byte[] bytes) {
    }

    public record DeleteResult(int destroyedShares) {
    }
}
