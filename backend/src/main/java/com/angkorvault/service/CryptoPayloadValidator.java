package com.angkorvault.service;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Base64;
import java.util.regex.Pattern;

@Component
public final class CryptoPayloadValidator {

    private static final int GCM_IV_BYTES = 12;
    private static final int MIN_SALT_BYTES = 16;
    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    );

    private static volatile boolean trustProxyHeaders = false;

    public CryptoPayloadValidator(
            @Value("${angkorvault.security.trust-proxy-headers:false}") boolean trustProxyHeaders
    ) {
        CryptoPayloadValidator.trustProxyHeaders = trustProxyHeaders;
    }

    public static boolean isTrustProxyHeaders() {
        return trustProxyHeaders;
    }

    public void requireValidUuid(String id, String fieldName) {
        if (id == null || !UUID_PATTERN.matcher(id.trim()).matches()) {
            throw new com.angkorvault.exception.BadRequestException(fieldName + " must be a valid UUID");
        }
    }

    public byte[] requireValidBase64(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new com.angkorvault.exception.BadRequestException(fieldName + " is required");
        }
        try {
            return Base64.getDecoder().decode(value.trim());
        } catch (IllegalArgumentException ex) {
            throw new com.angkorvault.exception.BadRequestException(fieldName + " must be valid Base64");
        }
    }

    public void requireValidSalt(String saltBase64) {
        byte[] decoded = requireValidBase64(saltBase64, "kdfSalt");
        if (decoded.length < MIN_SALT_BYTES) {
            throw new com.angkorvault.exception.BadRequestException(
                    "kdfSalt must decode to at least " + MIN_SALT_BYTES + " bytes");
        }
    }

    public void requireValidIv(String ivBase64, String fieldName) {
        byte[] decoded = requireValidBase64(ivBase64, fieldName);
        if (decoded.length != GCM_IV_BYTES) {
            throw new com.angkorvault.exception.BadRequestException(
                    fieldName + " must decode to exactly " + GCM_IV_BYTES + " bytes for AES-256-GCM");
        }
    }

    public void requireValidCiphertext(String ciphertextBase64, String fieldName) {
        byte[] decoded = requireValidBase64(ciphertextBase64, fieldName);
        // AES-GCM tag alone is 16 bytes; ciphertext must be at least 17 bytes.
        if (decoded.length < 17) {
            throw new com.angkorvault.exception.BadRequestException(fieldName + " is too short to be valid AES-GCM ciphertext");
        }
    }

    public static String extractClientIp(HttpServletRequest request) {
        if (request == null) {
            return "unknown";
        }
        if (trustProxyHeaders) {
            String forwarded = request.getHeader("X-Forwarded-For");
            if (forwarded != null && !forwarded.isBlank()) {
                String first = forwarded.split(",")[0].trim();
                if (!first.isEmpty() && first.length() <= 64) {
                    return first;
                }
            }
        }
        String remote = request.getRemoteAddr();
        return remote != null ? remote.substring(0, Math.min(remote.length(), 64)) : "unknown";
    }

    public static String extractUserAgent(HttpServletRequest request) {
        if (request == null) {
            return "";
        }
        String ua = request.getHeader("User-Agent");
        if (ua == null) {
            return "";
        }
        return ua.length() > 512 ? ua.substring(0, 512) : ua;
    }
}
