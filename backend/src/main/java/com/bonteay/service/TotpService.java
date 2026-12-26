package com.bonteay.service;

import com.bonteay.exception.BadRequestException;
import com.bonteay.exception.ForbiddenException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Pure Java RFC 6238 TOTP + AES-256-GCM secret protection + single-use recovery codes
 * + HMAC-SHA256 signed Vault 2FA session tokens.
 */
@Service
public class TotpService {

    public static final String ISSUER = "Bonteay";
    public static final int DIGITS = 6;
    public static final int PERIOD_SECONDS = 30;
    public static final int DRIFT_WINDOWS = 0;
    public static final int GLOBAL_TOKEN_TTL_SECONDS = 15 * 60; // 15 minutes
    public static final int ITEM_TOKEN_TTL_SECONDS = 60;        // 60 seconds
    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final long LOCKOUT_MILLIS = 60_000L;
    private static final int GCM_IV_LEN = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final SecureRandom RNG = new SecureRandom();

    private static final Logger log = LoggerFactory.getLogger(TotpService.class);

    @Value("${bonteay.security.totp.encryption-key:}")
    private String configuredEncryptionKey;

    @Value("${bonteay.security.totp.drift-windows:0}")
    private int driftWindows = DRIFT_WINDOWS;

    @Value("${bonteay.security.totp.key-file:./data/.totp.key}")
    private String keyFilePath;

    private final ObjectMapper objectMapper;
    private SecretKeySpec aesKey;
    private SecretKeySpec hmacTokenKey;
    private final Map<String, FailureState> failures = new ConcurrentHashMap<>();

    public TotpService(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @PostConstruct
    void initKeys() {
        byte[] masterBytes = loadOrCreateMasterKey();
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] encMaterial = sha256.digest(concat("ENC:".getBytes(StandardCharsets.UTF_8), masterBytes));
            byte[] sigMaterial = sha256.digest(concat("SIG:".getBytes(StandardCharsets.UTF_8), masterBytes));
            this.aesKey = new SecretKeySpec(encMaterial, "AES");
            this.hmacTokenKey = new SecretKeySpec(sigMaterial, "HmacSHA256");
        } catch (Exception e) {
            throw new IllegalStateException("Failed to initialize TOTP cryptographic keys", e);
        }
    }

    private byte[] loadOrCreateMasterKey() {
        if (configuredEncryptionKey != null && !configuredEncryptionKey.isBlank()) {
            try {
                byte[] decoded = Base64.getDecoder().decode(configuredEncryptionKey.trim());
                if (decoded.length >= 32) {
                    return decoded;
                }
            } catch (IllegalArgumentException ignored) {
                // Fall back to SHA-256 hashing of arbitrary passphrase string
            }
            return sha256Bytes(configuredEncryptionKey.trim().getBytes(StandardCharsets.UTF_8));
        }

        // Persist a CSPRNG key locally for dev/restart durability (never committed to git)
        try {
            Path path = Path.of(keyFilePath);
            if (Files.exists(path)) {
                String saved = Files.readString(path, StandardCharsets.UTF_8).trim();
                byte[] decoded = Base64.getDecoder().decode(saved);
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
            log.info("Generated local TOTP encryption key at {}", path.toAbsolutePath());
            return fresh;
        } catch (IOException ex) {
            log.warn("Unable to persist local TOTP key file; using ephemeral in-memory key");
            byte[] ephemeral = new byte[32];
            RNG.nextBytes(ephemeral);
            return ephemeral;
        }
    }

    // --- Secret Generation & Encryption at Rest ---

    public String generateBase32Secret() {
        byte[] raw = new byte[20]; // 160-bit RFC 6238 secret
        RNG.nextBytes(raw);
        return base32Encode(raw);
    }

    public String buildOtpauthUri(String issuer, String accountLabel, String base32Secret) {
        String encIssuer = urlEncode(issuer);
        String encLabel = urlEncode(issuer + ":" + accountLabel);
        return "otpauth://totp/" + encLabel
                + "?secret=" + base32Secret
                + "&issuer=" + encIssuer
                + "&algorithm=SHA1&digits=" + DIGITS
                + "&period=" + PERIOD_SECONDS;
    }

    public String encryptSecret(String base32Secret) {
        try {
            byte[] iv = new byte[GCM_IV_LEN];
            RNG.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] ciphertext = cipher.doFinal(base32Secret.getBytes(StandardCharsets.UTF_8));
            byte[] packed = concat(iv, ciphertext);
            return Base64.getEncoder().encodeToString(packed);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to encrypt TOTP secret", e);
        }
    }

    public String decryptSecret(String encryptedPacked) {
        try {
            byte[] packed = Base64.getDecoder().decode(encryptedPacked);
            if (packed.length <= GCM_IV_LEN) {
                throw new IllegalStateException("Invalid encrypted TOTP payload");
            }
            byte[] iv = new byte[GCM_IV_LEN];
            byte[] ciphertext = new byte[packed.length - GCM_IV_LEN];
            System.arraycopy(packed, 0, iv, 0, GCM_IV_LEN);
            System.arraycopy(packed, GCM_IV_LEN, ciphertext, 0, ciphertext.length);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] plaintext = cipher.doFinal(ciphertext);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to decrypt TOTP secret", e);
        }
    }

    // --- RFC 6238 Verification & Replay Protection ---

    /**
     * Verifies a 6-digit TOTP code against a Base32 secret using the configured drift window
     * (default 0 = strict current 30s step only; expired and future codes are rejected)
     * plus replay protection against `lastUsedStep`.
     * Returns the matched time step when valid, or null if invalid / expired / replayed.
     */
    public Long verifyCode(String base32Secret, String submittedCode, Long lastUsedStep) {
        if (submittedCode == null) return null;
        String clean = submittedCode.replaceAll("\\s+", "");
        if (!clean.matches("^\\d{6}$")) {
            return null;
        }
        byte[] keyBytes = base32Decode(base32Secret);
        long currentStep = Instant.now().getEpochSecond() / PERIOD_SECONDS;
        int window = Math.max(0, Math.min(1, driftWindows));

        for (int delta = -window; delta <= window; delta++) {
            long step = currentStep + delta;
            if (lastUsedStep != null && step <= lastUsedStep) {
                continue;
            }
            String expected = generateTotpAtStep(keyBytes, step);
            if (MessageDigest.isEqual(
                    expected.getBytes(StandardCharsets.UTF_8),
                    clean.getBytes(StandardCharsets.UTF_8))) {
                return step;
            }
        }
        return null;
    }

    public String generateCurrentCode(String base32Secret) {
        long currentStep = Instant.now().getEpochSecond() / PERIOD_SECONDS;
        return generateTotpAtStep(base32Decode(base32Secret), currentStep);
    }

    public String generateTotpAtStep(byte[] secretBytes, long step) {
        try {
            byte[] counter = ByteBuffer.allocate(8).putLong(step).array();
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(secretBytes, "HmacSHA1"));
            byte[] hash = mac.doFinal(counter);
            int offset = hash[hash.length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);
            int otp = binary % 1_000_000;
            return String.format(Locale.ROOT, "%06d", otp);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to compute TOTP code", e);
        }
    }

    // --- Brute-force Lockout Tracking ---

    public void assertNotLockedOut(String bucketKey) {
        long remaining = getLockoutSecondsRemaining(bucketKey);
        if (remaining > 0) {
            throw new ForbiddenException(
                    "TOTP_LOCKED_OUT",
                    "Too many invalid 2FA attempts. Try again in " + remaining + "s."
            );
        }
    }

    public long getLockoutSecondsRemaining(String bucketKey) {
        FailureState state = failures.get(bucketKey);
        if (state == null) return 0;
        long now = System.currentTimeMillis();
        if (state.lockedUntil <= now) {
            return 0;
        }
        return Math.max(1L, (state.lockedUntil - now + 999) / 1000L);
    }

    public void recordFailure(String bucketKey) {
        long now = System.currentTimeMillis();
        failures.compute(bucketKey, (k, existing) -> {
            if (existing == null || now - existing.lastAttempt > LOCKOUT_MILLIS * 2) {
                return new FailureState(1, now, 0);
            }
            int nextCount = existing.count + 1;
            long lockedUntil = nextCount >= MAX_FAILED_ATTEMPTS ? now + LOCKOUT_MILLIS : existing.lockedUntil;
            return new FailureState(nextCount, now, lockedUntil);
        });
    }

    public void clearFailures(String bucketKey) {
        failures.remove(bucketKey);
    }

    // --- Single-Use Recovery Codes ---

    public List<String> generateRecoveryCodes() {
        List<String> codes = new ArrayList<>(8);
        for (int i = 0; i < 8; i++) {
            byte[] raw = new byte[5]; // 40 bits -> 8 Base32 chars
            RNG.nextBytes(raw);
            String encoded = base32Encode(raw).substring(0, 8);
            codes.add(encoded.substring(0, 4) + "-" + encoded.substring(4, 8));
        }
        return codes;
    }

    public String hashRecoveryCodesJson(List<String> plaintextCodes) {
        try {
            List<String> hashes = plaintextCodes.stream()
                    .map(TotpService::normalizeRecoveryCode)
                    .map(code -> sha256Hex(code.getBytes(StandardCharsets.UTF_8)))
                    .toList();
            return objectMapper.writeValueAsString(hashes);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to serialize recovery codes", e);
        }
    }

    public int countRecoveryCodes(String hashesJson) {
        return parseRecoveryHashes(hashesJson).size();
    }

    /**
     * Attempts to consume a single-use recovery code.
     * Returns the updated JSON array if matched, or null if not matched.
     */
    public String consumeRecoveryCode(String hashesJson, String submittedCode) {
        if (submittedCode == null || submittedCode.isBlank()) return null;
        String normalized = normalizeRecoveryCode(submittedCode);
        if (normalized.length() < 8) return null;
        String targetHash = sha256Hex(normalized.getBytes(StandardCharsets.UTF_8));

        List<String> existing = new ArrayList<>(parseRecoveryHashes(hashesJson));
        int matchIdx = -1;
        for (int i = 0; i < existing.size(); i++) {
            if (MessageDigest.isEqual(
                    existing.get(i).getBytes(StandardCharsets.UTF_8),
                    targetHash.getBytes(StandardCharsets.UTF_8))) {
                matchIdx = i;
            }
        }
        if (matchIdx < 0) return null;
        existing.remove(matchIdx);
        try {
            return objectMapper.writeValueAsString(existing);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to update recovery codes", e);
        }
    }

    private List<String> parseRecoveryHashes(String hashesJson) {
        if (hashesJson == null || hashesJson.isBlank()) return List.of();
        try {
            return objectMapper.readValue(hashesJson, new TypeReference<List<String>>() {});
        } catch (Exception e) {
            return List.of();
        }
    }

    private static String normalizeRecoveryCode(String code) {
        return code.trim().toUpperCase(Locale.ROOT).replaceAll("[^A-Z0-9]", "");
    }

    // --- Signed Vault 2FA Verification Tokens ---

    public IssuedToken issueGlobalToken(String oidcSub) {
        return issueToken(oidcSub, "global", GLOBAL_TOKEN_TTL_SECONDS);
    }

    public IssuedToken issueItemToken(String oidcSub, String itemId) {
        return issueToken(oidcSub, "item:" + itemId, ITEM_TOKEN_TTL_SECONDS);
    }

    private IssuedToken issueToken(String oidcSub, String scope, int ttlSeconds) {
        Instant expiresAt = Instant.now().plusSeconds(ttlSeconds);
        String payload = base64UrlEncode((oidcSub + "|" + scope + "|" + expiresAt.getEpochSecond())
                .getBytes(StandardCharsets.UTF_8));
        String signature = signPayload(payload);
        return new IssuedToken(payload + "." + signature, expiresAt);
    }

    public boolean verifyToken(String token, String expectedSub, String expectedScope) {
        if (token == null || token.isBlank()) return false;
        String[] parts = token.trim().split("\\.");
        if (parts.length != 2) return false;
        String payload = parts[0];
        String providedSig = parts[1];
        String expectedSig = signPayload(payload);
        if (!MessageDigest.isEqual(
                expectedSig.getBytes(StandardCharsets.UTF_8),
                providedSig.getBytes(StandardCharsets.UTF_8))) {
            return false;
        }
        try {
            String decoded = new String(Base64.getUrlDecoder().decode(payload), StandardCharsets.UTF_8);
            String[] fields = decoded.split("\\|");
            if (fields.length != 3) return false;
            String sub = fields[0];
            String scope = fields[1];
            long expEpoch = Long.parseLong(fields[2]);
            if (Instant.now().getEpochSecond() > expEpoch) return false;
            return expectedSub.equals(sub) && expectedScope.equals(scope);
        } catch (Exception e) {
            return false;
        }
    }

    public void assertValidGlobalToken(String token, String oidcSub) {
        if (!verifyToken(token, oidcSub, "global")) {
            throw new ForbiddenException(
                    "VAULT_2FA_REQUIRED",
                    "Global Vault 2FA verification is required to access your vault."
            );
        }
    }

    private String signPayload(String payload) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(hmacTokenKey);
            return base64UrlEncode(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to sign 2FA token", e);
        }
    }

    // --- Base32 & Encoding Utilities ---

    public static String base32Encode(byte[] data) {
        StringBuilder out = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0;
        int bitsLeft = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                int index = (buffer >> (bitsLeft - 5)) & 0x1F;
                out.append(BASE32_ALPHABET.charAt(index));
                bitsLeft -= 5;
            }
        }
        if (bitsLeft > 0) {
            int index = (buffer << (5 - bitsLeft)) & 0x1F;
            out.append(BASE32_ALPHABET.charAt(index));
        }
        return out.toString();
    }

    public static byte[] base32Decode(String input) {
        String clean = input.toUpperCase(Locale.ROOT).replaceAll("[^A-Z2-7]", "");
        if (clean.isEmpty()) {
            throw new BadRequestException("Invalid Base32 TOTP secret");
        }
        ByteBuffer out = ByteBuffer.allocate((clean.length() * 5) / 8 + 1);
        int buffer = 0;
        int bitsLeft = 0;
        for (int i = 0; i < clean.length(); i++) {
            int val = BASE32_ALPHABET.indexOf(clean.charAt(i));
            if (val < 0) {
                throw new BadRequestException("Invalid Base32 character");
            }
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                out.put((byte) ((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }
        byte[] result = new byte[out.position()];
        out.flip();
        out.get(result);
        return result;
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
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String sha256Hex(byte[] data) {
        byte[] digest = sha256Bytes(data);
        StringBuilder hex = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            hex.append(String.format("%02x", b));
        }
        return hex.toString();
    }

    private static String base64UrlEncode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    public record IssuedToken(String token, Instant expiresAt) {
    }

    private record FailureState(int count, long lastAttempt, long lockedUntil) {
    }
}
