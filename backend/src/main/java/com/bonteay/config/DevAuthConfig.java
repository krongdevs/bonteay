package com.bonteay.config;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

/**
 * Dev-profile JWT decoder & local token minter.
 * Allows running Bonteay completely offline with SQLite while still seamlessly validating
 * real AngkorGate OIDC RS256 tokens whenever OIDC_ISSUER_URI (including the /oidc suffix,
 * e.g. https://auth.thecapy.org/oidc or http://localhost:8080/oidc) or OIDC_JWKS_URI is configured.
 * Strictly inactive outside the `dev` Spring profile.
 */
@Configuration
@Profile("dev")
public class DevAuthConfig {

    private static final Logger log = LoggerFactory.getLogger(DevAuthConfig.class);
    private static final Pattern DUPLICATE_SCHEME = Pattern.compile("^(https?)://\\1:?//", Pattern.CASE_INSENSITIVE);
    private static final long RETRY_COOLDOWN_MS = 15_000L;

    private final SecretKey devSecretKey;
    private final String devIssuer;
    private final long tokenTtlSeconds;
    private final String oidcIssuerUri;
    private final String oidcJwksUri;
    private final AtomicReference<JwtDecoder> oidcDecoderRef = new AtomicReference<>();
    private final AtomicLong lastOidcInitAttemptMs = new AtomicLong(0L);

    public DevAuthConfig(
            @Value("${bonteay.security.dev-auth.jwt-secret:}") String configuredSecret,
            @Value("${bonteay.security.dev-auth.issuer:bonteay-dev}") String devIssuer,
            @Value("${bonteay.security.dev-auth.token-ttl-seconds:3600}") long tokenTtlSeconds,
            @Value("${bonteay.security.oidc.issuer-uri:}") String oidcIssuerUri,
            @Value("${bonteay.security.oidc.jwk-set-uri:}") String oidcJwksUri
    ) {
        this.devIssuer = devIssuer;
        this.tokenTtlSeconds = tokenTtlSeconds;
        this.oidcIssuerUri = sanitizeUrl(oidcIssuerUri);
        this.oidcJwksUri = sanitizeUrl(oidcJwksUri);

        byte[] secretBytes;
        if (configuredSecret != null && configuredSecret.trim().length() >= 32) {
            secretBytes = configuredSecret.trim().getBytes(StandardCharsets.UTF_8);
        } else {
            secretBytes = new byte[32];
            new SecureRandom().nextBytes(secretBytes);
            log.info("Generated ephemeral HS256 secret for dev-mode local auth (set DEV_JWT_SECRET for persistence across restarts)");
        }
        this.devSecretKey = new SecretKeySpec(secretBytes, "HmacSHA256");
    }

    @Bean
    public JwtDecoder jwtDecoder() {
        NimbusJwtDecoder devDecoder = NimbusJwtDecoder.withSecretKey(devSecretKey)
                .macAlgorithm(MacAlgorithm.HS256)
                .build();
        OAuth2TokenValidator<Jwt> devValidator = new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(devIssuer)
        );
        devDecoder.setJwtValidator(devValidator);

        // Eagerly attempt once at startup (non-fatal; retries lazily on incoming requests if unavailable)
        getOrInitOidcDecoder();

        return token -> {
            // Try real AngkorGate OIDC decoder first when configured
            JwtDecoder oidcDecoder = getOrInitOidcDecoder();
            if (oidcDecoder != null) {
                try {
                    return oidcDecoder.decode(token);
                } catch (JwtException oidcEx) {
                    logJwtDecodeFailure(token, oidcEx);
                }
            }
            return devDecoder.decode(token);
        };
    }

    public boolean isOidcConfigured() {
        return !oidcIssuerUri.isEmpty() || !oidcJwksUri.isEmpty();
    }

    public boolean isOidcDecoderReady() {
        return oidcDecoderRef.get() != null;
    }

    private JwtDecoder getOrInitOidcDecoder() {
        JwtDecoder existing = oidcDecoderRef.get();
        if (existing != null) {
            return existing;
        }
        if (!isOidcConfigured()) {
            return null;
        }
        long now = System.currentTimeMillis();
        long prev = lastOidcInitAttemptMs.get();
        if (prev > 0 && now - prev < RETRY_COOLDOWN_MS) {
            return null;
        }
        if (!lastOidcInitAttemptMs.compareAndSet(prev, now)) {
            return oidcDecoderRef.get();
        }
        JwtDecoder built = buildOptionalOidcDecoder();
        if (built != null) {
            oidcDecoderRef.compareAndSet(null, built);
        }
        return oidcDecoderRef.get();
    }

    private JwtDecoder buildOptionalOidcDecoder() {
        try {
            if (!oidcJwksUri.isEmpty()) {
                NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(oidcJwksUri).build();
                if (!oidcIssuerUri.isEmpty()) {
                    decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(oidcIssuerUri));
                }
                log.info("Dev mode configured with AngkorGate JWKS endpoint: {} (issuer={})", oidcJwksUri, oidcIssuerUri);
                return decoder;
            }
            if (!oidcIssuerUri.isEmpty()) {
                try {
                    JwtDecoder decoder = JwtDecoders.fromIssuerLocation(oidcIssuerUri);
                    log.info("Dev mode configured with AngkorGate OIDC issuer: {}", oidcIssuerUri);
                    return decoder;
                } catch (Exception discoveryEx) {
                    // Fallback directly to standard AngkorGate /jwks path when discovery fails transiently
                    String derivedJwks = oidcIssuerUri + "/jwks";
                    log.warn("OIDC discovery failed for {} ({}); falling back to JWKS URI {}",
                            oidcIssuerUri, discoveryEx.getMessage(), derivedJwks);
                    NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(derivedJwks).build();
                    decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(oidcIssuerUri));
                    return decoder;
                }
            }
        } catch (Exception ex) {
            log.warn("Could not initialize AngkorGate OIDC decoder in dev mode ({}). Will retry lazily on next request.", ex.getMessage());
        }
        return null;
    }

    private void logJwtDecodeFailure(String token, JwtException ex) {
        // Log ONLY non-sensitive metadata (never log raw token value)
        String meta = "unknown";
        if (token != null) {
            String[] parts = token.split("\\.");
            meta = "segments=" + parts.length;
            if (parts.length == 3) {
                try {
                    String header = new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8);
                    String payload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
                    String iss = extractJsonString(payload, "iss");
                    String alg = extractJsonString(header, "alg");
                    String kid = extractJsonString(header, "kid");
                    meta += ", alg=" + alg + ", kid=" + kid + ", iss=" + iss + ", expectedIss=" + oidcIssuerUri;
                } catch (IllegalArgumentException ignored) {
                    meta += ", unparseable=true";
                }
            }
        }
        log.warn("AngkorGate OIDC JWT decode failed ({}): {}", meta, ex.getMessage());
    }

    private static String extractJsonString(String json, String key) {
        java.util.regex.Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : "?";
    }

    private static String sanitizeUrl(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        String fixed = DUPLICATE_SCHEME.matcher(trimmed).replaceFirst("$1://");
        if (!fixed.equals(trimmed)) {
            log.warn("Fixed malformed duplicate scheme in OIDC URL: '{}' -> '{}'", trimmed, fixed);
        }
        return fixed.replaceAll("/+$", "");
    }

    public String mintDevToken(String sub, String email, List<String> roles) {
        try {
            Instant now = Instant.now();
            Instant exp = now.plusSeconds(tokenTtlSeconds);

            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .issuer(devIssuer)
                    .subject(sub)
                    .claim("email", email)
                    .claim("roles", roles)
                    .claim("https://angkorgate.com/roles", roles)
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(exp))
                    .build();

            SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
            jwt.sign(new MACSigner(devSecretKey));
            return jwt.serialize();
        } catch (JOSEException ex) {
            throw new IllegalStateException("Failed to sign dev JWT", ex);
        }
    }

    public long getTokenTtlSeconds() {
        return tokenTtlSeconds;
    }

    public String getDevIssuer() {
        return devIssuer;
    }

    public static String deriveDeterministicSub(String email) {
        String clean = email.trim().toLowerCase();
        String encoded = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(clean.getBytes(StandardCharsets.UTF_8));
        return "dev-user-" + encoded;
    }
}
