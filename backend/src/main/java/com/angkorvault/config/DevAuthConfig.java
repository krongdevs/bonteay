package com.angkorvault.config;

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

/**
 * Dev-profile JWT decoder & local token minter.
 * Allows running AngkorVault completely offline with SQLite while still seamlessly validating
 * real AngkorGate OIDC RS256 tokens whenever OIDC_ISSUER_URI or OIDC_JWKS_URI is configured.
 * Strictly inactive outside the `dev` Spring profile.
 */
@Configuration
@Profile("dev")
public class DevAuthConfig {

    private static final Logger log = LoggerFactory.getLogger(DevAuthConfig.class);

    private final SecretKey devSecretKey;
    private final String devIssuer;
    private final long tokenTtlSeconds;
    private final String oidcIssuerUri;
    private final String oidcJwksUri;

    public DevAuthConfig(
            @Value("${angkorvault.security.dev-auth.jwt-secret:}") String configuredSecret,
            @Value("${angkorvault.security.dev-auth.issuer:angkorvault-dev}") String devIssuer,
            @Value("${angkorvault.security.dev-auth.token-ttl-seconds:3600}") long tokenTtlSeconds,
            @Value("${angkorvault.security.oidc.issuer-uri:}") String oidcIssuerUri,
            @Value("${angkorvault.security.oidc.jwk-set-uri:}") String oidcJwksUri
    ) {
        this.devIssuer = devIssuer;
        this.tokenTtlSeconds = tokenTtlSeconds;
        this.oidcIssuerUri = oidcIssuerUri != null ? oidcIssuerUri.trim() : "";
        this.oidcJwksUri = oidcJwksUri != null ? oidcJwksUri.trim() : "";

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

        JwtDecoder oidcDecoder = buildOptionalOidcDecoder();

        return token -> {
            // Try real AngkorGate OIDC decoder first when configured
            if (oidcDecoder != null) {
                try {
                    return oidcDecoder.decode(token);
                } catch (JwtException oidcEx) {
                    int parts = token == null ? 0 : token.split("\\.").length;
                    log.warn("AngkorGate OIDC JWT decode failed (segments={}): {}", parts, oidcEx.getMessage());
                }
            }
            return devDecoder.decode(token);
        };
    }

    private JwtDecoder buildOptionalOidcDecoder() {
        try {
            if (!oidcJwksUri.isEmpty()) {
                NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(oidcJwksUri).build();
                if (!oidcIssuerUri.isEmpty()) {
                    decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(oidcIssuerUri));
                }
                log.info("Dev mode configured with AngkorGate JWKS endpoint: {}", oidcJwksUri);
                return decoder;
            }
            if (!oidcIssuerUri.isEmpty()) {
                JwtDecoder decoder = JwtDecoders.fromIssuerLocation(oidcIssuerUri);
                log.info("Dev mode configured with AngkorGate OIDC issuer: {}", oidcIssuerUri);
                return decoder;
            }
        } catch (Exception ex) {
            log.warn("Could not initialize AngkorGate OIDC discovery in dev mode ({}). Local dev tokens remain available.", ex.getMessage());
        }
        return null;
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
