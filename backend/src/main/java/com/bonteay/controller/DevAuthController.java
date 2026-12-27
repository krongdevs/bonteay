package com.bonteay.controller;

import com.bonteay.config.DevAuthConfig;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Set;

/**
 * Local dev-only token minter for running Bonteay end-to-end offline with SQLite.
 * Strictly disabled outside the `dev` profile or when `bonteay.security.dev-auth.enabled=false`.
 */
@RestController
@Profile("dev")
@ConditionalOnProperty(name = "bonteay.security.dev-auth.enabled", havingValue = "true")
@RequestMapping("/api/v1/dev")
public class DevAuthController {

    private static final Set<String> ALLOWED_DEV_ROLES = Set.of("USER", "ADMIN");

    private final DevAuthConfig devAuthConfig;
    private final String oidcIssuerUri;
    private final String oidcJwksUri;

    public DevAuthController(
            DevAuthConfig devAuthConfig,
            @Value("${bonteay.security.oidc.issuer-uri:}") String oidcIssuerUri,
            @Value("${bonteay.security.oidc.jwk-set-uri:}") String oidcJwksUri
    ) {
        this.devAuthConfig = devAuthConfig;
        this.oidcIssuerUri = oidcIssuerUri != null ? oidcIssuerUri.trim() : "";
        this.oidcJwksUri = oidcJwksUri != null ? oidcJwksUri.trim() : "";
    }

    @GetMapping("/status")
    public DevStatusResponse status() {
        boolean oidcConfigured = devAuthConfig.isOidcConfigured();
        return new DevStatusResponse(true, devAuthConfig.getDevIssuer(), oidcConfigured, devAuthConfig.isOidcDecoderReady(), "dev-sqlite");
    }

    @PostMapping("/token")
    public DevTokenResponse mintToken(@Valid @RequestBody DevTokenRequest request) {
        String email = request.email().trim().toLowerCase();
        String sub = DevAuthConfig.deriveDeterministicSub(email);

        List<String> roles = (request.roles() == null || request.roles().isEmpty())
                ? List.of("USER")
                : request.roles().stream()
                .map(r -> r == null ? "" : r.trim().toUpperCase())
                .filter(ALLOWED_DEV_ROLES::contains)
                .distinct()
                .toList();

        if (roles.isEmpty()) {
            roles = List.of("USER");
        }

        String token = devAuthConfig.mintDevToken(sub, email, roles);
        return new DevTokenResponse(token, "Bearer", devAuthConfig.getTokenTtlSeconds(), sub, email, roles, devAuthConfig.getDevIssuer());
    }

    public record DevStatusResponse(
            boolean devAuthEnabled,
            String issuer,
            boolean oidcConfigured,
            boolean oidcDecoderReady,
            String mode
    ) {
    }

    public record DevTokenRequest(
            @NotBlank(message = "email is required")
            @Email(message = "email must be valid")
            @Size(max = 320, message = "email is too long")
            String email,

            List<String> roles
    ) {
    }

    public record DevTokenResponse(
            String accessToken,
            String tokenType,
            long expiresIn,
            String sub,
            String email,
            List<String> roles,
            String issuer
    ) {
    }
}
