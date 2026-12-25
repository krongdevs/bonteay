package com.angkorvault.config;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Extracts RBAC role claims emitted by AngkorGate OIDC tokens (roles, https://angkorgate.com/roles,
 * app_roles, groups) and maps them to Spring Security ROLE_* authorities.
 */
public class JwtRoleConverter implements Converter<Jwt, Collection<GrantedAuthority>> {

    private static final List<String> ROLE_CLAIM_KEYS = List.of(
            "roles",
            "https://angkorgate.com/roles",
            "groups"
    );

    private static final List<String> APP_ROLE_CLAIM_KEYS = List.of(
            "app_roles",
            "https://angkorgate.com/app_roles"
    );

    @Override
    public Collection<GrantedAuthority> convert(Jwt jwt) {
        return extractRoleNames(jwt).stream()
                .map(role -> (GrantedAuthority) new SimpleGrantedAuthority("ROLE_" + role))
                .toList();
    }

    public static List<String> extractRoleNames(Jwt jwt) {
        if (jwt == null) {
            return List.of();
        }
        Set<String> normalized = new LinkedHashSet<>();
        for (String key : ROLE_CLAIM_KEYS) {
            Object raw = jwt.getClaim(key);
            if (raw instanceof Collection<?> list) {
                for (Object item : list) {
                    addNormalized(normalized, item);
                }
            } else if (raw instanceof String single) {
                addNormalized(normalized, single);
            }
        }
        for (String key : APP_ROLE_CLAIM_KEYS) {
            Object raw = jwt.getClaim(key);
            if (raw instanceof Collection<?> list) {
                for (Object item : list) {
                    addNormalized(normalized, item);
                }
            } else if (raw instanceof Map<?, ?> map) {
                for (Object val : map.values()) {
                    if (val instanceof Collection<?> list) {
                        for (Object item : list) {
                            addNormalized(normalized, item);
                        }
                    } else {
                        addNormalized(normalized, val);
                    }
                }
            }
        }
        return List.copyOf(normalized);
    }

    private static void addNormalized(Set<String> target, Object item) {
        if (item == null) {
            return;
        }
        String value = item.toString().trim().toUpperCase().replace('-', '_').replace(' ', '_');
        if (value.startsWith("ROLE_")) {
            value = value.substring(5);
        }
        if (!value.isEmpty()) {
            target.add(value);
        }
    }
}
