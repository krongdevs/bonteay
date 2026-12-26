package com.bonteay.config;

import com.bonteay.service.CryptoPayloadValidator;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Lightweight fixed-window in-memory rate limiter for single-instance deployments and dev mode.
 * For multi-replica production deployments, enforce equivalent limits at API gateway or Redis.
 */
@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private static final long WINDOW_MILLIS = 60_000L;

    @Value("${bonteay.rate-limit.share-read-per-minute:30}")
    private int shareReadLimit;

    @Value("${bonteay.rate-limit.sensitive-write-per-minute:20}")
    private int sensitiveWriteLimit;

    @Value("${bonteay.rate-limit.scan-per-minute:15}")
    private int scanLimit;

    @Value("${bonteay.rate-limit.default-per-minute:120}")
    private int defaultLimit;

    private final Map<String, WindowCounter> counters = new ConcurrentHashMap<>();

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String path = request.getRequestURI();
        String method = request.getMethod();
        if ("OPTIONS".equalsIgnoreCase(method)
                || path.startsWith("/actuator/")
                || path.equals("/api/v1/health")) {
            filterChain.doFilter(request, response);
            return;
        }

        boolean isPublicShareRead = "GET".equalsIgnoreCase(method)
                && path.startsWith("/api/v1/share/")
                && !path.equals("/api/v1/share/mine");

        boolean isSensitiveWrite = "POST".equalsIgnoreCase(method) && (
                path.equals("/api/v1/profile/init")
                        || path.equals("/api/v1/share")
                        || path.equals("/api/v1/dev/token")
                        || path.startsWith("/api/v1/security/2fa/")
                        || path.matches("^/api/v1/vault/[^/]+/totp/.*$")
        );

        boolean isScanWrite = "POST".equalsIgnoreCase(method)
                && (path.equals("/api/v1/scanner/scan") || path.equals("/api/v1/files"));

        String bucketPrefix;
        int limit;
        if (isPublicShareRead) {
            bucketPrefix = "share:";
            limit = shareReadLimit;
        } else if (isScanWrite) {
            bucketPrefix = "scan:";
            limit = scanLimit;
        } else if (isSensitiveWrite) {
            bucketPrefix = "write:";
            limit = sensitiveWriteLimit;
        } else {
            bucketPrefix = "api:";
            limit = defaultLimit;
        }

        String ip = CryptoPayloadValidator.extractClientIp(request);
        String bucketKey = bucketPrefix + ip;

        long now = System.currentTimeMillis();
        WindowCounter counter = counters.compute(bucketKey, (k, existing) -> {
            if (existing == null || now - existing.windowStart >= WINDOW_MILLIS) {
                return new WindowCounter(now);
            }
            return existing;
        });

        int current = counter.count.incrementAndGet();
        int remaining = Math.max(0, limit - current);
        response.setHeader("X-RateLimit-Limit", String.valueOf(limit));
        response.setHeader("X-RateLimit-Remaining", String.valueOf(remaining));

        if (current > limit) {
            long retryAfterSec = Math.max(1L, (WINDOW_MILLIS - (now - counter.windowStart)) / 1000L);
            response.setHeader("Retry-After", String.valueOf(retryAfterSec));
            response.setStatus(429);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write(
                    "{\"status\":429,\"error\":\"Too Many Requests\",\"message\":\"Rate limit exceeded. Try again shortly.\"}"
            );
            return;
        }

        // Bound map size deterministically
        if (counters.size() > 5_000) {
            counters.entrySet().removeIf(e -> now - e.getValue().windowStart >= WINDOW_MILLIS * 2);
        }

        filterChain.doFilter(request, response);
    }

    private static final class WindowCounter {
        final long windowStart;
        final AtomicInteger count = new AtomicInteger(0);

        WindowCounter(long windowStart) {
            this.windowStart = windowStart;
        }
    }
}
