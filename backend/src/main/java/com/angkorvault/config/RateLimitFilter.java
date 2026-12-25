package com.angkorvault.config;

import com.angkorvault.service.CryptoPayloadValidator;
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

    @Value("${angkorvault.rate-limit.share-read-per-minute:60}")
    private int shareReadLimit;

    @Value("${angkorvault.rate-limit.default-per-minute:120}")
    private int defaultLimit;

    private final Map<String, WindowCounter> counters = new ConcurrentHashMap<>();

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String path = request.getRequestURI();
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())
                || path.startsWith("/actuator/")
                || path.equals("/api/v1/health")) {
            filterChain.doFilter(request, response);
            return;
        }

        boolean isPublicShareRead = "GET".equalsIgnoreCase(request.getMethod())
                && path.startsWith("/api/v1/share/")
                && !path.equals("/api/v1/share/mine");

        int limit = isPublicShareRead ? shareReadLimit : defaultLimit;
        String ip = CryptoPayloadValidator.extractClientIp(request);
        String bucketKey = (isPublicShareRead ? "share:" : "api:") + ip;

        long now = System.currentTimeMillis();
        WindowCounter counter = counters.compute(bucketKey, (k, existing) -> {
            if (existing == null || now - existing.windowStart >= WINDOW_MILLIS) {
                return new WindowCounter(now);
            }
            return existing;
        });

        int current = counter.count.incrementAndGet();
        int remaining = Math.max(0, limit - current);
        response.setHeader("X-RateLimit-Remaining", String.valueOf(remaining));

        if (current > limit) {
            response.setStatus(429);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write(
                    "{\"status\":429,\"error\":\"Too Many Requests\",\"message\":\"Rate limit exceeded. Try again shortly.\"}"
            );
            return;
        }

        // Occasional cleanup to bound map size
        if (counters.size() > 10_000) {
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
