package com.suhash.security.ratelimit;

import com.suhash.security.config.SecurityProperties;
import com.suhash.security.error.ProblemResponses;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Per-subject token-bucket rate limiting, applied <em>after</em>
 * authentication so the bucket key is the token subject (stable identity),
 * falling back to client IP for anonymous traffic.
 *
 * <p>Why in the service at all, if the gateway rate-limits? Defence in depth
 * (zero trust): the gateway is the first line, but a misconfigured route or a
 * caller inside the network must not get unlimited access to a service.
 * Per-subject limits also stop one noisy tenant starving others behind a
 * shared gateway IP bucket.
 *
 * <p><strong>Honest limitation:</strong> buckets are in-memory, so limits are
 * per-instance. With N replicas the effective limit is ~N×. Production would
 * use a shared store (Redis + Lua / Bucket4j) or enforce strictly at the
 * gateway — see README "Production hardening".
 */
public class RateLimitFilter extends OncePerRequestFilter {

    private final SecurityProperties.RateLimit config;
    private final ConcurrentHashMap<String, TokenBucket> buckets = new ConcurrentHashMap<>();

    public RateLimitFilter(SecurityProperties.RateLimit config) {
        this.config = config;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // Health checks must never be throttled into looking like an outage.
        return request.getRequestURI().startsWith("/actuator/health");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        TokenBucket bucket = buckets.computeIfAbsent(bucketKey(request),
                k -> new TokenBucket(config.capacity(), config.refillTokens(),
                        config.refillPeriod().toNanos()));

        response.setHeader("X-RateLimit-Limit", String.valueOf(config.capacity()));
        if (bucket.tryConsume()) {
            response.setHeader("X-RateLimit-Remaining", String.valueOf(bucket.remaining()));
            chain.doFilter(request, response);
        } else {
            long retryAfterSeconds = Math.max(1, bucket.retryAfterSeconds());
            response.setHeader("Retry-After", String.valueOf(retryAfterSeconds));
            response.setHeader("X-RateLimit-Remaining", "0");
            ProblemResponses.write(response, 429, "Too Many Requests",
                    "Rate limit exceeded. Retry after " + retryAfterSeconds + " seconds.",
                    request.getRequestURI());
        }
    }

    private String bucketKey(HttpServletRequest request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.isAuthenticated()
                && !"anonymousUser".equals(auth.getPrincipal())) {
            return "sub:" + auth.getName();
        }
        // Note: behind a gateway, use the gateway-supplied client IP only if
        // the gateway is trusted to overwrite X-Forwarded-For; never trust a
        // client-supplied header directly.
        return "ip:" + request.getRemoteAddr();
    }

    /** Classic token bucket: burst up to capacity, steady refill thereafter. */
    static final class TokenBucket {
        private final int capacity;
        private final double refillTokensPerNano;
        private double tokens;
        private long lastRefillNanos;

        TokenBucket(int capacity, int refillTokens, long refillPeriodNanos) {
            this.capacity = capacity;
            this.tokens = capacity;
            this.refillTokensPerNano = (double) refillTokens / refillPeriodNanos;
            this.lastRefillNanos = System.nanoTime();
        }

        synchronized boolean tryConsume() {
            refill();
            if (tokens >= 1.0) {
                tokens -= 1.0;
                return true;
            }
            return false;
        }

        synchronized long remaining() {
            refill();
            return (long) tokens;
        }

        synchronized long retryAfterSeconds() {
            refill();
            double deficit = 1.0 - tokens;
            if (deficit <= 0) {
                return 0;
            }
            return (long) Math.ceil(deficit / refillTokensPerNano / 1_000_000_000.0);
        }

        private void refill() {
            long now = System.nanoTime();
            long elapsed = now - lastRefillNanos;
            if (elapsed > 0) {
                tokens = Math.min(capacity, tokens + elapsed * refillTokensPerNano);
                lastRefillNanos = now;
            }
        }
    }
}
