package com.suhash.security.audit;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

/**
 * One structured audit line per request. Wraps authentication and rate
 * limiting, and reads the subject after the chain returns (once Bearer
 * authentication has populated the security context), so invalid-token 401s
 * and rate-limit 429s are audited as well as successful requests.
 *
 * <p>Rules that matter in production:
 * <ul>
 *   <li>Never log the {@code Authorization} header / token — a log line must
 *       not become a credential leak.</li>
 *   <li>Log the path, not the query string (query strings carry PII/secrets).</li>
 *   <li>Propagate or mint {@code X-Request-Id} and put it in the MDC so every
 *       log line of a request — and, forwarded downstream, of a whole call
 *       chain — can be correlated in the SIEM / log platform.</li>
 * </ul>
 * In production this logger would feed a dedicated audit sink (separate
 * appender, tamper-evident storage, retention policy), not stdout alone.
 */
public class AuditLoggingFilter extends OncePerRequestFilter {

    private static final Logger audit = LoggerFactory.getLogger("AUDIT");
    public static final String REQUEST_ID_HEADER = "X-Request-Id";

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        String requestId = request.getHeader(REQUEST_ID_HEADER);
        if (requestId == null || requestId.isBlank()) {
            requestId = UUID.randomUUID().toString();
        }
        MDC.put("requestId", requestId);
        response.setHeader(REQUEST_ID_HEADER, requestId);
        long startNanos = System.nanoTime();
        try {
            chain.doFilter(request, response);
        } finally {
            long durationMs = (System.nanoTime() - startNanos) / 1_000_000;
            audit.info("audit method={} path={} subject={} status={} durationMs={} requestId={}",
                    request.getMethod(),
                    request.getRequestURI(),
                    currentSubject(),
                    response.getStatus(),
                    durationMs,
                    requestId);
            MDC.remove("requestId");
        }
    }

    private String currentSubject() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()
                || "anonymousUser".equals(auth.getPrincipal())) {
            return "anonymous";
        }
        return auth.getName();
    }
}
