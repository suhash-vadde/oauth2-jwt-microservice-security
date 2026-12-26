package com.suhash.security.error;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

/**
 * Turns security failures into Problem Details instead of Spring's default
 * empty bodies / login redirects (useless for API clients):
 * <ul>
 *   <li>401 — no token, or token invalid/expired/wrong audience
 *       ("who are you? authenticate and retry")</li>
 *   <li>403 — authenticated, but role/scope is insufficient
 *       ("we know who you are; you still may not do this")</li>
 * </ul>
 * Details stay deliberately vague: never echo <em>why</em> a token failed to
 * an unauthenticated caller beyond the standard {@code WWW-Authenticate}
 * challenge that Spring already sets.
 */
@Component
public class SecurityProblemDetailHandler implements AuthenticationEntryPoint, AccessDeniedHandler {

    private static final Logger log = LoggerFactory.getLogger(SecurityProblemDetailHandler.class);

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException {
        log.debug("401 {} {}: {}", request.getMethod(), request.getRequestURI(), authException.getMessage());
        response.setHeader("WWW-Authenticate", "Bearer");
        ProblemResponses.write(response, HttpServletResponse.SC_UNAUTHORIZED,
                "Unauthorized",
                "A valid Bearer JWT is required to access this resource.",
                request.getRequestURI());
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
                       AccessDeniedException accessDeniedException) throws IOException {
        log.debug("403 {} {}", request.getMethod(), request.getRequestURI());
        ProblemResponses.write(response, HttpServletResponse.SC_FORBIDDEN,
                "Forbidden",
                "Your token does not carry the role or scope required for this resource.",
                request.getRequestURI());
    }
}
