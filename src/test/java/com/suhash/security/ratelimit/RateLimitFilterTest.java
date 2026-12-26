package com.suhash.security.ratelimit;

import com.suhash.security.config.SecurityProperties;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class RateLimitFilterTest {

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void allowsBurstUpToCapacityThenReturns429ProblemDetail() throws Exception {
        RateLimitFilter filter = new RateLimitFilter(
                new SecurityProperties.RateLimit(2, 2, Duration.ofMinutes(1)));
        AtomicInteger downstreamCalls = new AtomicInteger();
        FilterChain chain = (req, res) -> downstreamCalls.incrementAndGet();

        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("alice", null, List.of()));

        for (int i = 0; i < 2; i++) {
            MockHttpServletResponse response = new MockHttpServletResponse();
            filter.doFilter(new MockHttpServletRequest("GET", "/api/orders"), response, chain);
            assertThat(response.getStatus()).isEqualTo(200);
        }

        MockHttpServletResponse throttled = new MockHttpServletResponse();
        filter.doFilter(new MockHttpServletRequest("GET", "/api/orders"), throttled, chain);

        assertThat(downstreamCalls).hasValue(2);
        assertThat(throttled.getStatus()).isEqualTo(429);
        assertThat(throttled.getContentType()).contains("application/problem+json");
        assertThat(throttled.getHeader("Retry-After")).isNotNull();
        assertThat(throttled.getContentAsString()).contains("Too Many Requests");
    }

    @Test
    void bucketsArePerSubject() throws Exception {
        RateLimitFilter filter = new RateLimitFilter(
                new SecurityProperties.RateLimit(1, 1, Duration.ofMinutes(1)));
        FilterChain chain = (req, res) -> { };

        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("alice", null, List.of()));
        filter.doFilter(new MockHttpServletRequest("GET", "/api/orders"),
                new MockHttpServletResponse(), chain);

        // Bob has his own bucket: alice exhausting hers must not throttle him.
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("bob", null, List.of()));
        MockHttpServletResponse bobResponse = new MockHttpServletResponse();
        filter.doFilter(new MockHttpServletRequest("GET", "/api/orders"), bobResponse, chain);
        assertThat(bobResponse.getStatus()).isEqualTo(200);
    }

    @Test
    void healthEndpointIsNeverThrottled() throws Exception {
        RateLimitFilter filter = new RateLimitFilter(
                new SecurityProperties.RateLimit(1, 1, Duration.ofMinutes(1)));
        AtomicInteger downstreamCalls = new AtomicInteger();
        FilterChain chain = (req, res) -> downstreamCalls.incrementAndGet();

        for (int i = 0; i < 5; i++) {
            filter.doFilter(new MockHttpServletRequest("GET", "/actuator/health"),
                    new MockHttpServletResponse(), chain);
        }
        assertThat(downstreamCalls).hasValue(5);
    }
}
