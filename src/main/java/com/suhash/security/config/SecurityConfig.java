package com.suhash.security.config;

import com.suhash.security.audit.AuditLoggingFilter;
import com.suhash.security.error.SecurityProblemDetailHandler;
import com.suhash.security.ratelimit.RateLimitFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Resource-server security: this service never issues tokens (except in the
 * local {@code demo} profile) and never sees passwords. It validates Bearer
 * JWTs minted by an identity provider and authorises per request.
 *
 * <p>Defence in depth, three layers:
 * <ol>
 *   <li><b>HTTP rules</b> here — coarse route protection (public / authenticated / admin).</li>
 *   <li><b>Method security</b> ({@code @PreAuthorize} on services) — fine-grained
 *       scope checks that hold even if a route is added or renamed.</li>
 *   <li><b>Ownership checks</b> in the service — a valid token for user A must
 *       not read user B's order (the IDOR / broken-object-level-authorisation
 *       class of bug).</li>
 * </ol>
 *
 * <p>Stateless + CSRF-disabled is correct for a Bearer-token API: there is no
 * session cookie for a browser to ride on. (If tokens ever move into cookies,
 * CSRF protection and SameSite become mandatory again.)
 */
@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    @Bean
    JwtAuthenticationConverter jwtAuthenticationConverter(SecurityProperties properties) {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(
                new JwtAuthoritiesConverter(properties.clientId()));
        // Human-readable principal name; Spring falls back to "sub" when absent.
        converter.setPrincipalClaimName("preferred_username");
        return converter;
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http,
                                            JwtAuthenticationConverter jwtConverter,
                                            SecurityProperties properties,
                                            SecurityProblemDetailHandler problemHandler)
            throws Exception {
        http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/public/**", "/actuator/health", "/actuator/info", "/error")
                        .permitAll()
                        // Bean only exists in the demo profile; in production
                        // there is no controller here, so this is a plain 404.
                        .requestMatchers("/demo/**").permitAll()
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())
                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(jwtConverter))
                        .authenticationEntryPoint(problemHandler)
                        .accessDeniedHandler(problemHandler))
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(problemHandler)
                        .accessDeniedHandler(problemHandler))
                // Audit wraps authentication + rate limiting so invalid-token
                // 401s and 429s are audited too (it reads the subject after
                // the chain returns, once authentication has populated it).
                // Rate limiting runs after Bearer authentication so buckets
                // key on the token subject.
                .addFilterBefore(new AuditLoggingFilter(), BearerTokenAuthenticationFilter.class)
                .addFilterAfter(new RateLimitFilter(properties.rateLimit()),
                        BearerTokenAuthenticationFilter.class);
        return http.build();
    }
}
