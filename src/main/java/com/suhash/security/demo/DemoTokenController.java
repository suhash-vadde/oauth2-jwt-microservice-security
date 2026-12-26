package com.suhash.security.demo;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.context.annotation.Profile;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * DEMO ONLY token issuer (see {@link DemoJwtConfig}). No password check —
 * it exists so a reviewer can exercise the authorisation rules in one curl.
 * In a real system this endpoint is your IdP's authorization/token endpoint,
 * with user authentication, MFA, consent, PKCE, and audit trails.
 *
 * <p>Sample users:
 * <ul>
 *   <li>{@code alice} — ROLE_USER, scope orders.read (read-only)</li>
 *   <li>{@code bob} — ROLE_USER, scopes orders.read + orders.write</li>
 *   <li>{@code admin} — ROLE_USER + ROLE_ADMIN, scopes orders.read + orders.write</li>
 * </ul>
 * Claims intentionally mimic Keycloak's shape ({@code realm_access},
 * {@code resource_access}) so the same converter code path runs in both modes.
 */
@RestController
@Profile("demo")
@RequestMapping("/demo")
public class DemoTokenController {

    private static final Duration TOKEN_TTL = Duration.ofMinutes(15);

    private final JwtEncoder jwtEncoder;

    public DemoTokenController(JwtEncoder jwtEncoder) {
        this.jwtEncoder = jwtEncoder;
    }

    private record DemoUser(List<String> roles, String scope) {
    }

    private static final Map<String, DemoUser> USERS = Map.of(
            "alice", new DemoUser(List.of("USER"), "orders.read"),
            "bob", new DemoUser(List.of("USER"), "orders.read orders.write"),
            "admin", new DemoUser(List.of("USER", "ADMIN"), "orders.read orders.write"));

    public record TokenRequest(@NotBlank String username) {
    }

    public record TokenResponse(String accessToken, String tokenType, long expiresInSeconds,
                                String username, List<String> roles, String scope, String warning) {
    }

    @GetMapping("/users")
    public Map<String, Object> users() {
        return Map.of(
                "warning", "Demo profile only. Never enable in production.",
                "users", USERS.keySet().stream().sorted().toList(),
                "usage", "POST /demo/token {\"username\":\"alice\"}");
    }

    @PostMapping("/token")
    public TokenResponse token(@Valid @RequestBody TokenRequest request) {
        DemoUser user = USERS.get(request.username());
        if (user == null) {
            throw new IllegalArgumentException(
                    "Unknown demo user '" + request.username() + "'. Try alice, bob, or admin.");
        }

        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(DemoJwtConfig.DEMO_ISSUER)
                .subject(request.username())
                .audience(List.of("orders-api"))
                .issuedAt(now)
                .expiresAt(now.plus(TOKEN_TTL))
                .id(UUID.randomUUID().toString())
                .claim("preferred_username", request.username())
                .claim("email", request.username() + "@example.com")
                .claim("scope", user.scope())
                .claim("realm_access", Map.of("roles", user.roles()))
                .claim("resource_access", Map.of("orders-api", Map.of("roles", user.roles())))
                .build();

        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256)
                .keyId(DemoJwtConfig.DEMO_KEY_ID)
                .build();
        String token = jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();

        return new TokenResponse(token, "Bearer", TOKEN_TTL.toSeconds(),
                request.username(), user.roles(), user.scope(),
                "Demo token signed with an ephemeral in-memory key. Demo profile only.");
    }
}
