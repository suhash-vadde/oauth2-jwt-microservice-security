package com.suhash.security.config;

import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class JwtAuthoritiesConverterTest {

    private final JwtAuthoritiesConverter converter = new JwtAuthoritiesConverter("orders-api");

    private Jwt.Builder baseJwt() {
        return Jwt.withTokenValue("test-token")
                .header("alg", "RS256")
                .subject("alice");
    }

    private List<String> authorities(Jwt jwt) {
        return converter.convert(jwt).stream().map(GrantedAuthority::getAuthority).toList();
    }

    @Test
    void mapsSpaceDelimitedScopeClaim() {
        Jwt jwt = baseJwt().claim("scope", "orders.read orders.write").build();
        assertThat(authorities(jwt))
                .containsExactlyInAnyOrder("SCOPE_orders.read", "SCOPE_orders.write");
    }

    @Test
    void mapsScpListClaim() {
        Jwt jwt = baseJwt().claim("scp", List.of("orders.read")).build();
        assertThat(authorities(jwt)).containsExactly("SCOPE_orders.read");
    }

    @Test
    void mapsKeycloakRealmAndClientRoles() {
        Jwt jwt = baseJwt()
                .claim("realm_access", Map.of("roles", List.of("USER", "ADMIN")))
                .claim("resource_access", Map.of(
                        "orders-api", Map.of("roles", List.of("SUPPORT")),
                        // Roles minted for a different client must be ignored.
                        "billing-ui", Map.of("roles", List.of("BILLING_ADMIN"))))
                .build();
        assertThat(authorities(jwt))
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN", "ROLE_SUPPORT")
                .doesNotContain("ROLE_BILLING_ADMIN");
    }

    @Test
    void mapsFlatRolesAndGroupsAndNormalises() {
        Jwt jwt = baseJwt()
                .claim("roles", List.of("ROLE_user", "order-manager"))
                .claim("groups", List.of("/support"))
                .build();
        assertThat(authorities(jwt))
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_ORDER_MANAGER", "ROLE_SUPPORT");
    }

    @Test
    void emptyClaimsYieldNoAuthorities() {
        assertThat(authorities(baseJwt().build())).isEmpty();
    }
}
