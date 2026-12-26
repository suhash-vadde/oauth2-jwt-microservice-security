package com.suhash.security.config;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Maps JWT claims to Spring Security authorities.
 *
 * <p>Real IdPs disagree on where roles live, so this converter normalises the
 * common shapes into one vocabulary the rest of the code can rely on:
 *
 * <pre>
 * scope / scp claim            "orders.read orders.write"  -&gt; SCOPE_orders.read, SCOPE_orders.write
 * roles claim                  ["USER"]                    -&gt; ROLE_USER
 * realm_access.roles (Keycloak)["ADMIN"]                   -&gt; ROLE_ADMIN
 * resource_access.&lt;client&gt;.roles                         -&gt; ROLE_&lt;role&gt;   (only for our clientId)
 * groups claim                 ["/support"]                -&gt; ROLE_SUPPORT
 * </pre>
 *
 * <p>Scopes answer "what may this token do?" (delegated, per-token);
 * roles answer "who is this user?" (coarse, per-identity). The API checks
 * both: e.g. deleting an order needs {@code ROLE_ADMIN} <em>and</em>
 * {@code SCOPE_orders.write}. Roles minted for a different client in
 * {@code resource_access} are deliberately ignored — a token issued for the
 * billing UI must not grant roles in the orders API.
 */
public class JwtAuthoritiesConverter implements Converter<Jwt, Collection<GrantedAuthority>> {

    private final String clientId;

    public JwtAuthoritiesConverter(String clientId) {
        this.clientId = clientId;
    }

    @Override
    public Collection<GrantedAuthority> convert(Jwt jwt) {
        Set<GrantedAuthority> authorities = new LinkedHashSet<>();

        // --- Scopes: "scope" (space-delimited string) or "scp" (string or list)
        addScopes(authorities, jwt.getClaim("scope"));
        addScopes(authorities, jwt.getClaim("scp"));

        // --- Flat roles claim (Auth0 custom claim, Entra ID "roles", ...)
        addRoles(authorities, jwt.getClaim("roles"));

        // --- Keycloak realm roles
        Map<String, Object> realmAccess = jwt.getClaimAsMap("realm_access");
        if (realmAccess != null) {
            addRoles(authorities, realmAccess.get("roles"));
        }

        // --- Keycloak client roles, only for this service's client
        Map<String, Object> resourceAccess = jwt.getClaimAsMap("resource_access");
        if (resourceAccess != null && clientId != null && !clientId.isBlank()) {
            Object client = resourceAccess.get(clientId);
            if (client instanceof Map<?, ?> clientMap) {
                addRoles(authorities, clientMap.get("roles"));
            }
        }

        // --- Groups (Okta / Entra ID): "/support" -> ROLE_SUPPORT
        Object groups = jwt.getClaim("groups");
        if (groups instanceof Collection<?> collection) {
            collection.forEach(g -> {
                if (g != null) {
                    String name = g.toString().replaceFirst("^/", "");
                    addRole(authorities, name);
                }
            });
        }

        return authorities;
    }

    private void addScopes(Set<GrantedAuthority> authorities, Object claim) {
        if (claim instanceof String text) {
            Arrays.stream(text.split("\\s+"))
                    .filter(s -> !s.isBlank())
                    .forEach(s -> authorities.add(new SimpleGrantedAuthority("SCOPE_" + s)));
        } else if (claim instanceof Collection<?> collection) {
            collection.forEach(s -> {
                if (s != null && !s.toString().isBlank()) {
                    authorities.add(new SimpleGrantedAuthority("SCOPE_" + s));
                }
            });
        }
    }

    private void addRoles(Set<GrantedAuthority> authorities, Object claim) {
        if (claim instanceof Collection<?> collection) {
            collection.forEach(r -> {
                if (r != null) {
                    addRole(authorities, r.toString());
                }
            });
        } else if (claim instanceof String text && !text.isBlank()) {
            Arrays.stream(text.split("[,\\s]+"))
                    .filter(s -> !s.isBlank())
                    .forEach(s -> addRole(authorities, s));
        }
    }

    private void addRole(Set<GrantedAuthority> authorities, String role) {
        String normalised = role.trim().toUpperCase().replace('-', '_').replace(' ', '_');
        if (normalised.startsWith("ROLE_")) {
            normalised = normalised.substring("ROLE_".length());
        }
        if (!normalised.isBlank()) {
            authorities.add(new SimpleGrantedAuthority("ROLE_" + normalised));
        }
    }

    /** Convenience for tests / logging: authority names as a sorted list. */
    public static List<String> names(Collection<? extends GrantedAuthority> authorities) {
        return authorities.stream().map(GrantedAuthority::getAuthority).sorted().toList();
    }
}
