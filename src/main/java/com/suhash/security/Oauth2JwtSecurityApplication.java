package com.suhash.security;

import com.suhash.security.config.SecurityProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/**
 * OAuth2 / JWT microservice security demo.
 *
 * <p>Run modes (fail-closed: with neither, startup fails because no
 * {@code JwtDecoder} bean exists — the service never silently runs unsecured):
 * <ul>
 *   <li>{@code demo} profile — ephemeral in-memory RSA keys + a demo token
 *       endpoint. Local evaluation only, never production.</li>
 *   <li>Real IdP — set
 *       {@code SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_ISSUER_URI}
 *       (e.g. a Keycloak realm) and the service validates tokens against
 *       that issuer's JWKS.</li>
 * </ul>
 */
@SpringBootApplication
@EnableConfigurationProperties(SecurityProperties.class)
public class Oauth2JwtSecurityApplication {

    public static void main(String[] args) {
        SpringApplication.run(Oauth2JwtSecurityApplication.class, args);
    }
}
