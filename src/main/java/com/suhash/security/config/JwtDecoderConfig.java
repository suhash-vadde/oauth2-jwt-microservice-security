package com.suhash.security.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.util.ArrayList;
import java.util.List;

/**
 * Real-IdP token validation (any profile except {@code demo}).
 *
 * <p>{@link JwtDecoders#fromIssuerLocation} performs OIDC discovery against
 * {@code <issuer>/.well-known/openid-configuration}, fetches the JWKS, and
 * caches/rotates signing keys by {@code kid} — key rotation at the IdP needs
 * no redeploy here. On top of signature verification we explicitly validate:
 * <ul>
 *   <li>expiry / not-before (with Spring's default 60s clock skew),</li>
 *   <li>issuer — the token really came from <em>our</em> realm/tenant,</li>
 *   <li>audience — the token was minted <em>for this service</em>
 *       (see {@link AudienceValidator}).</li>
 * </ul>
 *
 * <p>Activated only when an issuer URI is configured. With neither an issuer
 * nor the {@code demo} profile there is no {@link JwtDecoder} bean and
 * startup fails: fail-closed beats silently unsecured.
 */
@Configuration
@Profile("!demo")
public class JwtDecoderConfig {

    @Bean
    @ConditionalOnProperty(name = "spring.security.oauth2.resourceserver.jwt.issuer-uri")
    JwtDecoder jwtDecoder(
            @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuerUri,
            SecurityProperties properties) {
        if (issuerUri == null || issuerUri.isBlank()) {
            throw new IllegalStateException(
                    "No JWT issuer configured. Set JWT_ISSUER_URI to your IdP issuer "
                            + "(e.g. http://localhost:8081/realms/demo), activate the "
                            + "'keycloak' profile, or use the 'demo' profile for local "
                            + "evaluation only. Refusing to start unsecured.");
        }
        NimbusJwtDecoder decoder = JwtDecoders.fromIssuerLocation(issuerUri);

        List<OAuth2TokenValidator<Jwt>> validators = new ArrayList<>();
        validators.add(new JwtTimestampValidator());
        validators.add(new JwtIssuerValidator(issuerUri));
        if (properties.audience() != null && !properties.audience().isBlank()) {
            validators.add(new AudienceValidator(properties.audience()));
        }
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(validators));
        return decoder;
    }
}
