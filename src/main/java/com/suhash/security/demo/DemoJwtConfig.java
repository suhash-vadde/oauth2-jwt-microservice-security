package com.suhash.security.demo;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.suhash.security.config.AudienceValidator;
import com.suhash.security.config.SecurityProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

/**
 * DEMO ONLY — active solely under the {@code demo} profile.
 *
 * <p>Generates an ephemeral RSA key pair at startup so the project runs with
 * zero external services: {@link DemoTokenController} signs tokens with the
 * private key, the resource server validates them with the public key —
 * exactly the asymmetric split a real IdP (Keycloak/Auth0/Entra) provides,
 * minus persistence, user authentication, and every other IdP duty.
 *
 * <p>Keys live only in memory and die with the process; tokens issued before
 * a restart stop validating. That is intentional: there is no test private
 * key checked into git for anyone to mint "valid" tokens with.
 *
 * <p><strong>Never enable the {@code demo} profile in production.</strong>
 * Anyone who can reach {@code POST /demo/token} can mint an admin token —
 * that is the whole point of a local demo and a critical vulnerability
 * anywhere else.
 */
@Configuration
@Profile("demo")
public class DemoJwtConfig {

    private static final Logger log = LoggerFactory.getLogger(DemoJwtConfig.class);

    public static final String DEMO_ISSUER = "https://demo.local/issuer";
    public static final String DEMO_KEY_ID = "demo-key-1";

    @Bean
    KeyPair demoKeyPair() throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keyPair = generator.generateKeyPair();
        log.warn("DEMO PROFILE ACTIVE: ephemeral JWT signing keys generated. "
                + "Anyone can mint demo tokens. Never run this profile in production.");
        return keyPair;
    }

    @Bean
    JwtEncoder jwtEncoder(KeyPair demoKeyPair) {
        RSAKey jwk = new RSAKey.Builder((RSAPublicKey) demoKeyPair.getPublic())
                .privateKey((RSAPrivateKey) demoKeyPair.getPrivate())
                .keyID(DEMO_KEY_ID)
                .build();
        JWKSource<SecurityContext> jwkSource =
                (selector, context) -> selector.select(new JWKSet(jwk));
        return new NimbusJwtEncoder(jwkSource);
    }

    @Bean
    JwtDecoder jwtDecoder(KeyPair demoKeyPair, SecurityProperties properties) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withPublicKey((RSAPublicKey) demoKeyPair.getPublic())
                .build();
        // Same validator chain as the real-IdP configuration, so demo
        // behaviour (issuer/audience/expiry) matches production behaviour.
        java.util.List<org.springframework.security.oauth2.core.OAuth2TokenValidator<
                org.springframework.security.oauth2.jwt.Jwt>> validators = new java.util.ArrayList<>();
        validators.add(new JwtTimestampValidator());
        validators.add(new JwtIssuerValidator(DEMO_ISSUER));
        if (properties.audience() != null && !properties.audience().isBlank()) {
            validators.add(new AudienceValidator(properties.audience()));
        }
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(validators));
        return decoder;
    }
}
