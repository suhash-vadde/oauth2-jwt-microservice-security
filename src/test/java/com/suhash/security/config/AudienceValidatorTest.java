package com.suhash.security.config;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class AudienceValidatorTest {

    private final AudienceValidator validator = new AudienceValidator("orders-api");

    @Test
    void acceptsTokenMintedForThisService() {
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "RS256")
                .subject("alice").audience(List.of("orders-api")).build();
        assertThat(validator.validate(jwt).hasErrors()).isFalse();
    }

    @Test
    void rejectsTokenMintedForAnotherService() {
        // Same trusted issuer, wrong audience: the confused-deputy case.
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "RS256")
                .subject("alice").audience(List.of("billing-api")).build();
        assertThat(validator.validate(jwt).hasErrors()).isTrue();
    }

    @Test
    void rejectsTokenWithoutAudience() {
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "RS256").subject("alice").build();
        assertThat(validator.validate(jwt).hasErrors()).isTrue();
    }
}
