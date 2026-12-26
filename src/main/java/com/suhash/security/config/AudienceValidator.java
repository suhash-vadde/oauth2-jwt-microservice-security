package com.suhash.security.config;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Rejects tokens whose {@code aud} claim does not contain this service.
 *
 * <p>Signature + issuer + expiry checks prove "a trusted IdP minted this
 * token and it is still valid" — they do <em>not</em> prove the token was
 * minted <em>for us</em>. Without audience validation, a token issued for a
 * low-risk internal tool can be replayed against a high-risk API that trusts
 * the same issuer. Audience is the confused-deputy defence; each microservice
 * should expect its own audience value.
 */
public class AudienceValidator implements OAuth2TokenValidator<Jwt> {

    private final String expectedAudience;

    public AudienceValidator(String expectedAudience) {
        this.expectedAudience = expectedAudience;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        if (jwt.getAudience() != null && jwt.getAudience().contains(expectedAudience)) {
            return OAuth2TokenValidatorResult.success();
        }
        OAuth2Error error = new OAuth2Error(
                "invalid_token",
                "Required audience '" + expectedAudience + "' is missing",
                null);
        return OAuth2TokenValidatorResult.failure(error);
    }
}
