package com.suhash.security.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * Externalised security settings ({@code app.security.*} in application.yml).
 *
 * @param clientId  OAuth2 client whose {@code resource_access.<clientId>.roles}
 *                  claim is honoured (Keycloak style). Roles minted for other
 *                  clients are ignored.
 * @param audience  expected {@code aud} claim. Blank disables audience
 *                  validation (only for IdPs that do not emit {@code aud}).
 * @param rateLimit per-subject token-bucket settings.
 */
@ConfigurationProperties(prefix = "app.security")
public record SecurityProperties(String clientId, String audience, RateLimit rateLimit) {

    public SecurityProperties {
        if (rateLimit == null) {
            rateLimit = new RateLimit(60, 60, Duration.ofSeconds(60));
        }
    }

    /**
     * @param capacity     maximum burst size (bucket size)
     * @param refillTokens tokens added per refill period
     * @param refillPeriod refill period, e.g. {@code 60s}
     */
    public record RateLimit(int capacity, int refillTokens, Duration refillPeriod) {
    }
}
