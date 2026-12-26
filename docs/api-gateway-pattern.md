# API gateway pattern — where security checks belong

A common interview / design-review question: *"If the gateway already
validates the JWT, why should each microservice validate it again?"*
Short answer: **zero trust**. The gateway is one enforcement point, not a
trust boundary. This service is built to be safe behind a gateway, beside a
gateway, or with no gateway at all.

## Division of labour

| Concern | API gateway | This service |
|---|---|---|
| TLS termination, routing, request size limits | ✅ primary | — |
| Coarse rate limiting / IP allow-list / WAF | ✅ primary | per-subject limit as backstop |
| JWT signature / expiry check | ✅ early reject (cheap, protects backends from junk traffic) | ✅ **again, independently** |
| Issuer + audience validation | optional | ✅ audience is per-service; only the service knows its own value |
| Role / scope authorisation | coarse route rules at most | ✅ fine-grained (`@PreAuthorize`) |
| Object-level authorisation (ownership) | ❌ cannot know | ✅ only the service owns the data |
| Audit logging | edge access log | ✅ subject-level audit trail |

## Rules that keep the pattern honest

1. **Never trust identity headers from the network.** If the gateway strips
   the JWT and forwards `X-User-Id: alice`, anyone who can reach the service
   directly (another pod, a misconfigured ingress, SSRF) can forge that
   header. Either forward the original `Authorization` header and let the
   service validate it (what this project assumes), or use mTLS between
   gateway and service plus signed internal tokens — and still validate.
2. **Propagate, don't re-mint casually.** Downstream calls should forward
   the caller's token (or use OAuth2 token exchange, RFC 8693, to get a
   down-scoped token with the next service's audience). A service that
   calls downstream with its own all-powerful service account destroys
   per-user authorisation and audit.
3. **Audience per service.** A token for `orders-api` should not work at
   `billing-api` even though both trust the same IdP. That is what
   `AudienceValidator` enforces here; the gateway cannot do this for you
   because the correct audience differs per route/backend.
4. **Short-lived access tokens, refresh at the edge.** Access tokens here
   live 15 minutes (demo) — revocation is mostly "wait for expiry", so keep
   TTLs short, validate `exp` with modest clock skew, and handle refresh
   tokens only in the client/BFF, never in microservices.
5. **Fail closed.** No issuer configured and no demo profile → this service
   refuses to start. A gateway misconfiguration must degrade to 401s, not
   to open endpoints.

## Request flow

```mermaid
sequenceDiagram
    actor User
    participant Client as Web / Mobile client
    participant IdP as Identity provider<br/>(Keycloak / Auth0 / Entra)
    participant GW as API gateway
    participant API as orders-api (this service)
    participant DB as Orders data

    User->>Client: sign in
    Client->>IdP: Authorization Code flow + PKCE
    IdP-->>Client: access token (JWT, aud=orders-api, 15 min) + refresh token
    Client->>GW: GET /api/orders/ord-1001<br/>Authorization: Bearer <JWT>
    GW->>GW: TLS, routing, coarse rate limit,<br/>early JWT signature check
    GW->>API: forward request + Authorization header unchanged
    API->>IdP: fetch JWKS (cached, refreshed on unknown kid)
    API->>API: validate signature, iss, aud, exp<br/>map claims → ROLE_* / SCOPE_*
    API->>API: @PreAuthorize scope check + ownership check
    API->>DB: read order
    API-->>Client: 200 order (or 401 / 403 / 429 Problem Details)
    Note over API: audit log: subject, path, status, request-id<br/>(never the token itself)
```

## Service-to-service calls

For machine-to-machine traffic with no end user, use the OAuth2
**client credentials** grant: each service gets its own client, its own
scopes (e.g. `orders.read` only), and tokens with the target service's
audience. The authorisation code in this project does not change — a
client-credentials token simply has no `preferred_username`, so the
principal falls back to `sub` (the client id), and ownership checks should
be designed with that in mind.
