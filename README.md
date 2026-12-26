# OAuth2 / JWT Microservice Security

A small, runnable Spring Boot service showing how I secure microservice APIs
the way production systems actually do it: an identity provider mints JWTs,
and **every service validates them itself** — signature, issuer, audience,
expiry — then authorises by role, by scope, and by object ownership.

**Stack:** Java 21 · Spring Boot 3.4 · Spring Security (OAuth2 Resource Server) ·
Keycloak (optional) · Docker Compose · JUnit 5 / MockMvc

> Portfolio demo by Suhash Vadde, Senior Java Developer (telecom, retail,
> banking). It is intentionally small and honest: no production users,
> traffic, or metrics are claimed. The patterns — JWT validation, claims
> mapping, method security, zero-trust service design — mirror API security
> work I have done professionally with OAuth2/JWT.

## The real problem

Split a monolith into microservices and the old "the login page checked the
password, so this request must be fine" model collapses:

- **Every service is an attack surface.** Internal network ≠ trusted network.
  A compromised pod, an SSRF bug, or a misconfigured ingress reaches your
  "internal-only" API directly. Zero trust means each service authenticates
  each request itself.
- **Tokens get replayed across services.** A JWT minted for a low-risk
  internal tool is signed by the same IdP as one for the payments API.
  Without audience validation, the low-risk token works at the high-risk API.
- **IdPs disagree on claim shapes.** Keycloak puts roles in
  `realm_access.roles`, Auth0 in a custom claim, Entra ID in `roles`, Okta in
  `groups`. Service code should see one clean vocabulary, not four.
- **"Authenticated" is not "authorised".** A valid token for user A reading
  user B's order (IDOR / broken object-level authorisation) is still a
  breach — and it is the most common API security bug class.
- **Security failures need API-shaped errors.** Redirects to a login page
  and empty 403 bodies break clients; so do leaked stack traces.

## What this repo demonstrates

| Concern | Implementation |
|---|---|
| JWT validation | Spring Security OAuth2 resource server; RS256 via IdP JWKS (`kid` selection, cached keys, rotation-safe) |
| Issuer + audience + expiry | Explicit validator chain (`JwtDecoderConfig`, `AudienceValidator`) |
| Claims → authorities | `JwtAuthoritiesConverter`: `scope`/`scp` → `SCOPE_*`, Keycloak realm/client roles, flat `roles`, `groups` → `ROLE_*` |
| Route authorisation | `SecurityConfig`: public / authenticated / `ROLE_ADMIN` areas, stateless, CSRF off for Bearer APIs |
| Method security | `@PreAuthorize` on the service layer (scope checks hold regardless of entry point) |
| Object-level authorisation | Ownership check — alice cannot read bob's order |
| Audit logging | One structured line per request (subject, path, status, request-id); tokens never logged |
| Rate limiting | Per-subject token bucket after auth; `429` + `Retry-After`; health checks exempt |
| Error shape | RFC 9457 Problem Details for 400/401/403/404/429 alike |
| Fail-closed startup | No issuer configured and no demo profile → the app refuses to start |
| Tests | MockMvc with **real signed JWTs** (demo profile) + converter/validator/rate-limit unit tests |

## Architecture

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
    API->>API: validate signature, iss, aud, exp<br/>map claims to ROLE_* / SCOPE_*
    API->>API: @PreAuthorize scope check + ownership check
    API->>DB: read order
    API-->>Client: 200 order (or 401 / 403 / 429 Problem Details)
    Note over API: audit log: subject, path, status, request-id<br/>(never the token itself)
```

The gateway does coarse, cheap checks; the service re-validates everything
that matters. Why both, and why identity headers like `X-User-Id` must never
be trusted from the network, is covered in
[docs/api-gateway-pattern.md](docs/api-gateway-pattern.md). Design decisions
and trade-offs: [docs/security-design.md](docs/security-design.md).

### Token claims mapping

| JWT claim | Example | Becomes |
|---|---|---|
| `scope` / `scp` | `"orders.read orders.write"` | `SCOPE_orders.read`, `SCOPE_orders.write` |
| `realm_access.roles` (Keycloak) | `["USER","ADMIN"]` | `ROLE_USER`, `ROLE_ADMIN` |
| `resource_access.orders-api.roles` | `["SUPPORT"]` | `ROLE_SUPPORT` (other clients' roles ignored) |
| `roles` (Auth0 / Entra) | `["order-manager"]` | `ROLE_ORDER_MANAGER` |
| `groups` (Okta / Entra) | `["/support"]` | `ROLE_SUPPORT` |
| `preferred_username` | `"alice"` | principal name (falls back to `sub`) |
| `aud` | `["orders-api"]` | must contain this service, else `401` |
| `iss` / `exp` | realm URL / timestamp | must match configured issuer / be unexpired |

**Roles vs scopes:** roles say who the user is; scopes say what *this token*
may do. Deleting an order requires both `ROLE_ADMIN` **and**
`SCOPE_orders.write`, so a read-only admin dashboard token cannot delete data.

### Endpoint authorisation matrix

| Endpoint | Anonymous | alice (`USER`, read) | bob (`USER`, read+write) | admin (`ADMIN`, read+write) |
|---|:-:|:-:|:-:|:-:|
| `GET /public/ping` | ✅ | ✅ | ✅ | ✅ |
| `GET /api/profile` | 401 | ✅ | ✅ | ✅ |
| `GET /api/orders/ord-1001` (alice's) | 401 | ✅ | 403 ownership | ✅ |
| `POST /api/orders` | 401 | 403 scope | ✅ 201 | ✅ 201 |
| `GET /api/admin/users` | 401 | 403 role | 403 role | ✅ |
| `DELETE /api/admin/orders/{id}` | 401 | 403 | 403 | ✅ 204 |

## Quickstart (demo mode, zero external services)

```bash
docker compose up --build
# or without Docker: mvn spring-boot:run -Dspring-boot.run.profiles=demo
```

> ⚠️ **Honest demo issuer.** The `demo` profile generates an **ephemeral RSA
> key pair in memory at startup** and exposes `POST /demo/token` so you can
> mint tokens for sample users with no password check. That is exactly the
> asymmetric sign/verify split a real IdP provides — and it is **only** for
> local evaluation. Anyone who can reach that endpoint can mint an admin
> token. There is no test private key in git, keys die with the process, and
> the profile must never be enabled in a deployed environment. Production
> mode (below) has no token endpoint at all and refuses to start without a
> real issuer.

```bash
# 1. Mint a demo token for alice (ROLE_USER, scope orders.read)
TOKEN=$(curl -s -X POST localhost:8080/demo/token \
  -H 'Content-Type: application/json' -d '{"username":"alice"}' \
  | sed -n 's/.*"accessToken":"\([^"]*\)".*/\1/p')

# 2. Who does the token say I am, and what did the claims map to?
curl -s localhost:8080/api/profile -H "Authorization: Bearer $TOKEN"
# {"subject":"alice","username":"alice","email":"alice@example.com",
#  "audience":["orders-api"],"authorities":["ROLE_USER","SCOPE_orders.read"]}

# 3. Alice reads her own order -> 200; bob's order -> 403 (ownership)
curl -s localhost:8080/api/orders/ord-1001 -H "Authorization: Bearer $TOKEN"
curl -s localhost:8080/api/orders/ord-1002 -H "Authorization: Bearer $TOKEN"

# 4. No token -> 401 Problem Details; alice on admin route -> 403
curl -s localhost:8080/api/profile
curl -s localhost:8080/api/admin/users -H "Authorization: Bearer $TOKEN"

# 5. bob has orders.write, admin has ROLE_ADMIN
#    (swap "alice" for "bob" / "admin" in step 1 and retry)
```

Full scripted tour: [`samples/curl-examples.sh`](samples/curl-examples.sh).
Sample users: `alice` (read-only), `bob` (read+write), `admin`
(`ROLE_ADMIN`, read+write). Demo tokens expire after 15 minutes.

## Quickstart (real IdP: Keycloak)

```bash
docker compose --profile keycloak up keycloak   # http://localhost:8081, admin/admin
mvn spring-boot:run -Dspring-boot.run.profiles=keycloak
```

This imports a `demo` realm (`keycloak/realm-demo.json`) with the same three
users (passwords `alice123` / `bob123` / `admin123`, local demo only), realm
roles `USER`/`ADMIN`, client scopes `orders.read`/`orders.write`, and an
audience mapper so tokens carry `aud=orders-api`. Get a token with the
password grant — **demo convenience only**; real clients use Authorization
Code + PKCE, and service-to-service calls use client credentials:

```bash
TOKEN=$(curl -s -X POST http://localhost:8081/realms/demo/protocol/openid-connect/token \
  -d grant_type=password -d client_id=orders-api \
  -d username=alice -d password=alice123 -d scope="orders.read" \
  | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
curl -s localhost:8080/api/profile -H "Authorization: Bearer $TOKEN"
```

Any OIDC provider works the same way — point the service at its issuer:

```bash
JWT_ISSUER_URI=https://your-tenant.auth0.com/ \
JWT_AUDIENCE=orders-api JWT_CLIENT_ID=orders-api \
java -jar target/oauth2-jwt-microservice-security-0.1.0.jar
```

## Tests

```bash
mvn test
```

- `SecurityIntegrationTest` — MockMvc against the real filter chain with
  **really signed** demo JWTs: 401 without/with garbage token, claims
  mapping, scope denials, ownership (IDOR) denial, admin role checks,
  validation errors as Problem Details. Also shows the `jwt()` mock
  post-processor style.
- `JwtAuthoritiesConverterTest` — every supported claim shape, including
  "roles minted for another client are ignored".
- `AudienceValidatorTest` — wrong-audience and missing-audience rejection.
- `RateLimitFilterTest` — burst allowance, 429 shape, per-subject buckets,
  health-endpoint exemption.

## Production hardening checklist

What I would add or verify before this pattern carries real traffic:

- [ ] **Demo profile unreachable in prod** — separate config/secret management per environment; alert if `demo` ever appears in a deployed profile list.
- [ ] **TLS everywhere**, HSTS at the edge; mTLS service-to-service if identity headers are ever forwarded.
- [ ] **Short access-token TTL** (5–15 min), refresh-token rotation + reuse detection in the client/BFF, PKCE for public clients.
- [ ] **Key rotation rehearsed** — IdP rotates signing keys; services pick up new `kid`s from JWKS without redeploy (verify in staging).
- [ ] **Audience per service** enforced everywhere; token exchange (RFC 8693) for down-scoped downstream calls instead of forwarding all-powerful tokens.
- [ ] **Ownership keyed on immutable `sub`**, not `preferred_username` (demo uses username for readability).
- [ ] **Distributed rate limiting** (Redis/Bucket4j or strict gateway limits) — in-memory buckets here are per-instance, a documented limitation.
- [ ] **Audit sink**: ship audit lines to tamper-evident storage with retention; alert on 401/403/429 spikes; never log tokens (already enforced).
- [ ] **Actuator locked down** — only `health`/`info` exposed here; keep `env`/`beans`/`heapdump` off or on a separate management port.
- [ ] **Dependency + image scanning** in CI (OWASP dependency-check / Trivy), pinned base images, non-root container (already), read-only filesystem.
- [ ] **Revocation story decided** — short TTLs vs opaque-token introspection, based on how fast access must die after offboarding.
- [ ] **Security tests in CI** for every new endpoint: no token → 401, wrong role/scope → 403, someone else's object → 403.

## Interview talking points

- **401 vs 403:** 401 = "authenticate (again)"; 403 = "authenticated, still
  not allowed". Mixing them up breaks client refresh logic — a client that
  refreshes on 403 loops forever.
- **Why validate at the service if the gateway already did?** Zero trust:
  the gateway is an enforcement point, not a trust boundary. Direct-to-service
  paths exist (other pods, SSRF, misrouted ingress), and only the service
  knows its own audience and object ownership.
- **Why audience validation?** Signature+issuer+expiry prove a trusted IdP
  minted the token; audience proves it was minted *for you*. Without it,
  tokens replay across services that share an IdP (confused deputy).
- **Roles vs scopes:** identity vs delegation. Require both for destructive
  operations so a read-only admin token can't delete.
- **JWT vs opaque tokens:** JWTs validate locally (no per-request IdP call,
  works during IdP blips until expiry) but can't be revoked instantly;
  opaque + introspection revokes instantly at the cost of latency and an
  IdP dependency per request. Short TTLs are the usual compromise.
- **Where do refresh tokens live?** Client/BFF only — never in a resource
  server, never in browser localStorage if you can avoid it (httpOnly
  cookie + CSRF defence, or BFF pattern).
- **CSRF disabled — is that safe?** For Bearer-header APIs yes: no ambient
  cookie credential exists for a malicious site to ride. Move tokens into
  cookies and CSRF/SameSite become mandatory again.
- **Clock skew:** validators allow ~60s; NTP discipline across services
  matters more than most people expect during incidents.
- **What breaks first at scale?** JWKS fetch stampedes on key rotation
  (cache + refresh-on-unknown-kid, which Spring does), and per-instance
  rate limits silently multiplying by replica count.

## Project layout

| Path | What it shows |
|---|---|
| `config/SecurityConfig.java` | Filter chain, route rules, stateless Bearer API setup |
| `config/JwtDecoderConfig.java` | Real-IdP validation: discovery, JWKS, issuer/audience/expiry validators |
| `config/JwtAuthoritiesConverter.java` | Claims → `ROLE_*` / `SCOPE_*` normalisation |
| `config/AudienceValidator.java` | Confused-deputy defence |
| `service/OrderService.java` | `@PreAuthorize` scope checks + ownership (IDOR) checks |
| `audit/AuditLoggingFilter.java` | Subject-level audit lines, request-id correlation |
| `ratelimit/RateLimitFilter.java` | Per-subject token bucket, 429 Problem Details |
| `error/` | RFC 9457 Problem Details for filter- and controller-layer failures |
| `demo/` | Demo-only ephemeral-key token issuer (never in production) |
| `keycloak/realm-demo.json` | Importable Keycloak realm: users, roles, scopes, audience mapper |
| `docs/` | Gateway pattern + security design notes |
| `src/test/...` | MockMvc/JWT integration tests + unit tests |

## Roadmap

- [ ] OpenAPI/Swagger UI with Bearer auth scheme (disabled in prod profile)
- [ ] Redis-backed distributed rate limiter variant
- [ ] Token-exchange (RFC 8693) downstream-call example
- [ ] Opaque-token introspection profile for instant-revocation comparison
- [ ] Testcontainers Keycloak integration test in CI

## License

MIT — see [LICENSE](LICENSE). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
