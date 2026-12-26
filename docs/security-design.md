# Security design notes

Decisions in this codebase, and the reasoning a reviewer should be able to
audit. (Gateway placement is covered in
[api-gateway-pattern.md](api-gateway-pattern.md).)

## Token validation chain

Every Bearer token passes, in order:

1. **Signature** — RS256 against the IdP's JWKS, selected by `kid`.
   Keys are cached and refreshed on unknown `kid`, so IdP key rotation
   needs no redeploy. `alg` confusion is prevented by pinning the decoder
   to RSA public keys (no `none`, no HMAC-with-public-key).
2. **Expiry / not-before** — `JwtTimestampValidator`, 60s default skew.
3. **Issuer** — token must come from *our* realm/tenant, not merely from
   *a* trusted-looking IdP.
4. **Audience** — token must have been minted *for this service*
   (`AudienceValidator`). This is the confused-deputy defence.
5. **Claims → authorities** — `JwtAuthoritiesConverter` normalises
   Keycloak/Auth0/Entra/Okta claim shapes into `ROLE_*` / `SCOPE_*`.

Any failure → `401` Problem Details with a `WWW-Authenticate: Bearer`
challenge. The response does not say *which* check failed; that detail
goes to debug logs only.

## Authorisation layers

| Layer | Where | Example |
|---|---|---|
| Route rules | `SecurityConfig` | `/api/admin/**` → `ROLE_ADMIN` |
| Method security | `@PreAuthorize` on services | `SCOPE_orders.write` to create |
| Object-level | service code | alice cannot read bob's order (IDOR) |

Roles vs scopes: roles describe the *user* (coarse, long-lived), scopes
describe what *this token* may do (delegated, short-lived). Destructive
operations require both (`ROLE_ADMIN` **and** `SCOPE_orders.write`), so a
read-only admin dashboard token cannot delete data.

## Principal name

`preferred_username` is used as the principal name for readable logs and
demo ownership, falling back to `sub`. **In production, key ownership and
audit identity on the immutable `sub` claim** — usernames get renamed and
recycled; `sub` does not.

## Rate limiting

Per-subject token bucket after authentication (IP fallback for anonymous),
`429` + `Retry-After` + `X-RateLimit-*` headers, health endpoint exempt.
In-memory buckets are per-instance — a known, documented limitation.
Production: shared store (Redis/Bucket4j) and/or strict gateway limits.

## Audit logging

One line per request: method, path (no query string), subject, status,
duration, request id. Never the token, never the `Authorization` header.
Admin mutations emit an additional `AUDIT-ADMIN` line. Production would
ship these to a tamper-evident audit sink with a retention policy, and
alert on spikes of 401/403/429.

## Error shape

RFC 9457 Problem Details everywhere — filter layer (401/403/429) and
controller layer (400/403/404) alike — so clients need one error parser
and no stack traces or framework internals leak (`include-stacktrace:
never`).

## What this demo deliberately does not do

- Issue tokens in production mode (that is the IdP's job) — the `demo`
  profile issuer is local-only, ephemeral-key, and loudly labelled.
- Token revocation / introspection: short TTLs are the mitigation;
  opaque-token introspection is the alternative when instant revocation
  is a hard requirement (at the cost of a network call per request).
- Refresh-token handling: belongs in the client/BFF, not a resource server.
- Persistence, multi-tenancy, field-level authorisation: out of scope for
  a focused security demo; the seams (service-layer checks) are where
  they would attach.
