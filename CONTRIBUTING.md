# Contributing

Thanks for looking. This is a portfolio/demo project, but issues and pull
requests are welcome.

## Getting started

```bash
# Java 21 + Maven 3.9+
mvn test                                             # unit + MockMvc/JWT tests
mvn spring-boot:run -Dspring-boot.run.profiles=demo  # local demo mode
# or: docker compose up --build
```

## Ground rules

- **Never commit secrets or private keys.** The demo profile generates
  ephemeral keys at startup precisely so no test key lives in git. Keep it
  that way.
- **The `demo` profile must stay demo-only.** Anything that weakens the
  non-demo path (issuer/audience validation, fail-closed startup) needs a
  very good reason, explained in the PR.
- **New endpoints need authorisation tests** — at minimum: no token → 401,
  wrong role/scope → 403, happy path → 2xx. Ownership-sensitive endpoints
  also need a "valid token, someone else's object" → 403 test.
- Keep error responses in RFC 9457 Problem Details shape.
- No fake benchmarks or metrics in docs; if you add a number, show how it
  was measured.

## Pull requests

1. Fork, branch, make the change, run `mvn verify`.
2. Describe the security implication of the change, not just the mechanics.
3. Keep PRs small and focused.
