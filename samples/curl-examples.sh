#!/usr/bin/env bash
# Exercise the demo profile end to end.
# Start first:  docker compose up --build
#           or: mvn spring-boot:run -Dspring-boot.run.profiles=demo
set -euo pipefail
BASE="${BASE:-http://localhost:8080}"

token() {
  curl -s -X POST "$BASE/demo/token" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$1\"}" | sed -n 's/.*"accessToken":"\([^"]*\)".*/\1/p'
}

echo "== public endpoint, no token =="
curl -s "$BASE/public/ping"; echo

echo "== protected endpoint, no token (expect 401 Problem Details) =="
curl -s -i "$BASE/api/profile" | head -n 12; echo

ALICE=$(token alice); BOB=$(token bob); ADMIN=$(token admin)

echo "== alice profile (ROLE_USER, SCOPE_orders.read) =="
curl -s "$BASE/api/profile" -H "Authorization: Bearer $ALICE"; echo

echo "== alice reads her own order (200) =="
curl -s "$BASE/api/orders/ord-1001" -H "Authorization: Bearer $ALICE"; echo

echo "== alice reads bob's order (expect 403, ownership) =="
curl -s "$BASE/api/orders/ord-1002" -H "Authorization: Bearer $ALICE"; echo

echo "== alice tries to create an order (expect 403, read-only scope) =="
curl -s -X POST "$BASE/api/orders" -H "Authorization: Bearer $ALICE" \
  -H 'Content-Type: application/json' \
  -d '{"item":"Mouse","quantity":1,"amount":49.99}'; echo

echo "== bob creates an order (201, has orders.write) =="
curl -s -X POST "$BASE/api/orders" -H "Authorization: Bearer $BOB" \
  -H 'Content-Type: application/json' \
  -d '{"item":"Mouse","quantity":1,"amount":49.99}'; echo

echo "== alice hits admin endpoint (expect 403) =="
curl -s "$BASE/api/admin/users" -H "Authorization: Bearer $ALICE"; echo

echo "== admin lists users (200) =="
curl -s "$BASE/api/admin/users" -H "Authorization: Bearer $ADMIN"; echo
