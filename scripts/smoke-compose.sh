#!/usr/bin/env bash
# Smoke test after: docker compose up -d --build --wait
set -euo pipefail
KEY="${CLAIX_API_KEY:-quickstart-key-change-me}"
BASE="${CLAIX_BASE:-http://127.0.0.1:8787}"
auth=(-H "x-api-key: $KEY" -H "content-type: application/json")

curl -fsS "$BASE/health" | grep -q '"ok":true'
curl -fsS "$BASE/status" "${auth[@]}" | grep -q '"version"'

check() { curl -fsS "$BASE/check-sql" "${auth[@]}" -d "{\"sql\":\"$1\"}"; }
check "delete from orders" | grep -q not_permitted
check "delete from orders where id = 2" | grep -q '"allowed":true'

ask() { curl -fsS "$BASE/retrieve/$1" "${auth[@]}" -d "$2"; }
ask shop '{"route":"order-status","variables":{"order_id":3}}' | grep -q Initech
ask acme-portal '{"route":"order-status","variables":{"order_id":3}}' | grep -q '"rows":\[\]'

check "delete from customers where id = 3" | grep -q '"allowed":false'

curl -fsS "$BASE/mcp" -H "authorization: Bearer $KEY" -H "content-type: application/json" \
  -H "accept: application/json" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | grep -q claix_guard_check

echo "smoke ok"