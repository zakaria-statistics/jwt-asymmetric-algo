#!/usr/bin/env bash
set -euo pipefail

# --------------------------------------------
# test.sh - Minimal end-to-end test:
# Auth (register/login) + API (RBAC)
#
# Requirements:
# - curl
# - optional: jq
# --------------------------------------------

AUTH_BASE="${AUTH_BASE:-http://localhost:3001}"
API_BASE="${API_BASE:-http://localhost:3002}"

TS="$(date +%s)"
USER_EMAIL="user_${TS}@example.com"
MOD_EMAIL="mod_${TS}@example.com"
ADMIN_EMAIL="admin_${TS}@example.com"

USER_PASS="User@123"
MOD_PASS="Mod@123"
ADMIN_PASS="Admin@123"

has_jq() { command -v jq >/dev/null 2>&1; }

pretty() {
  local json="$1"
  if has_jq; then
    echo "$json" | jq .
  else
    echo "$json"
  fi
}

extract_token() {
  local json="$1"
  if has_jq; then
    echo "$json" | jq -r '.access_token // empty'
  else
    echo "$json" \
      | grep -o '"access_token"[[:space:]]*:[[:space:]]*"[^"]*"' \
      | head -n1 \
      | sed 's/.*"access_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/'
  fi
}

section() {
  echo
  echo "==> $1"
}

# --------- small wrappers ----------
register() {
  local email="$1" pass="$2" role="${3:-}"
  if [[ -n "$role" ]]; then
    curl -s -X POST "$AUTH_BASE/auth/register" \
      -H "Content-Type: application/json" \
      -d "{\"email\":\"$email\",\"password\":\"$pass\",\"role\":\"$role\"}"
  else
    curl -s -X POST "$AUTH_BASE/auth/register" \
      -H "Content-Type: application/json" \
      -d "{\"email\":\"$email\",\"password\":\"$pass\"}"
  fi
}

login() {
  local email="$1" pass="$2"
  curl -s -X POST "$AUTH_BASE/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"$email\",\"password\":\"$pass\"}"
}

api_get() {
  local path="$1" token="${2:-}"
  if [[ -n "$token" ]]; then
    curl -s -i "$API_BASE$path" -H "Authorization: Bearer $token"
  else
    curl -s -i "$API_BASE$path"
  fi
}

# --------------------------------------------
# Start
# --------------------------------------------
echo "AUTH_BASE = $AUTH_BASE"
echo "API_BASE  = $API_BASE"
echo "Using test accounts:"
echo "  USER  = $USER_EMAIL"
echo "  MOD   = $MOD_EMAIL"
echo "  ADMIN = $ADMIN_EMAIL"

# 1) Health checks
section "Auth health"
AUTH_HEALTH="$(curl -s "$AUTH_BASE/health")"
pretty "$AUTH_HEALTH"

section "API health"
API_HEALTH="$(curl -s "$API_BASE/health")"
pretty "$API_HEALTH"

# 2) Register users
section "Register USER"
RESP_USER_REG="$(register "$USER_EMAIL" "$USER_PASS")"
pretty "$RESP_USER_REG"

section "Register MODERATOR"
RESP_MOD_REG="$(register "$MOD_EMAIL" "$MOD_PASS" "moderator")"
pretty "$RESP_MOD_REG"

section "Register ADMIN"
RESP_ADMIN_REG="$(register "$ADMIN_EMAIL" "$ADMIN_PASS" "admin")"
pretty "$RESP_ADMIN_REG"

# 3) Login users
section "Login USER"
USER_LOGIN_JSON="$(login "$USER_EMAIL" "$USER_PASS")"
pretty "$USER_LOGIN_JSON"

section "Login MODERATOR"
MOD_LOGIN_JSON="$(login "$MOD_EMAIL" "$MOD_PASS")"
pretty "$MOD_LOGIN_JSON"

section "Login ADMIN"
ADMIN_LOGIN_JSON="$(login "$ADMIN_EMAIL" "$ADMIN_PASS")"
pretty "$ADMIN_LOGIN_JSON"

# 4) Extract tokens
USER_TOKEN="$(extract_token "$USER_LOGIN_JSON")"
MOD_TOKEN="$(extract_token "$MOD_LOGIN_JSON")"
ADMIN_TOKEN="$(extract_token "$ADMIN_LOGIN_JSON")"

if [[ -z "$USER_TOKEN" || -z "$MOD_TOKEN" || -z "$ADMIN_TOKEN" ]]; then
  echo
  echo "ERROR: Could not extract one or more tokens."
  echo "Tip: install jq for reliable parsing:"
  echo "  sudo apt-get update && sudo apt-get install -y jq"
  exit 1
fi

echo
echo "Tokens extracted OK."

# 5) API tests
echo
echo "=============================="
echo "API TESTS (expected behavior)"
echo "=============================="
echo "- /public:         200 for everyone"
echo "- /me:             200 with any valid token"
echo "- /moderator-zone: 200 for moderator/admin; 403 for user"
echo "- /admin-zone:     200 for admin; 403 for user/mod"
echo "=============================="

section "PUBLIC (no token)"
api_get "/public"

section "ME (USER token)"
api_get "/me" "$USER_TOKEN"

section "ME (MOD token)"
api_get "/me" "$MOD_TOKEN"

section "ME (ADMIN token)"
api_get "/me" "$ADMIN_TOKEN"

section "MODERATOR ZONE (USER token) - expect 403"
api_get "/moderator-zone" "$USER_TOKEN"

section "MODERATOR ZONE (MOD token) - expect 200"
api_get "/moderator-zone" "$MOD_TOKEN"

section "MODERATOR ZONE (ADMIN token) - expect 200"
api_get "/moderator-zone" "$ADMIN_TOKEN"

section "ADMIN ZONE (USER token) - expect 403"
api_get "/admin-zone" "$USER_TOKEN"

section "ADMIN ZONE (MOD token) - expect 403"
api_get "/admin-zone" "$MOD_TOKEN"

section "ADMIN ZONE (ADMIN token) - expect 200"
api_get "/admin-zone" "$ADMIN_TOKEN"

echo
echo "Done."
echo "Watch logs with:"
echo "  docker compose logs -f auth-service"
echo "  docker compose logs -f api-service"
