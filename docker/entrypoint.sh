#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-start-dev}"
if [ "$MODE" = "help" ] || [ "$MODE" = "--help" ]; then
  echo "Usage: bonteay-entrypoint.sh [start-dev|start]"
  echo "  start-dev  SQLite storage in /data/bonteay-dev.db with local Dev Mode SSO enabled (default)"
  echo "  start      Production PostgreSQL mode (requires DB_URL, DB_USERNAME, DB_PASSWORD, OIDC_ISSUER_URI)"
  exit 0
fi

PORT="${PORT:-8080}"
BACKEND_PORT="9002"
FRONTEND_PORT="9001"
SCANNER_PORT="8082"
SCANNER_ENABLED="${SCANNER_ENABLED:-true}"

mkdir -p /data/file-store /run/bonteay

# --- Persistent keys inside /data (or injected via env for multi-replica clusters) ---
if [ -z "${SCANNER_INTERNAL_TOKEN:-}" ]; then
  SCANNER_INTERNAL_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
fi

if [ "$MODE" = "start" ]; then
  SPRING_PROFILES_ACTIVE="${SPRING_PROFILES_ACTIVE:-default}"
  DEV_AUTH_ENABLED="${DEV_AUTH_ENABLED:-false}"
  : "${DB_URL:?DB_URL is required in production 'start' mode}"
  : "${OIDC_ISSUER_URI:?OIDC_ISSUER_URI is required in production 'start' mode}"
else
  SPRING_PROFILES_ACTIVE="${SPRING_PROFILES_ACTIVE:-dev}"
  # Security: disable local dev token minting whenever real OIDC is configured (unless explicitly overridden)
  if [ -z "${DEV_AUTH_ENABLED+x}" ]; then
    if [ -n "${OIDC_ISSUER_URI:-}${OIDC_AUTHORITY:-}" ]; then
      DEV_AUTH_ENABLED="false"
    else
      DEV_AUTH_ENABLED="true"
    fi
  fi
fi

# --- Generate runtime-config.js safely via JSON serialization (zero shell injection) ---
OIDC_ORIGIN="$(python3 - <<'PYEOF'
import json, os, re, sys
from urllib.parse import urlparse

def sanitize_url(raw: str) -> str:
    val = (raw or "").strip()
    fixed = re.sub(r"^(https?)://\1:?//", r"\1://", val, flags=re.IGNORECASE)
    if fixed != val:
        print(f"[bonteay] WARNING: Fixed malformed duplicate scheme in URL: '{val}' -> '{fixed}'", file=sys.stderr)
    return fixed.rstrip("/")

authority = sanitize_url(os.getenv("OIDC_AUTHORITY") or os.getenv("OIDC_ISSUER_URI") or "")
client_id = (os.getenv("OIDC_CLIENT_ID") or "bonteay-web").strip()
redirect_uri = sanitize_url(os.getenv("OIDC_REDIRECT_URI") or "")
post_logout = sanitize_url(os.getenv("OIDC_POST_LOGOUT_REDIRECT_URI") or "")
scope = (os.getenv("OIDC_SCOPE") or "openid profile email roles").strip()
app_url = sanitize_url(os.getenv("APP_URL") or "")
auto_lock = max(1, int(os.getenv("AUTO_LOCK_MINUTES") or "15"))

cfg = {
    "apiBaseUrl": "__SAME_ORIGIN__",
    "appOrigin": app_url,
    "autoLockMinutes": auto_lock,
    "oidc": {
        "authority": authority,
        "clientId": client_id,
        "redirectUri": redirect_uri,
        "postLogoutRedirectUri": post_logout,
        "scope": scope,
    },
}

with open("/run/bonteay/runtime-config.js", "w", encoding="utf-8") as f:
    f.write("window.__BONTEAY_CONFIG__ = " + json.dumps(cfg) + ";\n")

origin = ""
if authority:
    p = urlparse(authority)
    if p.scheme in ("http", "https") and p.netloc and p.netloc.lower() not in ("http", "https"):
        origin = f"{p.scheme}://{p.netloc}"
print(origin)
PYEOF
)"

CSP_OIDC=""
if [ -n "$OIDC_ORIGIN" ]; then
  CSP_OIDC=" ${OIDC_ORIGIN}"
fi

# --- Render Nginx config safely ---
sed \
  -e "s|__PORT__|${PORT}|g" \
  -e "s|__CSP_OIDC__|${CSP_OIDC}|g" \
  /etc/nginx/bonteay.conf.template > /etc/nginx/bonteay.conf

nginx -t -c /etc/nginx/bonteay.conf >/dev/null

# --- Graceful multi-process shutdown ---
SCANNER_PID=""
BACKEND_PID=""
FRONTEND_PID=""
NGINX_PID=""

cleanup() {
  trap - SIGINT SIGTERM EXIT
  echo "[bonteay] Shutting down services..."
  for pid in "$NGINX_PID" "$FRONTEND_PID" "$BACKEND_PID" "$SCANNER_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
  echo "[bonteay] Stopped cleanly."
}
trap cleanup SIGINT SIGTERM EXIT

# --- 1. Start Python Malware & Spoofed-File Scanner (loopback-only) ---
if [ "$SCANNER_ENABLED" = "true" ]; then
  echo "[bonteay] Starting Python scanner core on 127.0.0.1:${SCANNER_PORT}..."
  (
    cd /app/scanner
    SCANNER_INTERNAL_TOKEN="$SCANNER_INTERNAL_TOKEN" \
    exec /app/scanner/.venv/bin/python -m uvicorn app:app \
      --host 127.0.0.1 \
      --port "$SCANNER_PORT" \
      --log-level warning
  ) &
  SCANNER_PID=$!

  for _ in $(seq 1 40); do
    if ! kill -0 "$SCANNER_PID" 2>/dev/null; then
      echo "[bonteay] ERROR: Python scanner exited unexpectedly." >&2
      exit 1
    fi
    if curl -sf "http://127.0.0.1:${SCANNER_PORT}/internal/v1/health" >/dev/null 2>&1; then
      echo "[bonteay] Python scanner ready."
      break
    fi
    sleep 0.25
  done
fi

# --- 2. Start Spring Boot Backend ---
CLEAN_OIDC_ISSUER="$(python3 -c 'import os,re; v=(os.getenv("OIDC_ISSUER_URI") or os.getenv("OIDC_AUTHORITY") or "").strip(); print(re.sub(r"^(https?)://\1:?//", r"\1://", v, flags=re.I).rstrip("/"))')"
echo "[bonteay] Starting Spring Boot backend (profile=${SPRING_PROFILES_ACTIVE}, mode=${MODE}, oidc=${CLEAN_OIDC_ISSUER:-none})..."
(
  cd /app/backend
  SERVER_PORT="$BACKEND_PORT" \
  SPRING_PROFILES_ACTIVE="$SPRING_PROFILES_ACTIVE" \
  DEV_AUTH_ENABLED="$DEV_AUTH_ENABLED" \
  OIDC_ISSUER_URI="$CLEAN_OIDC_ISSUER" \
  OIDC_AUTHORITY="$CLEAN_OIDC_ISSUER" \
  SQLITE_DB_PATH="${SQLITE_DB_PATH:-/data/bonteay-dev.db}" \
  FILE_STORE_DIR="${FILE_STORE_DIR:-/data/file-store}" \
  FILE_STORE_KEY_FILE="${FILE_STORE_KEY_FILE:-/data/.filestore.key}" \
  BONTEAY_SECURITY_TOTP_KEY_FILE="${BONTEAY_SECURITY_TOTP_KEY_FILE:-/data/.totp.key}" \
  SCANNER_ENABLED="$SCANNER_ENABLED" \
  SCANNER_BASE_URL="http://127.0.0.1:${SCANNER_PORT}" \
  SCANNER_INTERNAL_TOKEN="$SCANNER_INTERNAL_TOKEN" \
  TRUST_PROXY_HEADERS="${TRUST_PROXY_HEADERS:-true}" \
  exec java -jar /app/backend/bonteay-backend.jar
) &
BACKEND_PID=$!

BACKEND_READY=0
for _ in $(seq 1 90); do
  if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
    echo "[bonteay] ERROR: Backend exited unexpectedly." >&2
    exit 1
  fi
  if curl -sf "http://127.0.0.1:${BACKEND_PORT}/api/v1/health" >/dev/null 2>&1; then
    BACKEND_READY=1
    echo "[bonteay] Backend ready."
    break
  fi
  sleep 0.5
done
if [ "$BACKEND_READY" -ne 1 ]; then
  echo "[bonteay] ERROR: Backend did not become healthy in time." >&2
  exit 1
fi

# --- 3. Start Next.js Standalone Frontend ---
echo "[bonteay] Starting Next.js frontend on 127.0.0.1:${FRONTEND_PORT}..."
(
  cd /app/frontend
  HOSTNAME="127.0.0.1" \
  PORT="$FRONTEND_PORT" \
  exec node server.js
) &
FRONTEND_PID=$!

FRONTEND_READY=0
for _ in $(seq 1 60); do
  if ! kill -0 "$FRONTEND_PID" 2>/dev/null; then
    echo "[bonteay] ERROR: Frontend exited unexpectedly." >&2
    exit 1
  fi
  if curl -sf -o /dev/null "http://127.0.0.1:${FRONTEND_PORT}/" 2>/dev/null; then
    FRONTEND_READY=1
    echo "[bonteay] Frontend ready."
    break
  fi
  sleep 0.5
done
if [ "$FRONTEND_READY" -ne 1 ]; then
  echo "[bonteay] ERROR: Frontend did not become ready in time." >&2
  exit 1
fi

# --- 4. Start Nginx Gateway in foreground ---
echo "[bonteay] Bonteay single-container stack listening on :${PORT} (mode=${MODE})"
nginx -c /etc/nginx/bonteay.conf -g 'daemon off;' &
NGINX_PID=$!

# Exit immediately if any core process dies so Docker can restart cleanly
while kill -0 "$NGINX_PID" 2>/dev/null \
   && kill -0 "$BACKEND_PID" 2>/dev/null \
   && kill -0 "$FRONTEND_PID" 2>/dev/null; do
  if [ "$SCANNER_ENABLED" = "true" ] && [ -n "$SCANNER_PID" ] && ! kill -0 "$SCANNER_PID" 2>/dev/null; then
    echo "[bonteay] ERROR: Python scanner crashed." >&2
    exit 1
  fi
  sleep 2
done
echo "[bonteay] ERROR: A core process exited unexpectedly." >&2
exit 1
