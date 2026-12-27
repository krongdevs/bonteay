#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
FRONTEND_DIR="$ROOT_DIR/frontend"
SCANNER_DIR="$ROOT_DIR/scanner"
BACKEND_JAR="$BACKEND_DIR/target/bonteay-backend-0.1.0.jar"

BACKEND_PORT="${SERVER_PORT:-9002}"
FRONTEND_PORT="${PORT:-9001}"
SCANNER_PORT="${SCANNER_PORT:-8082}"
SCANNER_ENABLED="${SCANNER_ENABLED:-true}"
PROFILE="${SPRING_PROFILES_ACTIVE:-dev}"

# --- Colors ---
CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

log()  { printf "${CYAN}[bonteay]${NC} %s\n" "$*"; }
ok()   { printf "${GREEN}[bonteay]${NC} %s\n" "$*"; }
err()  { printf "${RED}[bonteay]${NC} %s\n" "$*" >&2; }

# --- Resolve Java 21 ---
resolve_java() {
  if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then
    JAVA_BIN="$JAVA_HOME/bin/java"
    return 0
  fi
  for candidate in \
    "$HOME/.local/share/mise/installs/java/21" \
    "$HOME/.local/share/mise/installs/java/latest" \
    "/opt/homebrew/opt/openjdk@21" \
    "/usr/local/opt/openjdk@21"; do
    if [ -x "$candidate/bin/java" ]; then
      export JAVA_HOME="$candidate"
      export PATH="$JAVA_HOME/bin:$PATH"
      JAVA_BIN="$JAVA_HOME/bin/java"
      return 0
    fi
  done
  if command -v java >/dev/null 2>&1 && java -version >/dev/null 2>&1; then
    JAVA_BIN="$(command -v java)"
    return 0
  fi
  err "Java 21 not found. Install via mise ('mise install java@21') or Homebrew ('brew install openjdk@21')."
  exit 1
}

# --- Resolve Maven ---
resolve_maven() {
  if command -v mvn >/dev/null 2>&1 && mvn -version >/dev/null 2>&1; then
    MVN_BIN="$(command -v mvn)"
    return 0
  fi
  local found
  found="$(find "$HOME/.local/share/mise/installs/maven" -name mvn -type f 2>/dev/null | head -n 1 || true)"
  if [ -n "$found" ] && [ -x "$found" ]; then
    MVN_BIN="$found"
    return 0
  fi
  err "Maven not found. Install via mise ('mise install maven@3.9.9') or Homebrew ('brew install maven')."
  exit 1
}

# --- Check port availability ---
check_port() {
  local port="$1"
  local name="$2"
  if command -v lsof >/dev/null 2>&1 && lsof -iTCP:"$port" -sTCP:LISTEN -t >/dev/null 2>&1; then
    err "Port $port ($name) is already in use. Stop the existing process or override the port."
    exit 1
  fi
}

# --- Check if backend JAR needs rebuild ---
needs_backend_build() {
  if [ ! -f "$BACKEND_JAR" ]; then
    return 0
  fi
  if [ "${1:-}" = "--rebuild" ]; then
    return 0
  fi
  if find "$BACKEND_DIR/src/main" "$BACKEND_DIR/pom.xml" -newer "$BACKEND_JAR" -print -quit 2>/dev/null | grep -q .; then
    return 0
  fi
  return 1
}

# --- Resolve Node / npm ---
if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  err "Node.js / npm not found. Please install Node.js LTS."
  exit 1
fi

resolve_java
resolve_maven
check_port "$BACKEND_PORT" "backend"
check_port "$FRONTEND_PORT" "frontend"

# --- Resolve optional Python scanner core ---
SCANNER_PID=""
SCANNER_VENV_PY="$SCANNER_DIR/.venv/bin/python"
SCANNER_INTERNAL_TOKEN="${SCANNER_INTERNAL_TOKEN:-}"
if [ "$SCANNER_ENABLED" = "true" ] && [ -d "$SCANNER_DIR" ]; then
  if command -v python3 >/dev/null 2>&1; then
    if [ -z "$SCANNER_INTERNAL_TOKEN" ]; then
      SCANNER_INTERNAL_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
    fi
    check_port "$SCANNER_PORT" "scanner"
    if [ ! -x "$SCANNER_VENV_PY" ]; then
      log "Setting up Python scanner virtualenv..."
      python3 -m venv "$SCANNER_DIR/.venv"
      "$SCANNER_DIR/.venv/bin/pip" install -q -r "$SCANNER_DIR/requirements.txt"
      ok "Python scanner virtualenv ready."
    fi
  else
    log "python3 not found — starting without Python file scanner."
    SCANNER_ENABLED="false"
  fi
fi

# --- Ensure SQLite dev data directory exists ---
mkdir -p "$BACKEND_DIR/data"

# --- Build backend JAR if missing or stale ---
if needs_backend_build "${1:-}"; then
  log "Building backend JAR..."
  (cd "$BACKEND_DIR" && "$MVN_BIN" -q package -DskipTests)
  ok "Backend JAR built."
fi

# --- Prepare frontend env & deps ---
if [ ! -f "$FRONTEND_DIR/.env.local" ] && [ -f "$FRONTEND_DIR/.env.example" ]; then
  log "Creating frontend/.env.local from .env.example..."
  cp "$FRONTEND_DIR/.env.example" "$FRONTEND_DIR/.env.local"
fi

if [ ! -d "$FRONTEND_DIR/node_modules" ]; then
  log "Installing frontend dependencies..."
  (cd "$FRONTEND_DIR" && npm install)
fi

# --- Cleanup trap (kills both backend & frontend cleanly on Ctrl+C / SIGTERM) ---
BACKEND_PID=""
FRONTEND_PID=""
CLEANED=0

kill_tree() {
  local pid="$1"
  [ -z "$pid" ] && return 0
  if ! kill -0 "$pid" 2>/dev/null; then
    return 0
  fi
  local children
  children="$(pgrep -P "$pid" 2>/dev/null || true)"
  for child in $children; do
    kill_tree "$child"
  done
  kill -TERM "$pid" 2>/dev/null || true
}

cleanup() {
  local exit_code=$?
  if [ "$CLEANED" -eq 1 ]; then
    return
  fi
  CLEANED=1
  trap - SIGINT SIGTERM EXIT
  echo ""
  log "Shutting down Bonteay..."
  kill_tree "$FRONTEND_PID"
  kill_tree "$BACKEND_PID"
  kill_tree "$SCANNER_PID"
  # Brief grace wait before exiting
  for _ in $(seq 1 10); do
    if { [ -z "$BACKEND_PID" ] || ! kill -0 "$BACKEND_PID" 2>/dev/null; } && \
       { [ -z "$FRONTEND_PID" ] || ! kill -0 "$FRONTEND_PID" 2>/dev/null; } && \
       { [ -z "$SCANNER_PID" ] || ! kill -0 "$SCANNER_PID" 2>/dev/null; }; then
      break
    fi
    sleep 0.2
  done
  ok "Stopped cleanly."
  exit "$exit_code"
}

trap cleanup SIGINT SIGTERM EXIT

# --- Auto-detect AngkorGate OIDC issuer/JWKS from frontend/.env.local if not explicitly set ---
if [ -z "${OIDC_ISSUER_URI:-}" ] && [ -f "$FRONTEND_DIR/.env.local" ]; then
  env_authority="$(grep -E '^NEXT_PUBLIC_OIDC_AUTHORITY=' "$FRONTEND_DIR/.env.local" | tail -n 1 | cut -d= -f2- | tr -d '"' | tr -d "'" | xargs || true)"
  if [ -n "$env_authority" ]; then
    env_authority="${env_authority%/}"
    discovery_json="$(curl -sfL --max-time 3 "$env_authority/.well-known/openid-configuration" 2>/dev/null || true)"
    if [ -n "$discovery_json" ]; then
      detected_issuer="$(printf '%s' "$discovery_json" | node -e "const d = JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.issuer || '');" 2>/dev/null || true)"
      detected_jwks="$(printf '%s' "$discovery_json" | node -e "const d = JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.jwks_uri || '');" 2>/dev/null || true)"
      if [ -n "$detected_issuer" ]; then
        export OIDC_ISSUER_URI="$detected_issuer"
        log "Detected AngkorGate OIDC issuer: $OIDC_ISSUER_URI"
      fi
      if [ -z "${OIDC_JWKS_URI:-}" ] && [ -n "$detected_jwks" ]; then
        export OIDC_JWKS_URI="$detected_jwks"
      fi
    fi
  fi
fi

# --- Start Python File Scanner (loopback only) ---
if [ "$SCANNER_ENABLED" = "true" ] && [ -x "$SCANNER_VENV_PY" ]; then
  log "Starting Python file scanner (127.0.0.1:$SCANNER_PORT)..."
  (
    cd "$SCANNER_DIR"
    SCANNER_INTERNAL_TOKEN="$SCANNER_INTERNAL_TOKEN" \
    exec "$SCANNER_VENV_PY" -m uvicorn app:app --host 127.0.0.1 --port "$SCANNER_PORT" --log-level warning
  ) > >(sed -u 's/^/[scanner]  /') 2>&1 &
  SCANNER_PID=$!

  SCANNER_READY=0
  for _ in $(seq 1 40); do
    if ! kill -0 "$SCANNER_PID" 2>/dev/null; then
      err "Python scanner exited unexpectedly during startup."
      SCANNER_PID=""
      break
    fi
    if curl -sf "http://127.0.0.1:$SCANNER_PORT/internal/v1/health" >/dev/null 2>&1; then
      SCANNER_READY=1
      break
    fi
    sleep 0.25
  done
  if [ "$SCANNER_READY" -eq 1 ]; then
    ok "Python scanner ready at http://127.0.0.1:$SCANNER_PORT"
  else
    log "Python scanner did not respond in time — backend will report SCANNER_UNAVAILABLE."
  fi
fi

# --- Start Backend (exact JVM PID via process substitution) ---
log "Starting Spring Boot backend (profile=$PROFILE, port=$BACKEND_PORT)..."
(
  cd "$BACKEND_DIR"
  SERVER_PORT="$BACKEND_PORT" \
  SPRING_PROFILES_ACTIVE="$PROFILE" \
  OIDC_ISSUER_URI="${OIDC_ISSUER_URI:-}" \
  OIDC_JWKS_URI="${OIDC_JWKS_URI:-}" \
  SCANNER_ENABLED="$SCANNER_ENABLED" \
  SCANNER_BASE_URL="http://127.0.0.1:$SCANNER_PORT" \
  SCANNER_INTERNAL_TOKEN="$SCANNER_INTERNAL_TOKEN" \
  exec "$JAVA_BIN" -jar "$BACKEND_JAR"
) > >(sed -u 's/^/[backend]  /') 2>&1 &
BACKEND_PID=$!

# Wait for backend health check
log "Waiting for backend at http://localhost:$BACKEND_PORT/api/v1/health ..."
BACKEND_READY=0
for _ in $(seq 1 90); do
  if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
    err "Backend exited unexpectedly during startup."
    exit 1
  fi
  if curl -sf "http://localhost:$BACKEND_PORT/api/v1/health" >/dev/null 2>&1; then
    BACKEND_READY=1
    break
  fi
  sleep 0.5
done

if [ "$BACKEND_READY" -ne 1 ]; then
  err "Backend did not become healthy within 45s."
  exit 1
fi
ok "Backend ready at http://localhost:$BACKEND_PORT"

# --- Start Frontend (exact Next.js PID via process substitution) ---
log "Starting Next.js frontend (port=$FRONTEND_PORT)..."
(
  cd "$FRONTEND_DIR"
  PORT="$FRONTEND_PORT" exec ./node_modules/.bin/next dev --port "$FRONTEND_PORT"
) > >(sed -u 's/^/[frontend] /') 2>&1 &
FRONTEND_PID=$!

# Wait for frontend readiness
FRONTEND_READY=0
for _ in $(seq 1 60); do
  if ! kill -0 "$FRONTEND_PID" 2>/dev/null; then
    err "Frontend exited unexpectedly during startup."
    exit 1
  fi
  if curl -sf "http://localhost:$FRONTEND_PORT" >/dev/null 2>&1; then
    FRONTEND_READY=1
    break
  fi
  sleep 0.5
done

if [ "$FRONTEND_READY" -ne 1 ]; then
  err "Frontend did not become ready within 30s."
  exit 1
fi

echo ""
ok "Bonteay is running!"
printf "  ${GREEN}Frontend:${NC} http://localhost:%s\n" "$FRONTEND_PORT"
printf "  ${GREEN}Backend:${NC}  http://localhost:%s/api/v1/health\n" "$BACKEND_PORT"
if [ "$SCANNER_ENABLED" = "true" ] && [ -n "$SCANNER_PID" ]; then
  printf "  ${GREEN}Scanner:${NC}  http://127.0.0.1:%s/internal/v1/health (loopback only)\n" "$SCANNER_PORT"
fi
printf "  ${YELLOW}Press Ctrl+C to stop all services.${NC}\n\n"

# Monitor both processes
while kill -0 "$BACKEND_PID" 2>/dev/null && kill -0 "$FRONTEND_PID" 2>/dev/null; do
  sleep 1
done
