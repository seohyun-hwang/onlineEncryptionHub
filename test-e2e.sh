#!/usr/bin/env bash
set -euo pipefail

# --- Configuration ---
BACKEND_URL="${BACKEND_URL:-http://localhost:8080}"
VALID_PATH="${VALID_PATH:-/api/tasks}"
TRAP_PATH="${TRAP_PATH:-/.env}"
DB_CONTAINER="${DB_CONTAINER:-encryption-hub-db}"
DB_USER="${DB_USER:-postgres}"
DB_NAME="${DB_NAME:-encryptdb}"
CLASSIFIER_CONTAINER="${CLASSIFIER_CONTAINER:-encryption-hub-classifier}"
WAIT_TIMEOUT="${WAIT_TIMEOUT:-90}"
# ---------------------------------------------------------------

BODY_FILE="$(mktemp)"
trap 'rm -f "$BODY_FILE"' EXIT

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

# 1. Preflight: make sure Docker Desktop is running
echo "[1/6] Checking Docker daemon..."
docker info >/dev/null 2>&1 || fail "Docker daemon is not running. Open Docker Desktop and retry."

# 2. Build and start containers in detached mode
echo "[2/6] Starting Docker Compose stack..."
TEST_START="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
if [ "${SKIP_BUILD:-0}" = "1" ]; then
  docker compose up -d
else
  docker compose up --build -d
fi

# 3. Wait until Postgres, gRPC classifier, and Spring Boot are actually ready
echo "[3/6] Waiting for services to become ready (up to ${WAIT_TIMEOUT}s)..."

elapsed=0
until docker exec "$DB_CONTAINER" pg_isready -U "$DB_USER" -d "$DB_NAME" >/dev/null 2>&1; do
  elapsed=$((elapsed + 2))
  [ "$elapsed" -ge "$WAIT_TIMEOUT" ] && fail "Postgres ($DB_CONTAINER) did not become ready in time."
  sleep 2
done
echo "  - Postgres ready"

elapsed=0
until docker exec "$CLASSIFIER_CONTAINER" python -c \
  "import socket; s = socket.create_connection(('127.0.0.1', 50051), 1); s.close()" \
  >/dev/null 2>&1; do
  elapsed=$((elapsed + 2))
  if [ "$elapsed" -ge "$WAIT_TIMEOUT" ]; then
    echo "--- Recent classifier logs ---" >&2
    docker logs --tail 30 "$CLASSIFIER_CONTAINER" >&2 || true
    fail "Classifier ($CLASSIFIER_CONTAINER) is not listening on port 50051."
  fi
  sleep 2
done
echo "  - gRPC classifier listening on 50051"

elapsed=0
while true; do
  # Any non-000 status (200, 401, 403, or 404) confirms Tomcat is accepting requests
  code="$(curl -s -o /dev/null -w "%{http_code}" "${BACKEND_URL}/actuator/health" || true)"
  if [ -n "$code" ] && [ "$code" != "000" ]; then
    break
  fi
  elapsed=$((elapsed + 2))
  [ "$elapsed" -ge "$WAIT_TIMEOUT" ] && fail "Backend at $BACKEND_URL did not start accepting requests."
  sleep 2
done
echo "  - Backend responding at $BACKEND_URL (HTTP $code)"

# Record existing bot-labeled row count so the check stays accurate on repeat runs
BASELINE_BOTS="$(docker exec "$DB_CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" -v ON_ERROR_STOP=1 -tAc \
  "SELECT COUNT(*) FROM session_telemetry WHERE is_bot = true;" | tr -d '[:space:]')"
BASELINE_BOTS="${BASELINE_BOTS:-0}"

# 4. Baseline valid request (should NOT trigger 429)
echo "[4/6] Sending baseline request (${VALID_PATH})..."
valid_code="$(curl -s -o "$BODY_FILE" -w "%{http_code}" "${BACKEND_URL}${VALID_PATH}" || true)"
[ "$valid_code" = "000" ] && fail "Could not reach ${BACKEND_URL}${VALID_PATH}."
[ "$valid_code" = "429" ] && fail "Baseline request was unexpectedly blocked with HTTP 429."
echo "  - PASS: Baseline request returned HTTP $valid_code (not blocked)"

# 5. Trap requests (up to 4 hits so invalid_path_ratio clears 0.5 even on repeat runs)
echo "[5/6] Sending honeypot trap requests (${TRAP_PATH})..."
blocked=false
last_code=""
for attempt in 1 2 3 4; do
  last_code="$(curl -s -o "$BODY_FILE" -w "%{http_code}" "${BACKEND_URL}${TRAP_PATH}" || true)"
  echo "  - Attempt $attempt -> HTTP $last_code"
  if [ "$last_code" = "429" ]; then
    blocked=true
    break
  fi
  sleep 0.2
done
if [ "$blocked" != "true" ]; then
  echo "  Response body: $(cat "$BODY_FILE")" >&2
  fail "Expected HTTP 429 from trap requests, last status was $last_code."
fi
echo "  - PASS: Trap request blocked with HTTP 429"

# 6. Verify classifier logs and PostgreSQL rows
echo "[6/6] Checking classifier logs and PostgreSQL..."
echo "--- Classifier logs since test start ---"
docker logs --since "$TEST_START" "$CLASSIFIER_CONTAINER" 2>&1 | tail -n 20 || true

AFTER_BOTS="$(docker exec "$DB_CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" -v ON_ERROR_STOP=1 -tAc \
  "SELECT COUNT(*) FROM session_telemetry WHERE is_bot = true;" | tr -d '[:space:]')"
AFTER_BOTS="${AFTER_BOTS:-0}"

echo "--- Latest 5 rows in session_telemetry ---"
docker exec "$DB_CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" -v ON_ERROR_STOP=1 -c \
  "SELECT client_ip, request_rate, invalid_path_ratio, payload_entropy, is_bot FROM session_telemetry ORDER BY created_at DESC LIMIT 5;"

if [ "$AFTER_BOTS" -le "$BASELINE_BOTS" ]; then
  fail "No new is_bot=true row recorded (before=$BASELINE_BOTS, after=$AFTER_BOTS)."
fi

echo "ALL CHECKS PASSED (new bot-labeled rows: $((AFTER_BOTS - BASELINE_BOTS)))."