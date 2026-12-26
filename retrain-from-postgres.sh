#!/usr/bin/env bash
set -euo pipefail

# Always run relative to the repo root
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# --- Configuration (override via env vars to match docker-compose.yml / SessionTelemetry.java) ---
DB_SERVICE="${DB_SERVICE:-postgres}"
DB_USER="${DB_USER:-postgres}"
DB_NAME="${DB_NAME:-postgres}"
TABLE_NAME="${TABLE_NAME:-session_telemetry}"
LABEL_COL="${LABEL_COL:-is_bot}"
MIN_PER_CLASS="${MIN_PER_CLASS:-10}"

CLASSIFIER_DIR="${SCRIPT_DIR}/python_interpreter/classifier"
CSV_PATH="${CLASSIFIER_DIR}/honeypot_telemetry.csv"
TMP_CSV="${CSV_PATH}.tmp"

trap 'rm -f "$TMP_CSV"' EXIT

echo "=== 1. Checking PostgreSQL labeled row counts (${TABLE_NAME}.${LABEL_COL}) ==="
COUNTS=$(docker compose exec -T "$DB_SERVICE" psql -U "$DB_USER" -d "$DB_NAME" -t -A -F',' -c "
  SELECT
    COUNT(*) FILTER (WHERE ${LABEL_COL} IS TRUE),
    COUNT(*) FILTER (WHERE ${LABEL_COL} IS FALSE)
  FROM ${TABLE_NAME};
")

IFS=',' read -r BOT_COUNT HUMAN_COUNT <<< "$COUNTS"
BOT_COUNT="${BOT_COUNT:-0}"
HUMAN_COUNT="${HUMAN_COUNT:-0}"
echo "Found labeled rows -> Bot (true): ${BOT_COUNT}, Human (false): ${HUMAN_COUNT}"

if [ "$BOT_COUNT" -lt "$MIN_PER_CLASS" ] || [ "$HUMAN_COUNT" -lt "$MIN_PER_CLASS" ]; then
  echo "ERROR: Need at least ${MIN_PER_CLASS} labeled rows per class to safely retrain (current: bot=${BOT_COUNT}, human=${HUMAN_COUNT})."
  echo "Existing model and CSV were left untouched."
  exit 1
fi

echo "=== 2. Exporting labeled rows to ${CSV_PATH} ==="
docker compose exec -T "$DB_SERVICE" psql -U "$DB_USER" -d "$DB_NAME" -c "
  COPY (
    SELECT
      request_rate,
      time_variance,
      invalid_path_ratio,
      payload_entropy,
      ${LABEL_COL} AS is_bot
    FROM ${TABLE_NAME}
    WHERE ${LABEL_COL} IS NOT NULL
  ) TO STDOUT WITH CSV HEADER
" > "$TMP_CSV"

mv "$TMP_CSV" "$CSV_PATH"
ROW_COUNT=$(( $(wc -l < "$CSV_PATH") - 1 ))
echo "Exported ${ROW_COUNT} rows to ${CSV_PATH}."

echo "=== 3. Retraining bot_model.pkl and scaler.pkl inside Docker (Python 3.12) ==="
docker compose run --rm \
  -v "${CLASSIFIER_DIR}:/app" \
  classifier python train_model.py

echo "=== 4. Rebuilding and reloading classifier container ==="
docker compose build classifier
docker compose up -d --no-deps --force-recreate classifier

echo "=== 5. Verifying classifier startup ==="
sleep 2
docker compose logs --tail=20 classifier