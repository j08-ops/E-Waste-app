#!/usr/bin/env bash
set -euo pipefail

DB_PATH="${1:-ewaste.db}"
BACKUP_DIR="${2:-backups}"
mkdir -p "$BACKUP_DIR"

STAMP="$(date +%Y%m%d_%H%M%S)"
OUT_FILE="$BACKUP_DIR/ewaste_${STAMP}.db"

if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$DB_PATH" ".backup '$OUT_FILE'"
else
    cp "$DB_PATH" "$OUT_FILE"
fi

chmod 600 "$OUT_FILE"
echo "Backed up $DB_PATH -> $OUT_FILE"
