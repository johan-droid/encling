#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${1:-./backups}"
mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%d-%H%M%S)"
OUT_FILE="$BACKUP_DIR/encling-d1-$STAMP.sql"

echo "Exporting remote D1 database to $OUT_FILE..."
(cd apps/api && npx wrangler d1 export encling --remote --output "../../$OUT_FILE")

echo "Testing restore into temporary local D1 state..."
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
(cd apps/api && npx wrangler d1 execute encling --local --persist-to="$TMP_DIR" --file="../../$OUT_FILE")

echo "Backup and restore verification succeeded: $OUT_FILE"
