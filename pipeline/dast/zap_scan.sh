#!/usr/bin/env bash
set -euo pipefail

ZAP_IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}"
TARGET_URL="${TARGET_URL:-http://host.docker.internal:8080}"
DAST_DIR="pipeline/dast"

mkdir -p "$DAST_DIR/reports"

docker run --rm \
  --add-host=host.docker.internal:host-gateway \
  -v "$(pwd)/$DAST_DIR":/zap/wrk:rw \
  "$ZAP_IMAGE" \
  zap-baseline.py \
  -t "$TARGET_URL" \
  -c zap-baseline.conf \
  -J reports/zap-report.json \
  -r reports/zap-report.html \
  -I || true

echo "DAST reports saved to $DAST_DIR/reports"
