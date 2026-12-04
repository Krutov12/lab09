#!/usr/bin/env bash
set -euo pipefail
# Локальный запуск OWASP Dependency-Check CLI.
# Без NVD_API_KEY и без уже скачанной базы команда падает с NoDataException.
# Ключ в файл не кладётся.

OUT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$OUT_DIR/../.." && pwd)"

if ! command -v dependency-check >/dev/null 2>&1; then
  echo "dependency-check CLI not on PATH" >&2
  exit 1
fi

args=(
  --project lab09
  --scan "$PROJECT_DIR/app"
  --format JSON
  --out "$OUT_DIR"
  --failOnCVSS 9
  --enableExperimental
)
if [ -n "${NVD_API_KEY:-}" ]; then
  args+=(--nvdApiKey "$NVD_API_KEY")
fi

dependency-check "${args[@]}"
