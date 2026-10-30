#!/usr/bin/env bash
# Build the web UI into src/secaudit/web/static (served by `secaudit web`; shipped in the wheel).
# Needs Node >= 22 and pnpm once, on the build machine only. Not needed to run secaudit.
set -euo pipefail
cd "$(dirname "$0")/../webui"

command -v node >/dev/null || { echo "error: node not found (need Node >= 22)" >&2; exit 2; }
major="$(node -p 'process.versions.node.split(".")[0]')"
[ "$major" -ge 22 ] || { echo "error: Node >= 22 required, found $(node --version)" >&2; exit 2; }
if ! command -v pnpm >/dev/null; then
  command -v corepack >/dev/null || { echo "error: pnpm not found (and no corepack)" >&2; exit 2; }
  corepack enable pnpm
fi

pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
pnpm build
test -f ../src/secaudit/web/static/index.html || { echo "error: build produced no index.html" >&2; exit 1; }
echo "web UI built: src/secaudit/web/static"
