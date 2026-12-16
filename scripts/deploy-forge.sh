#!/usr/bin/env bash
set -euo pipefail

# Automated Atlassian Forge register + deploy + install script for SolSentinel
# Requires FORGE_API_TOKEN (set via Credential Card; never echoed to logs).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
FORGE_DIR="$ROOT_DIR/forge"
FORGE_BIN="${FORGE_BIN:-/home/antigravity/.npm-global/bin/forge}"

if [ ! -x "$FORGE_BIN" ]; then
  if command -v forge >/dev/null 2>&1; then
    FORGE_BIN="$(command -v forge)"
  else
    echo "Error: Forge CLI not found at $FORGE_BIN" >&2
    exit 1
  fi
fi

export FORGE_EMAIL="${FORGE_EMAIL:-silvajhonpro1997@gmail.com}"
export FORGE_NON_INTERACTIVE=true
FORGE_ENV="development"
SITE=""
FORCE_REGISTER=0
USE_DEMO_SITE=0
DRY_RUN=0

for arg in "$@"; do
  case "$arg" in
    --env=*) FORGE_ENV="${arg#--env=}" ;;
    --site=*) SITE="${arg#--site=}" ;;
    --register) FORCE_REGISTER=1 ;;
    --demo-site) USE_DEMO_SITE=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --help|-h)
      cat <<'EOF'
Usage: FORGE_API_TOKEN=... ./scripts/deploy-forge.sh [options]
  --env=<env>     Target Forge environment (default: development)
  --site=<host>   Atlassian site host (e.g. my-dev.atlassian.net)
  --demo-site     Install onto Atlassian Forge demo site if available
  --register      Force forge register even if app id is already set
  --dry-run       Verify bundle and CLI readiness without calling Atlassian API
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

echo "[1/4] Bundling Forge modules via npm run build:forge..."
npm --prefix "$ROOT_DIR" run build:forge

if [ "$DRY_RUN" = "1" ]; then
  echo "[DRY-RUN] Forge CLI version: $("$FORGE_BIN" --version)"
  echo "[DRY-RUN] FORGE_EMAIL=$FORGE_EMAIL | FORGE_ENV=$FORGE_ENV | SITE=${SITE:-<none>}"
  echo "[DRY-RUN] Manifest app id: $(grep -E '^\s*id:\s*ari:cloud' "$FORGE_DIR/manifest.yml" | xargs)"
  exit 0
fi

if [ -z "${FORGE_API_TOKEN:-}" ]; then
  echo "Error: FORGE_API_TOKEN is required (configure via Credential Card)." >&2
  exit 1
fi

export FORGE_API_TOKEN
"$FORGE_BIN" settings set usage-analytics false >/dev/null 2>&1 || true

if [ "$FORCE_REGISTER" = "1" ] || grep -q "00000000-0000-0000-0000-000000000000" "$FORGE_DIR/manifest.yml"; then
  echo "[2/4] Registering SolSentinel Treasury Guard with Atlassian Forge..."
  (cd "$FORGE_DIR" && "$FORGE_BIN" register --non-interactive --accept-terms "SolSentinel Treasury Guard")
else
  echo "[2/4] Manifest already has a registered Forge App ID; skipping register."
fi

echo "[3/4] Linting & deploying SolSentinel to Forge environment ($FORGE_ENV)..."
(cd "$FORGE_DIR" && "$FORGE_BIN" lint --non-interactive && "$FORGE_BIN" deploy -e "$FORGE_ENV" --non-interactive)

if [ -n "$SITE" ]; then
  echo "[4/4] Installing/upgrading SolSentinel on Jira ($SITE)..."
  (cd "$FORGE_DIR" && "$FORGE_BIN" install --non-interactive -e "$FORGE_ENV" -s "$SITE" -p jira --confirm-scopes --upgrade || \
    "$FORGE_BIN" install --non-interactive -e "$FORGE_ENV" -s "$SITE" -p jira --confirm-scopes)
elif [ "$USE_DEMO_SITE" = "1" ]; then
  echo "[4/4] Installing/upgrading SolSentinel on Forge demo site..."
  (cd "$FORGE_DIR" && "$FORGE_BIN" install --non-interactive -e "$FORGE_ENV" -d -p jira --confirm-scopes --upgrade || \
    "$FORGE_BIN" install --non-interactive -e "$FORGE_ENV" -d -p jira --confirm-scopes)
else
  echo "[4/4] Deployed! Pass --site=<your-site.atlassian.net> or --demo-site to install on Jira/Rovo."
fi
