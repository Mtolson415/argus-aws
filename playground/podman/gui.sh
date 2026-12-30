#!/usr/bin/env bash
# Print or open the playground GUIs in the browser.
# Usage: gui.sh [portal|ui|ddb] [--print]   (default: open portal, or print if no browser)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/common.sh"
load_config

require_podman

if ! container_running "$OOB_FLOCI_CONTAINER"; then
  log "Floci is not running; starting the stack first"
  "$OOB_DIR/up.sh" >/dev/null
fi

# Make sure the console sidecar is up (the first request triggers it).
curl -sS -o /dev/null --max-time 10 "http://127.0.0.1:${OOB_API_PORT}/_floci/ui" 2>/dev/null || true
if ! wait_http "$OOB_UI_PORT" "/" 60; then
  warn "Floci Web Console is not answering on port ${OOB_UI_PORT} yet (check ./logs.sh ui)"
fi

TARGET="${1:-portal}"
[[ "${1:-}" == "--print" ]] && TARGET="portal"
case "$TARGET" in
  portal) URL="http://127.0.0.1:${OOB_PORTAL_PORT}/" ;;
  ui) URL="http://127.0.0.1:${OOB_UI_PORT}/" ;;
  ddb) URL="http://127.0.0.1:${OOB_DDB_ADMIN_PORT}/" ;;
  *) URL="$TARGET" ;;
esac

echo "Portal:          http://127.0.0.1:${OOB_PORTAL_PORT}/"
echo "Floci Console:   http://127.0.0.1:${OOB_UI_PORT}/"
echo "DynamoDB Admin:  http://127.0.0.1:${OOB_DDB_ADMIN_PORT}/"

if [[ "${2:-}" == "--print" || "${1:-}" == "--print" ]] || [[ -z "${DISPLAY:-}" && -z "${WAYLAND_DISPLAY:-}" ]]; then
  echo "No graphical session detected (or --print given); copy a URL above into your browser."
  exit 0
fi

if have xdg-open; then
  xdg-open "$URL" >/dev/null 2>&1 &
else
  echo "xdg-open not found; open $URL manually."
fi
