# Source this file to point your AWS CLI / SDK at the local Floci endpoint:
#   source playground/podman/env.sh
#
# It intentionally does not enable `set -e` so it is safe to source in an interactive shell.
# shellcheck shell=bash

_OOB_ENV_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$_OOB_ENV_DIR/config.env" ]]; then
  # shellcheck disable=SC1091
  source "$_OOB_ENV_DIR/config.env"
fi

export OOB_PLAYGROUND_DIR="$_OOB_ENV_DIR"
export OOB_DATA_DIR="${OOB_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/oob-lab}"
export OOB_BIN_DIR="${OOB_BIN_DIR:-$HOME/.local/bin}"
export OOB_API_PORT="${OOB_API_PORT:-4566}"
export OOB_UI_PORT="${OOB_UI_PORT:-4500}"
export OOB_DDB_ADMIN_PORT="${OOB_DDB_ADMIN_PORT:-8001}"
export OOB_PORTAL_PORT="${OOB_PORTAL_PORT:-8088}"

export AWS_ENDPOINT_URL="http://127.0.0.1:${OOB_API_PORT}"
export AWS_REGION="${OOB_REGION:-us-east-1}"
export AWS_DEFAULT_REGION="${OOB_REGION:-us-east-1}"
export AWS_ACCESS_KEY_ID="${OOB_ACCESS_KEY_ID:-123456789012}"
export AWS_SECRET_ACCESS_KEY="${OOB_SECRET_ACCESS_KEY:-test}"
export AWS_EC2_METADATA_DISABLED=true
export FLOCI_ENDPOINT="$AWS_ENDPOINT_URL"

case ":$PATH:" in
  *":$OOB_BIN_DIR:"*) ;;
  *) export PATH="$OOB_BIN_DIR:$PATH" ;;
esac

unset _OOB_ENV_DIR
