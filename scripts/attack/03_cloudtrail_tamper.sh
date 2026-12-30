#!/usr/bin/env bash
# Scenario 3: stop CloudTrail logging, then immediately restore it.
# Expected detection: OOB-LOG-001 (CRITICAL).
# Cleanup: the trap guarantees start-logging runs if the script fails mid-way.

source "$(dirname "$0")/_common.sh"
TRAIL_NAME="$(param /oob/lab/trail-name)"
confirm

restore() {
  echo "Restoring CloudTrail logging on $TRAIL_NAME..."
  aws cloudtrail start-logging --name "$TRAIL_NAME" --region "$REGION" >/dev/null 2>&1 || true
}
trap restore EXIT

echo "Stopping logging on $TRAIL_NAME (temporarily)..."
aws cloudtrail stop-logging --name "$TRAIL_NAME" --region "$REGION"
sleep 5
restore
trap - EXIT
echo "Expected finding: OOB-LOG-001 (allow ~15-60s). Logging has been restored."
