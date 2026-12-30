#!/usr/bin/env bash
# Scenario 4: remove the S3 public access block from the lab log bucket, then restore it.
# Expected detection: OOB-S3-001.
# Cleanup: the trap restores all four public access block settings.

source "$(dirname "$0")/_common.sh"
BUCKET="$(param /oob/lab/log-bucket)"
confirm

restore() {
  echo "Restoring public access block on $BUCKET..."
  aws s3api put-public-access-block --bucket "$BUCKET" --region "$REGION" \
    --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true \
    >/dev/null 2>&1 || true
}
trap restore EXIT

echo "Deleting public access block on $BUCKET (temporarily)..."
aws s3api delete-public-access-block --bucket "$BUCKET" --region "$REGION"
sleep 5
restore
trap - EXIT
echo "Expected finding: OOB-S3-001 (allow ~15-60s). Public access block has been restored."
