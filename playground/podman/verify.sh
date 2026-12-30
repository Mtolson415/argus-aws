#!/usr/bin/env bash
# Smoke-test the running rootless Podman playground: API, GUIs and the AWS services
# the lab needs (STS, S3, DynamoDB, SSM, SNS, EventBridge, CloudTrail, Lambda).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/common.sh"
load_config
# shellcheck disable=SC1091
source "$SCRIPT_DIR/env.sh"

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); ok "$*"; }
fail() { FAIL=$((FAIL + 1)); warn "FAIL: $*"; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/oob-verify.XXXXXX")"
RAND="$(date +%s)"
BUCKET="oob-verify-${RAND}"
TABLE="oob-verify-${RAND}"
PARAM="/oob/verify/${RAND}"
TOPIC="oob-verify-${RAND}"
RULE="oob-verify-rule-${RAND}"
ROLE="oob-verify-role-${RAND}"
FN="oob-verify-fn-${RAND}"

cleanup() {
  aws s3api delete-object --bucket "$BUCKET" --key probe.txt >/dev/null 2>&1 || true
  aws s3api delete-bucket --bucket "$BUCKET" >/dev/null 2>&1 || true
  aws dynamodb delete-table --table-name "$TABLE" >/dev/null 2>&1 || true
  aws ssm delete-parameter --name "$PARAM" >/dev/null 2>&1 || true
  aws sns delete-topic --topic-arn "arn:aws:sns:${OOB_REGION}:${OOB_ACCOUNT_ID}:${TOPIC}" >/dev/null 2>&1 || true
  aws events delete-rule --name "$RULE" >/dev/null 2>&1 || true
  aws lambda delete-function --function-name "$FN" >/dev/null 2>&1 || true
  aws iam delete-role --role-name "$ROLE" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

have aws || { fail "aws CLI is not installed"; echo "PASS=$PASS FAIL=$FAIL"; exit 1; }

# --- containers + GUI endpoints -----------------------------------------------------------
for name in "$OOB_FLOCI_CONTAINER" "$OOB_DDB_ADMIN_CONTAINER" "$OOB_PORTAL_CONTAINER"; do
  if container_running "$name"; then pass "container running: $name"; else fail "container not running: $name"; fi
done
if port_responds "$OOB_API_PORT" "/"; then pass "Floci API http://127.0.0.1:${OOB_API_PORT}"; else fail "Floci API on port ${OOB_API_PORT}"; fi
if port_responds "$OOB_UI_PORT" "/"; then pass "Floci Web Console http://127.0.0.1:${OOB_UI_PORT}"; else fail "Floci Web Console on port ${OOB_UI_PORT} (run ./logs.sh ui)"; fi
if port_responds "$OOB_DDB_ADMIN_PORT" "/"; then pass "DynamoDB Admin http://127.0.0.1:${OOB_DDB_ADMIN_PORT}"; else fail "DynamoDB Admin on port ${OOB_DDB_ADMIN_PORT}"; fi
if port_responds "$OOB_PORTAL_PORT" "/"; then pass "Portal http://127.0.0.1:${OOB_PORTAL_PORT}"; else fail "Portal on port ${OOB_PORTAL_PORT}"; fi

# --- synthetic data machine ---------------------------------------------------------------
if [[ "${OOB_SYNTH_ENABLED:-1}" != "0" ]]; then
  if container_running "$OOB_SYNTH_CONTAINER"; then
    pass "container running: $OOB_SYNTH_CONTAINER"
  else
    fail "container not running: $OOB_SYNTH_CONTAINER (run ./synth.sh status)"
  fi
  SYNTH_ROWS=0
  for _ in $(seq 1 30); do
    SYNTH_ROWS="$(aws dynamodb scan --table-name oob-lab-findings --select COUNT --query Count --output text 2>/dev/null || echo 0)"
    if [[ "$SYNTH_ROWS" =~ ^[0-9]+$ && "$SYNTH_ROWS" -gt 0 ]]; then break; fi
    sleep 1
  done
  if [[ "$SYNTH_ROWS" =~ ^[0-9]+$ && "$SYNTH_ROWS" -gt 0 ]]; then
    pass "synthetic data: oob-lab-findings populated ($SYNTH_ROWS rows)"
  else
    fail "synthetic data: oob-lab-findings is empty (check ./synth.sh status)"
  fi
  SYNTH_OBJECTS="$(aws s3api list-objects-v2 --bucket oob-lab-synth-data --query 'length(Contents)' --output text 2>/dev/null || echo 0)"
  if [[ "$SYNTH_OBJECTS" =~ ^[0-9]+$ && "$SYNTH_OBJECTS" -gt 0 ]]; then
    pass "synthetic data: s3://oob-lab-synth-data has $SYNTH_OBJECTS objects"
  else
    fail "synthetic data: s3://oob-lab-synth-data is empty or missing"
  fi
fi

# --- AWS API smoke ------------------------------------------------------------------------
ACCT="$(aws sts get-caller-identity --query Account --output text 2>"$TMP/err")"
if [[ "$ACCT" == "$OOB_ACCOUNT_ID" ]]; then pass "STS get-caller-identity -> account $ACCT"; else fail "STS get-caller-identity: $(cat "$TMP/err" 2>/dev/null | tail -1)"; fi

echo "oob-verify" > "$TMP/probe.txt"
if aws s3api create-bucket --bucket "$BUCKET" >/dev/null 2>"$TMP/err" \
  && aws s3api put-object --bucket "$BUCKET" --key probe.txt --body "$TMP/probe.txt" >/dev/null 2>>"$TMP/err" \
  && aws s3api head-object --bucket "$BUCKET" --key probe.txt >/dev/null 2>>"$TMP/err"; then
  pass "S3 create/put/head ($BUCKET)"
else
  fail "S3 round trip: $(tail -1 "$TMP/err")"
fi

if aws dynamodb create-table --table-name "$TABLE" \
    --attribute-definitions AttributeName=pk,AttributeType=S \
    --key-schema AttributeName=pk,KeyType=HASH \
    --billing-mode PAY_PER_REQUEST >/dev/null 2>"$TMP/err" \
  && aws dynamodb put-item --table-name "$TABLE" --item '{"pk":{"S":"probe"},"ok":{"BOOL":true}}' >/dev/null 2>>"$TMP/err" \
  && [[ "$(aws dynamodb get-item --table-name "$TABLE" --key '{"pk":{"S":"probe"}}' --query 'Item.ok.BOOL' --output text 2>>"$TMP/err")" == "True" ]]; then
  pass "DynamoDB create/put/get ($TABLE)"
else
  fail "DynamoDB round trip: $(tail -1 "$TMP/err")"
fi

if aws ssm put-parameter --name "$PARAM" --type String --value "ok-${RAND}" >/dev/null 2>"$TMP/err" \
  && [[ "$(aws ssm get-parameter --name "$PARAM" --query Parameter.Value --output text 2>>"$TMP/err")" == "ok-${RAND}" ]]; then
  pass "SSM Parameter Store put/get ($PARAM)"
else
  fail "SSM Parameter Store round trip: $(tail -1 "$TMP/err")"
fi

if aws sns create-topic --name "$TOPIC" >/dev/null 2>"$TMP/err"; then
  pass "SNS create-topic ($TOPIC)"
else
  fail "SNS create-topic: $(tail -1 "$TMP/err")"
fi

if aws events put-rule --name "$RULE" \
    --event-pattern '{"source":["aws.iam"],"detail-type":["AWS API Call via CloudTrail"],"detail":{"eventName":["CreateAccessKey"]}}' \
    --state ENABLED >/dev/null 2>"$TMP/err" \
  && aws events list-rules --name-prefix "$RULE" --query 'Rules[0].Name' --output text 2>>"$TMP/err" | grep -q "$RULE"; then
  pass "EventBridge put/list rule ($RULE)"
else
  fail "EventBridge rule round trip: $(tail -1 "$TMP/err")"
fi

if aws cloudtrail lookup-events --max-results 5 --query 'Events' --output json >/dev/null 2>"$TMP/err"; then
  pass "CloudTrail lookup-events"
else
  fail "CloudTrail lookup-events: $(tail -1 "$TMP/err")"
fi

# Lambda: role + zip + create + invoke (rootless Podman launches a real runtime container)
cat > "$TMP/trust.json" <<'JSON'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}
JSON
python3 - "$TMP/fn.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("handler.py", "def handler(event, context):\n    return {'ok': True, 'echo': event}\n")
PY
if aws iam create-role --role-name "$ROLE" --assume-role-policy-document "file://$TMP/trust.json" >/dev/null 2>"$TMP/err" \
  && aws lambda create-function --function-name "$FN" --runtime python3.12 \
       --role "arn:aws:iam::${OOB_ACCOUNT_ID}:role/${ROLE}" --handler handler.handler \
       --zip-file "fileb://$TMP/fn.zip" >/dev/null 2>>"$TMP/err" \
  && aws lambda invoke --function-name "$FN" --cli-binary-format raw-in-base64-out --payload '{"probe":"rootless"}' "$TMP/out.json" >/dev/null 2>>"$TMP/err" \
  && grep -q '"ok": true' "$TMP/out.json"; then
  pass "Lambda create/invoke ($FN)"
else
  fail "Lambda round trip: $(tail -2 "$TMP/err") $(cat "$TMP/out.json" 2>/dev/null | head -c 200)"
fi

echo
if [[ "$FAIL" -eq 0 ]]; then
  ok "verify: $PASS checks passed"
  exit 0
else
  warn "verify: $PASS passed, $FAIL failed"
  exit 1
fi
