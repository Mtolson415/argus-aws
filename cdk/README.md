# CDK — detection stack (Python)

Deploys the detection plane: 3 Lambda functions, 2 DynamoDB tables, 1 SNS topic, 8 EventBridge rules (5 CloudTrail API rules + root sign-in + login anomaly + daily compliance scan), and their log groups/IAM roles.

## Prerequisites

- Terraform foundation applied first (the stack reads `/oob/lab/log-bucket` and `/oob/lab/trail-name` from SSM Parameter Store at deploy time).
- Python ≥ 3.11 and Node.js (for the CDK CLI).

## Deploy

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
npm install -g aws-cdk            # or prefix commands with npx
export CDK_DEFAULT_REGION=us-east-1
export ALERT_EMAIL="you@example.com"   # optional; confirm the SNS email subscription

cdk bootstrap "aws://$(aws sts get-caller-identity --query Account --output text)/us-east-1"   # first CDK use in the account/region
cdk deploy
```

`CDK_DEFAULT_ACCOUNT` is optional; CDK resolves the account from your credentials.

## What it creates

| Resource | Name | Notes |
|---|---|---|
| SNS topic | `oob-lab-alerts` | optional email subscription via `ALERT_EMAIL` |
| DynamoDB | `oob-lab-findings` | PK `finding_id`, SK `detected_at`, TTL `expires_at` (90 days) |
| DynamoDB | `oob-lab-login-baseline` | PK `username`; `last_ip`, `last_seen_epoch` |
| Lambda | `oob-lab-notify-finding` | CloudTrail event → normalized finding → DynamoDB + SNS |
| Lambda | `oob-lab-login-anomaly` | console login baseline / new source IP within 3600 s |
| Lambda | `oob-lab-compliance-scan` | daily: trail logging, S3 public access block, open admin ports, root MFA |
| EventBridge rules | 8 | see `docs/detections.md` |

## Local synth / tests

```bash
# from the repo root, with repo-root requirements-dev installed:
pytest -q tests
cd cdk && pip install -r requirements.txt && CDK_OUTDIR=cdk.out python app.py
```

`CDK_OUTDIR` is only needed when invoking `app.py` directly; the CDK CLI sets it.

## Destroy

```bash
cdk destroy --force
```

Use `scripts/teardown.sh` from the repo root to destroy both stacks in the right order.
