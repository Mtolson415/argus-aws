# Argus — real-use implementation steps

How to take this repository from a clone to a working lab in **your own AWS account**, then run it,
prove the detections and tear it down. The local rootless Podman playground (`playground/podman/`) is
the zero-cost way to rehearse the workflow first; the steps below are the real-AWS path.

> **Own-account only.** This is a defensive portfolio/lab baseline. Do not point it at employer,
> customer or production environments. Attack simulations are in `scripts/attack/` and only target
> lab resources in the caller's account. See [SECURITY.md](../SECURITY.md).

Live `terraform apply` and `cdk deploy` are an operator step: they were not executed against AWS while
building this repository. Local validation (62 tests, Terraform validate, CDK synth, Floci apply of all
39 foundation resources, rootless Podman smoke checks) is recorded in the [README](../README.md#verification).

## 0. Prerequisites

| Requirement | Notes |
|---|---|
| AWS account | Single account, `us-east-1` recommended (free-tier oriented). Use an admin or deployment role; the script never creates IAM credentials. |
| Tools | Terraform ≥ 1.6, AWS CLI v2, Python ≥ 3.11, Node.js + npm, the CDK CLI (`npm install -g aws-cdk`), and the [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html). |
| Cost guardrail | Terraform creates an AWS Budgets alarm (`budget_limit_usd`, default `$5`). Expect ~$1/month for the optional KMS key plus public IPv4 while the host runs (~$3.65/month at 24/7; $0 while stopped). Details: [cost.md](cost.md). |
| Credentials | A named AWS profile with MFA is recommended (`export AWS_PROFILE=lab`). Do not use root for routine deployment. |
| Session Manager plugin | Required on the operator machine for `start-session` / port forwarding. |

## 1. Clone and configure

```sh
git clone https://github.com/Mtolson415/argus-aws.git
cd argus-aws
export AWS_PROFILE=lab        # or configure default credentials
export AWS_REGION=us-east-1
```

Optional: rehearse everything locally first with the rootless Podman playground (no AWS account needed):

```sh
cd playground/podman && ./install.sh --yes && ./gui.sh
# later: ./down.sh to stop, ./up-again.sh to restart stack + Terraform against Floci
```

## 2. Foundation — Terraform

Files: `terraform/`. Creates the VPC, zero-ingress security group, EC2 lab host + cloud-init,
IAM instance role and least-privilege `oob-operator` policy, CloudTrail trail + Object Lock S3 bucket,
CloudWatch log groups (optional CMK), Session Manager preferences, break-glass password, budgets, and
the `/oob/lab/*` SSM parameters the CDK stack reads.

```sh
cd terraform
cp terraform.tfvars.example terraform.tfvars
# edit terraform.tfvars: alert_email, budget_limit_usd, enable_kms_cmk, require_operator_mfa,
#                        object_lock_retention_days, instance_type, aws_region
terraform init
terraform plan -out=tfplan
terraform apply tfplan
terraform output
```

Key choices in `terraform.tfvars`:

| Variable | Default | Effect |
|---|---|---|
| `alert_email` | `""` | Email for AWS Budgets notifications (80% actual / 100% forecast). Also used by the CDK SNS subscription when `ALERT_EMAIL` is exported. |
| `enable_kms_cmk` | `true` | Customer-managed KMS key for the CloudWatch log groups (~$1/month). Set `false` for a strict $0 baseline. |
| `require_operator_mfa` | `true` | Adds an explicit-deny policy: `ssm:StartSession` requires MFA-authenticated temporary credentials. |
| `object_lock_retention_days` | `30` | Default GOVERNANCE-mode Object Lock retention on the CloudTrail bucket. |
| `budget_limit_usd` | `"5"` | Monthly AWS Budgets limit. |

Expected: `terraform output` shows the instance ID, log bucket, trail name, operator user and
`ssh_ingress_rule_count = 0`.

## 3. Detection stack — CDK (Python)

Files: `cdk/`. Creates 3 Lambdas, 2 DynamoDB tables, the SNS alert topic, 8 EventBridge rules
(5 CloudTrail API rules, root sign-in, console-login anomaly, daily compliance scan) and log groups.

```sh
cd ../cdk
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
npm install -g aws-cdk
export CDK_DEFAULT_REGION=us-east-1
export ALERT_EMAIL="you@example.com"     # optional; confirm the SNS email subscription afterwards
npx aws-cdk bootstrap "aws://$(aws sts get-caller-identity --query Account --output text)/us-east-1"
cdk deploy
```

Or run the wrapper from the repository root (preflight checks, prints the plan, asks you to type
`deploy`, copies `terraform.tfvars.example` if needed, runs Terraform then CDK bootstrap/deploy):

```sh
./scripts/deploy-aws.sh --region us-east-1
# non-interactive: ./scripts/deploy-aws.sh --yes --auto-approve
# parts: --terraform-only | --cdk-only
```

The wrapper does not create IAM credentials; operator setup is the next step.

## 4. Operator identity and MFA

The `oob-operator` IAM user is created with **no credentials**. Do this once as the account admin:

```sh
# optional CLI access key (needed for sts get-session-token from the CLI)
aws iam create-access-key --user-name oob-operator
# console password (optional; use a password manager)
aws iam create-login-profile --user-name oob-operator \
  --password '<strong-password>' --password-reset-required

# virtual MFA device
aws iam create-virtual-mfa-device --virtual-mfa-device-name oob-operator-mfa \
  --outfile /tmp/mfa.png --bootstrap-method QRCodePNG
# scan the QR code, then enable with two consecutive codes:
aws iam enable-mfa-device --user-name oob-operator \
  --serial-number "arn:aws:iam::<ACCOUNT_ID>:mfa/oob-operator-mfa" \
  --authentication-code1 123456 --authentication-code2 654321
```

Operator obtains **temporary** credentials (required when `require_operator_mfa = true`):

```sh
read -rsp "MFA code: " MFA_CODE; echo
CREDS=$(aws sts get-session-token \
  --serial-number "arn:aws:iam::<ACCOUNT_ID>:mfa/oob-operator-mfa" \
  --token-code "$MFA_CODE" --duration-seconds 3600 --output json)
export AWS_ACCESS_KEY_ID="$(jq -r .Credentials.AccessKeyId <<<"$CREDS")"
export AWS_SECRET_ACCESS_KEY="$(jq -r .Credentials.SecretAccessKey <<<"$CREDS")"
export AWS_SESSION_TOKEN="$(jq -r .Credentials.SessionToken <<<"$CREDS")"
export AWS_REGION=us-east-1
```

Long-lived keys without MFA cannot start sessions (explicit-deny policy with
`BoolIfExists aws:MultiFactorAuthPresent = false`). Details: [runbook §2](runbook.md#2-set-up-the-operator-admin-does-this-once).

## 5. Validate the access path

```sh
INSTANCE_ID="$(aws ssm get-parameter --name /oob/lab/instance-id --query Parameter.Value --output text)"

# Option A — inspect from inside an SSM shell (no cert copying)
aws ssm start-session --target "$INSTANCE_ID"
# inside the session:
sudo systemctl status mock-pikvm --no-pager
sudo curl --cacert /opt/oob/pki/ca/ca.crt \
  --cert /opt/oob/pki/client/operator.crt \
  --key /opt/oob/pki/client/operator.key \
  https://localhost:8443/api/status
```

Expected: `{"device": "mock-pikvm", "model": "ec2-simulated", "power": "on", ...}`. Option B (port-forward
from the laptop with the client certs) and the exact copy commands are in
[runbook §3](runbook.md#3-access-the-lab-host-and-mock-pikvm). Useful checks:

- `aws ssm describe-instance-information` shows the host as online.
- Session transcripts appear in CloudWatch Logs `/aws/oob/ssm` and S3 prefix `ssm-sessions/`.
- The mock PiKVM audit log ships to CloudWatch Logs `/aws/oob/lab-host`.

**Break-glass (optional dry run):** the bootstrap creates local user `oob-breakglass` with a password
stored in SSM SecureString `/oob/lab/breakglass-password` (admin-readable). EC2 Serial Console is
disabled by default at the account level; enable it only if you want the recovery path
(`aws ec2 enable-serial-console-access`). Procedure: [runbook §4](runbook.md#4-break-glass-ssm-unavailable).

## 6. Prove the detections

Run from your operator/admin shell in the repository root (own account only; each script asks you to
type `yes` and restores changes via `trap`):

```sh
./scripts/attack/01_iam_access_key_created.sh
./scripts/attack/02_iam_privesc_admin_attach.sh
./scripts/attack/03_cloudtrail_tamper.sh
./scripts/attack/04_s3_public_access_block_deleted.sh
./scripts/attack/05_ssm_session_started.sh
# 06 is manual: sign in as an IAM user from two different networks within an hour
# python3 scripts/attack/simulate_hid_proxy_event.py   # local synthetic HID correlation only
```

Wait ~15–60 seconds per scenario for CloudTrail → EventBridge → Lambda. Then:

```sh
aws dynamodb scan --table-name oob-lab-findings --region us-east-1 \
  --query 'Items[].{detected_at:detected_at.S,detector_id:detector_id.S,severity:severity.S,title:title.S}' \
  --output table

aws lambda invoke --function-name oob-lab-compliance-scan --region us-east-1 /tmp/scan.json && cat /tmp/scan.json
```

Expected findings: `OOB-IAM-001`, `OOB-IAM-003`, `OOB-LOG-001`, `OOB-S3-001`, `OOB-SSM-001`, and
`OOB-AUTH-002` from the manual login test; SNS emails if subscribed. Capture redacted evidence using
[evidence/README.md](evidence/README.md) and [evidence/TEMPLATE.md](evidence/TEMPLATE.md). See also
[detections.md](detections.md) and [runbook §5–6](runbook.md#5-run-the-attack-simulations).

## 7. Operate and tear down

- **Stop paying for the host when idle:** `aws ec2 stop-instances --instance-ids "$INSTANCE_ID"` (releases
  the public IPv4 and stops instance-hours; SSM is unavailable until you start it again). Start with
  `aws ec2 start-instances --instance-ids "$INSTANCE_ID"`.
- **Third-party client certificates:** issue with `/opt/oob/pki/issue-client.sh <name>` (as root via SSM).
  A new CN is rejected with `403` until added to `OOB_ALLOWED_CLIENT_CNS` in `mock-pikvm.service`
  (default `operator`), then `systemctl daemon-reload && systemctl restart mock-pikvm`.
- **Logs and findings:** CloudTrail/S3 Object Lock bucket (`/oob/lab/log-bucket`), CloudWatch log groups
  `/aws/oob/ssm` and `/aws/oob/lab-host`, DynamoDB `oob-lab-findings` (TTL 90 days) and SNS alerts.
- **Teardown:** `./scripts/teardown.sh` — destroys the CDK stack, empties the Object-Locked bucket with
  `BypassGovernanceRetention`, then runs `terraform destroy`. Type `destroy` when prompted. Check the
  console for leftover Budgets/SSM parameters. Local playground cleanup is separate: `playground/podman/purge.sh`.
- **Troubleshooting:** [runbook §8](runbook.md#8-troubleshooting) and [cost.md](cost.md).

## 8. Before using this beyond a lab

This repository is a single-account lab baseline with deliberate free-tier shortcuts. For any real
operational or company use, implement the production reference design in
[architecture.md](architecture.md) and the ADRs in [decisions.md](decisions.md):

1. Separate OOB, workload and log-archive accounts under AWS Organizations with SCPs protecting
   CloudTrail, GuardDuty, Security Hub and Config; IAM Identity Center permission sets with MFA.
2. Private subnets and VPC interface endpoints (`ssm`, `ssmmessages`, `ec2messages`); no public IPv4 on
   the lab host. Replace the EC2 mock with a real PiKVM/JetKVM dialing outbound WireGuard/Headscale or
   AWS IoT Secure Tunneling with X.509 device certificates.
3. `step-ca` (or ACM Private CA) for automated mTLS issuance and rotation; alarms on certificate expiry.
4. Organization CloudTrail trail to a separate log-archive account with COMPLIANCE-mode Object Lock and a
   KMS CMK; GuardDuty, Security Hub and AWS Config conformance packs.
5. Ship findings and session/audit logs to a SIEM with paging; convert the Sigma rules to scheduled
   queries; add CloudTrail data events for the log bucket.
6. Document an incident-response runbook and break-glass procedure, and test restoration from backups.

[Michael Tolson](https://miketolson.com/) · [GitHub](https://github.com/Mtolson415) · [LinkedIn](https://www.linkedin.com/in/tolsonm)
