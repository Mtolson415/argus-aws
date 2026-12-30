# Runbook

Everything in this runbook is performed against **your own lab account**.

## 1. Deploy

```bash
# Foundation (Terraform)
cd terraform
cp terraform.tfvars.example terraform.tfvars  # optional: alert_email, budget_limit_usd, enable_kms_cmk
terraform init && terraform apply

# Detection stack (CDK for Python) — reads /oob/lab/* written by Terraform
cd ../cdk
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
npm install -g aws-cdk 2>/dev/null || true
export CDK_DEFAULT_REGION=us-east-1
export ALERT_EMAIL="you@example.com"   # optional SNS subscription (confirm the emailed subscription)
npx aws-cdk bootstrap "aws://$(aws sts get-caller-identity --query Account --output text)/us-east-1"  # first CDK use only
cdk deploy
```

Confirm the SNS email subscription if `ALERT_EMAIL` was set. Record outputs:

```bash
aws ssm get-parameters-by-path --path /oob/lab --query 'Parameters[].{Name:Name,Value:Value}' --output table --region us-east-1
```

## 2. Set up the operator (admin does this once)

The `oob-operator` IAM user exists with **no credentials**. Create a console password and an MFA device, and optionally a CLI access key. The explicit-deny policy blocks `ssm:StartSession` unless the caller authenticated with MFA (`BoolIfExists aws:MultiFactorAuthPresent = false`).

```bash
# optional CLI access key (needed for sts get-session-token from the CLI)
aws iam create-access-key --user-name oob-operator
aws iam create-login-profile --user-name oob-operator --password '<strong-password>' --password-reset-required

# virtual MFA
aws iam create-virtual-mfa-device --virtual-mfa-device-name oob-operator-mfa \
  --outfile /tmp/mfa.png --bootstrap-method QRCodePNG
# scan the QR code, then enable with two consecutive codes:
aws iam enable-mfa-device --user-name oob-operator \
  --serial-number "arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):mfa/oob-operator-mfa" \
  --authentication-code1 123456 --authentication-code2 654321
```

Operator: exchange the access key + MFA code for **temporary credentials**:

```bash
read -rsp "MFA code: " MFA_CODE; echo
CREDS=$(aws sts get-session-token \
  --serial-number "arn:aws:iam::<ACCOUNT_ID>:mfa/oob-operator-mfa" \
  --token-code "$MFA_CODE" --duration-seconds 3600 --output json)
export AWS_ACCESS_KEY_ID="$(jq -r .Credentials.AccessKeyId <<<"$CREDS")"
export AWS_SECRET_ACCESS_KEY="$(jq -r .Credentials.SecretAccessKey <<<"$CREDS")"
export AWS_SESSION_TOKEN="$(jq -r .Credentials.SessionToken <<<"$CREDS")"
export AWS_REGION=us-east-1
```

(With IAM Identity Center in production, `aws sso login` replaces this step.)

## 3. Access the lab host and mock PiKVM

Prerequisite: the [AWS Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html).

### Option A — inspect from inside an SSM shell (simplest)

```bash
aws ssm start-session --target "$(aws ssm get-parameter --name /oob/lab/instance-id --query Parameter.Value --output text)"
# inside the session (ssm-user):
sudo systemctl status mock-pikvm --no-pager
sudo curl --cacert /opt/oob/pki/ca/ca.crt \
  --cert /opt/oob/pki/client/operator.crt \
  --key /opt/oob/pki/client/operator.key \
  https://localhost:8443/api/status
```

Every request is written to `/var/log/oob/mock-pikvm.log` and shipped to CloudWatch Logs `/aws/oob/lab-host`.

### Option B — port-forward from your laptop (mTLS end-to-end)

1. Copy the client material from the host (in an SSM shell):
   ```bash
   sudo tar -C /opt/oob/pki -czf - ca/ca.crt client/operator.crt client/operator.key | base64 -w0
   ```
2. Decode locally:
   ```bash
   mkdir -p operator-client && cd operator-client
   echo '<paste-base64>' | base64 -d | tar -xzf -
   cd .. && chmod 600 operator-client/client/operator.key
   ```
3. Start the tunnel (terminal 1):
   ```bash
   ./scripts/operator_port_forward.sh
   ```
4. Call the API (terminal 2):
   ```bash
   CACERT=operator-client/ca/ca.crt
   CERT=operator-client/client/operator.crt
   KEY=operator-client/client/operator.key
   curl --cacert "$CACERT" --cert "$CERT" --key "$KEY" https://localhost:8443/api/status
   curl --cacert "$CACERT" --cert "$CERT" --key "$KEY" -X POST \
     -H 'Content-Type: application/json' -d '{"action":"reset"}' https://localhost:8443/api/power
   curl --cacert "$CACERT" --cert "$CERT" --key "$KEY" -X POST \
     -H 'Content-Type: application/json' -d '{"keys":["ctrl","alt","del"]}' https://localhost:8443/api/hid
   curl --cacert "$CACERT" --cert "$CERT" --key "$KEY" https://localhost:8443/api/screen -o screen.svg
   ```

Expected results: `200` with JSON; using a cert without an allowlisted CN returns `403`; no client cert fails the TLS handshake.

### Issue an additional client certificate

```bash
# as root via SSM shell:
sudo /opt/oob/pki/issue-client.sh alice      # 180 days, CN=alice
# alice is rejected until added to the allowlist. Allowlists are read from OOB_ALLOWED_CLIENT_CNS
# in mock-pikvm.service (default "operator"). Set it in the unit and `daemon-reload && restart`.
```

## 4. Break-glass (SSM unavailable)

The bootstrap created local user `oob-breakglass` with a generated password stored in SSM SecureString `/oob/lab/breakglass-password` (readable by account admins and the instance role only).

1. Account admin enables the account-level EC2 Serial Console setting (disabled by default):
   ```bash
   aws ec2 enable-serial-console-access --region us-east-1
   ```
2. Open the serial console: AWS console → EC2 → select `oob-lab-lab-host` → **Connect → EC2 Serial Console** (or recent AWS CLI: `aws ec2-instance-connect ssh --instance-id <id> --connection-type serial-console`).
3. Log in as `oob-breakglass` with the password:
   ```bash
   aws ssm get-parameter --name /oob/lab/breakglass-password --with-decryption --query Parameter.Value --output text
   ```
4. Recover, e.g. `sudo systemctl restart amazon-ssm-agent` or inspect `/var/log/oob/bootstrap.log`.
5. Rotate: destroy/recreate Terraform or update the password parameter and reset the local password.

Rotate a compromised client certificate: remove/reissue with `/opt/oob/pki/issue-client.sh`, remove the old CN from the allowlist, restart `mock-pikvm`.

## 5. Run the attack simulations

From a machine with admin/operator credentials (own account only):

```bash
./scripts/attack/01_iam_access_key_created.sh
./scripts/attack/02_iam_privesc_admin_attach.sh
./scripts/attack/03_cloudtrail_tamper.sh
./scripts/attack/04_s3_public_access_block_deleted.sh
./scripts/attack/05_ssm_session_started.sh
python3 scripts/attack/simulate_hid_proxy_event.py
# Scenario 6 is manual: see scripts/attack/06_console_login_anomaly.md
```

Allow 15–60 seconds after each for CloudTrail → EventBridge → Lambda. Scenarios 3 and 4 temporarily change logging/public-access settings and restore them in a `trap`; confirm the "restored" message.

## 6. Verify findings and capture evidence

See [evidence/README.md](evidence/README.md) for the capture checklist and queries. Quick commands:

```bash
# Findings (newest first in your own sorting; DynamoDB Scan is fine for a lab)
aws dynamodb scan --table-name oob-lab-findings --region us-east-1 \
  --query 'Items[].{detected_at:detected_at.S,severity:severity.S,detector_id:detector_id.S,title:title.S}' \
  --output table

# CloudTrail trail status
aws cloudtrail get-trail-status --name "$(aws ssm get-parameter --name /oob/lab/trail-name --query Parameter.Value --output text)" --region us-east-1

# Mock PiKVM audit log (CloudWatch Logs Insights)
# fields @timestamp, client_cn, method, path, status
# | filter event_type = "mock_pikvm_request"
# | sort @timestamp desc | limit 50

# SSM session transcripts live in log group /aws/oob/ssm and s3://<log-bucket>/ssm-sessions/
```

## 7. Teardown

```bash
./scripts/teardown.sh
```

Order matters: CDK stack first, then the Object-Locked bucket is emptied with `BypassGovernanceRetention` (`scripts/empty_bucket.py`), then `terraform destroy`. Type `destroy` when prompted. Check the console for leftover Budgets/SSM parameters.

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Instance not listed in `aws ssm describe-instance-information` | SSM agent not up / no egress / instance role missing | check `/var/log/oob/bootstrap.log` via Serial Console; verify SG egress 443 and `AmazonSSMManagedInstanceCore` — remember there is **no ingress** by design |
| `cdk deploy` fails on `/oob/lab/log-bucket` | Terraform not applied yet | run `terraform apply` first (CDK resolves the params at deploy/synth) |
| Session starts but logs missing | operator lacks S3 `PutObject`, CloudWatch log stream, or KMS rights | re-check operator policy; logs are encrypted with the CMK when `enable_kms_cmk = true` |
| CloudWatch agent not uploading | agent install failed (network/apt) | via SSM: `sudo systemctl status amazon-cloudwatch-agent`, `/opt/aws/amazon-cloudwatch-agent/logs/amazon-cloudwatch-agent.log`; re-run `/opt/oob/bootstrap.sh` |
| Attack script shows no finding after 60s | EventBridge propagation delay; stack not deployed; wrong region | check Lambda CloudWatch log group `/aws/lambda/oob-lab-notify-finding`, confirm `CDK_DEFAULT_REGION=us-east-1`, wait another 60s |
| `301` / MFA denied on `ssm:StartSession` | using long-lived creds or no MFA | obtain temporary credentials with MFA (`get-session-token`) or temporarily set `require_operator_mfa = false` |
| Terraform destroy fails deleting bucket | objects under Object Lock | run `python3 scripts/empty_bucket.py <bucket> us-east-1` (requires `s3:BypassGovernanceRetention`), then retry |
| Budget alert fires | public IPv4 while instance runs / CMK | stop or destroy the instance; see [cost.md](cost.md) |
