# Evidence capture

After you deploy the lab into your own AWS account, capture proof that each detection and audit control works. Keep raw captures in a local, git-ignored folder (for example `evidence-local/`) — **do not commit account IDs, emails, IPs or certificates** you do not want public. Redact before adding excerpts to `docs/evidence/`.

Use [TEMPLATE.md](TEMPLATE.md) as the checklist to fill in.

## Suggested directory

```
evidence-local/
  00-deploy/            terraform output, cdk outputs, SSM parameters (redacted)
  01-operator-access/   SSM session transcript excerpt, mock PiKVM mTLS 200/403/000 results
  02-attack-sims/       per-scenario CLI output + DynamoDB finding + SNS email screenshot
  03-detections/        Lambda log lines, CloudWatch Logs Insights results
  04-compliance/        compliance-scan invocation output
  05-cost/              billing/cost explorer screenshot, budget alarm
```

## Commands that produce evidence

```bash
REGION=us-east-1

# 1. Deployed parameters (redact account IDs before sharing)
aws ssm get-parameters-by-path --path /oob/lab --recursive --region "$REGION" \
  --query 'Parameters[].{Name:Name,Value:Value}' --output table

# 2. Findings created by the attack simulations
aws dynamodb scan --table-name oob-lab-findings --region "$REGION" \
  --query 'Items[].{detected_at:detected_at.S,detector_id:detector_id.S,severity:severity.S,title:title.S,principal:principal.S,source_ip:source_ip.S}' \
  --output table > evidence-local/02-attack-sims/findings.txt

# 3. Compliance scan (invoke manually instead of waiting for the daily schedule)
aws lambda invoke --function-name oob-lab-compliance-scan --region "$REGION" \
  evidence-local/04-compliance/scan-output.json && cat evidence-local/04-compliance/scan-output.json

# 4. Lambda logs for a finding
aws logs filter-log-events --region "$REGION" \
  --log-group-name /aws/lambda/oob-lab-notify-finding \
  --filter-pattern '"result"' --limit 20 \
  --query 'events[].message' --output text

# 5. Session Manager transcript objects written to the log bucket
BUCKET="$(aws ssm get-parameter --name /oob/lab/log-bucket --query Parameter.Value --output text --region "$REGION")"
aws s3 ls "s3://$BUCKET/ssm-sessions/" --recursive --region "$REGION"

# 6. Trail integrity
aws cloudtrail get-trail-status --region "$REGION" \
  --name "$(aws ssm get-parameter --name /oob/lab/trail-name --query Parameter.Value --output text)"
```

## CloudWatch Logs Insights queries

Run these in the console (Logs Insights) or with `aws logs start-query`.

**Mock PiKVM audit trail** — log group `/aws/oob/lab-host`:

```
fields @timestamp, client_cn, method, path, status, remote_addr
| filter event_type = "mock_pikvm_request"
| sort @timestamp desc
| limit 50
```

**Rejected mTLS attempts** (CN present but not allowlisted):

```
fields @timestamp, client_cn, path, status
| filter event_type = "mock_pikvm_request" and status = 403
| sort @timestamp desc
```

**Session Manager activity** — log group `/aws/oob/ssm`:

```
fields @timestamp, @message
| filter @message like /StartSession|session/
| sort @timestamp desc
| limit 50
```

## Manual screenshots worth taking

- SNS alert email for a HIGH/CRITICAL finding (subject and body) — redact the email address and any account ID.
- DynamoDB `oob-lab-findings` item detail for at least one finding per detector.
- EventBridge rule list in the console showing the 8 rules.
- CloudTrail event history showing `StopLogging` followed by `StartLogging` from scenario 3.
- S3 bucket properties showing Versioning Enabled and Object Lock enabled; permissions showing Block all public access.
- Security group for the lab host showing **no inbound rules**.
- Budgets alarm configured and current month cost.

## Redaction checklist

- [ ] 12-digit AWS account ID
- [ ] personal email address / phone
- [ ] public IPs (yours and the instance's), unless intentionally included
- [ ] any access key IDs (delete keys before/after capture; never show secrets)
- [ ] hostnames/usernames you do not want associated with the public repo
