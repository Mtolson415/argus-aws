# Evidence log (template)

Copy to `docs/evidence/YYYY-MM-DD-deployment.md` after deploying to your own account and redact before committing.

- **Date (UTC):**
- **Region:** us-east-1
- **Account (last 4 only, e.g. `...1234`):**
- **Terraform applied commit:**
- **CDK deployed commit:**

## 1. Deployment

- [ ] `terraform output` captured (redacted)
- [ ] `cdk deploy` succeeded; stack outputs captured
- [ ] SNS email subscription confirmed
- [ ] `ssh_ingress_rule_count = 0`

Paste redacted excerpt:

```
terraform outputs...
cdk outputs...
```

## 2. Operator access and mTLS enforcement

- [ ] SSM shell session opened; transcript appears in `/aws/oob/ssm` and/or S3 `ssm-sessions/`
- [ ] `curl .../api/status` with `operator` cert → `200` JSON
- [ ] `curl .../api/status` with non-allowlisted CN (e.g. `alice`) → `403`
- [ ] `curl .../api/status` without client cert → handshake failure
- [ ] Mock PiKVM audit log shows allowed and rejected requests in `/aws/oob/lab-host`

Paste redacted excerpt:

```
...
```

## 3. Attack simulations → findings

| # | Scenario | Detector | Finding ID (redacted) | SNS received | Notes |
|---|---|---|---|---|---|
| 1 | IAM access key created | OOB-IAM-001 | | | |
| 2 | AdministratorAccess attached | OOB-IAM-003 | | | |
| 3 | CloudTrail stop/start | OOB-LOG-001 | | | |
| 4 | S3 public access block removed | OOB-S3-001 | | | |
| 5 | SSM port-forward session | OOB-SSM-001 | | | |
| 6 | Console login from new IP | OOB-AUTH-002 | | | |
| 7 | Synthetic HID proxy events | OOB-USB-001 | n/a (local) | n/a | |

## 4. Compliance scan

- [ ] Manual invoke returns `{"findings": 0}` with healthy controls
- [ ] (optional) Intentionally break one control and confirm the matching `OOB-CFG-00x` finding

```
...
```

## 5. Cost

- [ ] AWS Budgets alarm present at $5 monthly
- [ ] Current month-to-date cost screenshot / note (expect ~$1 CMK + hourly public IPv4 while running)

## 6. Cleanup

- [ ] `scripts/teardown.sh` completed
- [ ] No leftover EC2/S3/CloudTrail/KMS/DynamoDB resources in the region
- [ ] Attack test IAM user/groups removed
