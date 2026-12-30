# Cost

Single account, `us-east-1`, single `t2.micro`, everything consolidated on one host. Free-tier terms depend on when your account was created — verify your plan in the Billing console. The table below assumes the classic 12-month free tier (750 h `t2.micro`, 30 GiB EBS, 5 GiB S3, CloudWatch/Lambda/DynamoDB allowances).

## What Terraform/CDK create and what each costs

| Resource | Free-tier status | Monthly estimate |
|---|---|---|
| `t2.micro` lab host (750 h) | free for 12 months | $0 within 750 h |
| 20 GiB gp3 EBS root | free within 30 GiB | $0 |
| EBS encryption (AWS-managed key) | free | $0 |
| Public IPv4 on the lab host | **not free** (~$0.005/h) | **~$3.65 if always on; $0 while stopped** |
| VPC, subnet, IGW, SG, route tables | free | $0 |
| SSM Session Manager sessions | free (management) | $0 |
| SSM Parameter Store (Standard, 6 strings + 1 SecureString) | free tier | $0 |
| CloudTrail trail (management events, single region) | free (one trail mgmt events) | $0 |
| S3 log bucket (small volume, versioned) | free within 5 GiB | $0 |
| S3 Object Lock | no extra charge | $0 |
| S3 requests (PutObject/GetObject) | small; within allowances | ~$0 |
| CloudWatch Logs (2 groups, 7-day retention) | 5 GiB ingest / 5 GiB storage free | $0 at lab volume |
| CloudWatch agent | free | $0 |
| KMS CMK (`enable_kms_cmk = true`, default) | **not free** ($1/key/month) | **~$1.00** (set `false` for $0) |
| AWS Budgets (2 budgets) | first 2 budgets free | $0 |
| Lambda (3 functions, low invocations, 128 MB) | 1M requests + 400,000 GB-s free | $0 |
| EventBridge rules (8) + CloudTrail events | AWS-service events free; schedule negligible | $0 |
| SNS (email, few messages) | 1,000 email notifications free tier | $0 |
| DynamoDB on-demand (2 small tables, TTL) | 25 GB storage free tier | $0 |
| IAM, STS | free | $0 |
| **Total** | | **~$1.00/month if the host is stopped between sessions; ~$4.65/month if left running 24/7** |

### How to stay at ~$1/month

- **Stop the instance** when not using it (the public IPv4 is released on stop, and instance-hours stop accruing):
  ```bash
  aws ec2 stop-instances --instance-ids "$(aws ssm get-parameter --name /oob/lab/instance-id --query Parameter.Value --output text)"
  ```
  Note: a stopped instance is not reachable via SSM until started again (`aws ec2 start-instances`). The public IPv4 may change on start.
- Or **destroy everything between demos** with `scripts/teardown.sh` and re-apply when needed (the $1 CMK is then the only thing that would otherwise remain — destroy removes it too, so spend is $0 between demos).
- Set `enable_kms_cmk = false` in `terraform.tfvars` for a strict $0 baseline (log groups then use the AWS-owned `logs` key).
- A monthly AWS Budgets alarm is created at `budget_limit_usd` (default `$5`, 80% actual and 100% forecast notifications when `alert_email` is set).

### Why not skip the public IPv4?

The SSM and CloudWatch agents need outbound HTTPS. Alternatives are priced monthly regardless of use:

| Approach | Approx monthly | Notes |
|---|---|---|
| Public subnet + IGW + zero-ingress SG (chosen) | ~$3.65 while running | public address exists but no inbound rule/listener |
| NAT Gateway | ~$32 + data | rejects the free-tier goal |
| 3 SSM interface endpoints + S3 gateway endpoint (1 AZ) | ~$22 | private subnets, no public IP |
| Self-managed NAT instance | ~$3.65 public IPv4 + another instance's hours | exceeds the 750 h allowance if always on with the lab host |

## Paid upgrades (documented, not enabled)

| Upgrade | Approx monthly |
|---|---|
| GuardDuty (small account, no data events) | few $ (30-day free trial) |
| Security Hub + AWS Config (≈ 100 items/rules) | ~$10–15+ (30-day trials) |
| VPC interface endpoints for private subnets | ~$22 (3 endpoints, 1 AZ) |
| AWS IoT Secure Tunneling for a real on-prem PiKVM | per active tunnel minute |
| OpenSearch Service (small) | ~$25+ |
| Multi-account (log archive + OOB accounts) | $0 extra for the accounts themselves; endpoints/NAT in the OOB account |

## Cost guardrails in the repo

- `terraform/budgets.tf` — monthly cost budget with optional email notifications.
- `terraform/terraform.tfvars.example` — `budget_limit_usd`, `enable_kms_cmk`, `alert_email`.
- `docs/runbook.md` — stop/start and teardown procedures.
- `scripts/teardown.sh` — CDK destroy → bucket empty (GOVERNANCE bypass) → Terraform destroy.
