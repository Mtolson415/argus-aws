# Terraform — foundation

Manages the OOB lab foundation in a single AWS account (`us-east-1` by default):
VPC/subnet/SG (zero ingress), EC2 lab host + cloud-init, IAM (instance role + least-privilege operator user), CloudTrail + Object Lock S3 log bucket, CloudWatch log groups + optional KMS CMK, SSM Session Manager preferences, break-glass password parameter, AWS Budgets alarm, and the `/oob/lab/*` SSM parameter contract read by the CDK stack.

## Usage

```bash
cp terraform.tfvars.example terraform.tfvars   # edit alert_email / enable_kms_cmk / budget_limit_usd
terraform init
terraform plan -out=tfplan
terraform apply tfplan
```

Then deploy the detection stack: see [`../cdk/README.md`](../cdk/README.md). Deploy Terraform first: CDK resolves `/oob/lab/log-bucket` and `/oob/lab/trail-name` at deploy time.

## Remote state (optional)

By default the lab uses local state (git-ignored). For remote state:

```bash
cd bootstrap
terraform init
terraform apply -var="state_bucket_name=oob-lab-tfstate-<unique-suffix>"
# copy the printed backend snippet into ../backend.tf, then:
cd .. && terraform init -migrate-state
```

The state bucket and lock table are not managed by the main root and survive `scripts/teardown.sh`; delete them manually when you are done with the lab.

## Destroy

The log bucket is Object-Locked and versioned with `force_destroy = false`, so a plain `terraform destroy` fails once CloudTrail has written objects. Use the repo-level script:

```bash
../scripts/teardown.sh
```

It destroys the CDK stack, empties the bucket versions with `BypassGovernanceRetention`, then runs `terraform destroy`.

## Costs

See [`../docs/cost.md`](../docs/cost.md). Headline: `enable_kms_cmk` is ~$1/month; the lab host's public IPv4 is ~$0.005/hour **while running** (stopped instances do not accrue public IPv4 or instance-hour charges). Stop the instance between sessions, or destroy the stack.

## Notes / limitations

- The SG has **no ingress rules** by design. Do not add SSH; use SSM Session Manager (`docs/runbook.md`).
- The mock PiKVM is a cloud simulation of an IP-KVM appliance; see `docs/decisions.md` ADR-005.
- `SSM-SessionManagerRunShell` in this root is the account-level Session Manager preferences document. Destroying the root deletes it.
- The break-glass password is generated into Terraform state (`random_password`); protect state accordingly.
