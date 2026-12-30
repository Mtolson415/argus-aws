# Changelog

## 0.2.0 — 2026-12-30

### Rootless Podman local AWS playground (`playground/podman/`)
- `install.sh` + `up.sh`/`down.sh`/`status.sh`/`logs.sh`/`gui.sh`/`verify.sh`/`purge.sh`: pinned images and user-level tools, rootless `podman.socket` + `floci-net`, Floci 2.7.0 AWS API, Floci Web Console sidecar, DynamoDB Admin, and an nginx portal landing page.
- `env.sh` and a `lib/common.sh` with a `PRIV_CMD` elevation shim (`admin` preferred, `sudo` fallback; host package installation only, never inside VMs).
- `terraform-local.sh` + `terraform/floci_override.tf`: runs the lab foundation against Floci on a throwaway copy.
- `bridge/cloudtrail_to_eventbridge.py`: forwards Floci CloudTrail `LookupEvents` history to EventBridge and emits synthetic console-login events; unit tests in `playground/podman/tests/`.
- `synth/` + `synth.sh`: synthetic data machine (`oob-synth` container on `floci-net`) generating findings for every detector, login baselines, S3 exports/audit/screenshots, CloudWatch log streams, SNS/SQS messages, CloudTrail-shaped EventBridge events and `/oob/synth/last-run`; wired into `up.sh`/`down.sh`/`status.sh`/`logs.sh`/`verify.sh`/`purge.sh`; 20 unit tests.
- `up-again.sh`: one-command restart after `down.sh` — stack up, Terraform foundation against Floci, synth restart, verification. `terraform-local.sh` now pauses `oob-synth` and clears existing Floci `/aws/oob/*` log groups before apply/destroy so Terraform owns them.
- `scripts/deploy-aws.sh` + `docs/real-use.md`: real AWS deployment wrapper (preflight, Terraform, CDK bootstrap/deploy) and end-to-end implementation steps for own-account use.
- `vms/`: rootless QEMU/KVM cloud-init VM lifecycle (Ubuntu 24.04/22.04, Debian 12) with checksum-verified downloads and no admin/sudo.

### Lab fixes found while testing against Floci
- Converted the operator IAM policy from an inline user policy to a customer-managed policy (`aws_iam_policy` + `aws_iam_user_policy_attachment`), avoiding the 2,048-byte inline limit and keeping least-privilege policy growth safe.

## 0.1.0 — 2026-12-30

Initial build through Phase 5.

### Phase 1 — Foundation (Terraform)
- VPC/subnet/IGW, zero-ingress lab-host security group with DNS/HTTP/HTTPS egress.
- EC2 `t2.micro` Ubuntu 22.04 lab host (IMDSv2 required, encrypted root, cloud-init gzip multipart).
- IAM: lab-host instance role (SSM core, CloudWatch agent, break-glass read, CMK log access) and
  least-privilege `oob-operator` user with optional explicit-deny MFA policy.
- CloudTrail trail into versioned Object-Locked S3 bucket (GOVERNANCE, 30 d), TLS-only bucket policy,
  public access block; CloudWatch log groups (`/aws/oob/ssm`, `/aws/oob/lab-host`) with optional CMK.
- SSM Session Manager preferences (S3 + CloudWatch session logging, idle/max timeouts).
- Break-glass password in SSM SecureString; AWS Budgets alarm; `/oob/lab/*` SSM parameter contract.

### Runtime (`lab/`)
- `mock-pikvm` mTLS HTTPS API (status/screen/power/hid), CN allowlist, JSONL audit log, hardened systemd unit.
- OpenSSL internal CA and client issuance scripts.
- CloudWatch agent shipping bootstrap + mock PiKVM audit logs.

### Phase 2 — Detection stack (CDK for Python)
- 3 Lambdas (`notify_finding`, `login_anomaly`, `compliance_scan`), 2 DynamoDB tables, SNS topic.
- 8 EventBridge rules (IAM access key/login profile, IAM privilege escalation, CloudTrail tampering,
  SSM StartSession, S3 access controls, root console login, console login anomaly, daily compliance scan).
- Terraform→CDK contract via SSM Parameter Store.

### Phase 3 — Attack simulations
- Own-account scripts 01–05 (access key, policy attach, CloudTrail tamper, S3 public access block,
  SSM port-forward) and manual scenario 06 (login anomaly); cleanup via `trap`.
- Teardown script with Object Lock GOVERNANCE bypass bucket emptying; operator port-forward helper.

### Phase 4 — Hardware-angle detection
- Sigma rule for unrecognized USB HID composite device (Windows Security 6416).
- HID-proxy correlator (unknown HID attach + egress within 300 s) with synthetic sample events and
  simulation script.

### Phase 5 — Documentation, tests, CI
- Docs: architecture, threat model (STRIDE), ADRs, runbook, cost, detection catalog, writeup, evidence templates.
- 42 unit tests, Sigma structure validation, CDK synth check, Terraform fmt/validate, CI workflow, Makefile.
