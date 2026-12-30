# Architecture Decision Records

Each decision records what the free-tier lab does, the production alternative, and the trade-off.

---

## ADR-001 — Defensive lab only; own-account attack simulations

**Decision.** The repository is a defensive security lab. The "attack" scripts only target lab resources in the operator's own account, clean up with `trap`, and exist to validate detections.

**Why.** The value for a cloud security portfolio is demonstrating that a control plane is monitored — not demonstrating how to fool a real employer's location controls. The earlier concept of spoofing presence on an employer-owned laptop was rejected: it is deception with employment, tax-residency and possibly legal consequences, and it is not a legitimate portfolio story. This lab deliberately reframes the hardware-angle interest as *detecting* a rogue USB HID / IP-KVM proxy (`OOB-USB-001`) and operating a legitimate out-of-band management plane.

---

## ADR-002 — Free-tier network vs production private-subnet design

**Decision.** For the free-tier lab: public subnet + Internet Gateway + a security group with **zero ingress rules**, egress limited to DNS 53, HTTP 80 and HTTPS 443. No NAT Gateway, no VPC interface endpoints.

**Context.** The SSM agent and CloudWatch agent need outbound HTTPS to AWS APIs. Options:

| Option | Approx monthly cost | Verdict |
|---|---|---|
| NAT Gateway | ~$32 + data | rejected for lab |
| 3 SSM interface endpoints (ssm, ssmmessages, ec2messages), 1 AZ | ~$22 | rejected for lab |
| Public subnet + IGW + zero-ingress SG | public IPv4 ~$3.65/month if always on; $0 while instance stopped | **chosen** |

**Trade-off.** Public IPv4 is billed hourly whenever the instance runs (AWS public IPv4 charge, ~$0.005/h). There is no inbound path (SG has no ingress rules, no listener on public interfaces), but the instance has a public address. The operator should stop or destroy the host between sessions to keep spend ~$1/month (the optional CMK). The production design removes the public IP entirely and pays for private networking.

---

## ADR-003 — Open-source services on a consolidated EC2 instead of paid managed services

**Decision.** Replace paid services with OSS/lightweight components that fit one `t2.micro` (750 instance-hours/month = one always-on micro) and serverless services:

| Paid AWS service | Lab substitute | Trade-off / production path |
|---|---|---|
| ACM Private CA | OpenSSL CA + `gen-pki.sh` / `issue-client.sh` on the host | manual rotation; production: `step-ca` or ACM PCA |
| IoT Secure Tunneling / AWS Client VPN | SSM Session Manager port-forwarding to the mock appliance; production real PiKVM uses outbound WireGuard/Headscale or IoT Secure Tunneling | lab simulates the appliance locally; no inbound ports anywhere |
| GuardDuty | custom `login_anomaly` + `notify_finding` Lambdas + Sigma rules | no threat-intel feed; production: GuardDuty + this logic |
| Security Hub / AWS Config | `compliance_scan` Lambda (4 checks) + Sigma rules | limited check set; production: Config/Security Hub/Prowler |
| OpenSearch / Athena | DynamoDB findings + CloudWatch Logs Insights; Sigma rules in git | no full-text SIEM; production: OpenSearch/Athena |
| Secrets Manager | SSM SecureString (break-glass password), no other secrets | no rotation; production: Secrets Manager + KMS |
| KMS CMK for S3 | SSE-S3 for the CloudTrail bucket; optional CMK only for CloudWatch log groups | S3 logs use AWS-managed encryption; production: CMK + bucket key |

**Why.** These substitutions keep the lab near $0–1/month while demonstrating the same security properties. Self-hosting means owning patching, certificate rotation, backups and single points of failure on the lab host; that trade-off is documented rather than hidden. The OSS path is also a stronger interview artifact because design choices and failure modes are visible.

**Instance-hours constraint.** The free tier provides 750 hours per month of `t2.micro` — enough for one always-on instance, or multiple instances running only part of the month. The lab therefore consolidates the CA, mock appliance, agents and break-glass account on a single host rather than one instance per service.

---

## ADR-004 — Terraform owns the foundation, CDK (Python) owns detection

**Decision.** Terraform manages VPC, IAM, CloudTrail, S3, KMS, SSM, EC2 and budgets. AWS CDK for Python manages EventBridge rules, Lambdas, DynamoDB tables, SNS and the scheduled compliance scan. Terraform publishes values to SSM Parameter Store (`/oob/lab/*`); CDK resolves `/oob/lab/log-bucket` and `/oob/lab/trail-name` via `{{resolve:ssm:...}}`.

**Why.** Two IaC tools managing the same resources is a maintenance trap. The split keeps each tool on its strength and creates an explicit, one-way parameter contract. Deploy order is Terraform → CDK; destroy order is CDK → Terraform (`scripts/teardown.sh` enforces it).

---

## ADR-005 — EC2 mock PiKVM instead of physical hardware

**Decision.** Simulate the IP-KVM appliance with an EC2-hosted Python service behind mTLS.

| Real PiKVM capability | Mock implementation |
|---|---|
| HDMI capture / screen view | `GET /api/screen` returns an SVG capture placeholder |
| USB HID keyboard/mouse | `POST /api/hid` accepts `keys` or `text` and audits it |
| Power control (ATX/relay) | `POST /api/power` with `on`/`off`/`reset` |
| Webcam passthrough | reported as `simulated` in `/api/status` |
| Device identity / transport | TLS server certificate from lab CA; client certificates required with CN allowlist |

**Why.** No hardware is needed to demonstrate the access architecture, mTLS enforcement, audit logging and detection. The limitation is that physical USB/HID telemetry cannot be produced by a cloud EC2 instance — Phase 4 therefore uses synthetic events and documents the real telemetry sources (Windows Event 6416/Sysmon, Linux USBGuard/udev, Zeek/EDR).

---

## ADR-006 — Single account limitations

**Decision.** Use a single AWS account for the free-tier lab.

**Limits.** No SCPs, no separate log-archive account, and the account administrator can tamper with logs and detections. The Object Lock bucket policy and IAM least privilege reduce accidental exposure, not a determined admin.

**Production fix.** Separate OOB, workload and log-archive accounts under AWS Organizations; SCPs denying `cloudtrail:StopLogging`, `guardduty:DeleteDetector`, `securityhub:DisableSecurityHub`, `config:DeleteConfigurationRecorder`; cross-account trail delivery with KMS CMK.

---

## ADR-007 — Object Lock GOVERNANCE (not COMPLIANCE) with 30-day retention

**Decision.** The CloudTrail bucket is created with Object Lock enabled, versioning on, and a default GOVERNANCE-mode retention of 30 days (`object_lock_retention_days`). The bucket has `force_destroy = false`.

**Why.** GOVERNANCE demonstrates WORM-style retention while still allowing the operator to empty the lab bucket during teardown with `BypassGovernanceRetention` (`scripts/empty_bucket.py`). COMPLIANCE mode cannot be bypassed even by the root user and would block teardown until expiry or account closure. Production logs should use COMPLIANCE in a separate archive account.

---

## ADR-008 — MFA-gated operator policy and short-lived credentials

**Decision.** The `oob-operator` IAM user has no credentials created by Terraform. `require_operator_mfa = true` attaches an explicit-deny policy (`BoolIfExists aws:MultiFactorAuthPresent = false`) on `ssm:StartSession`.

**Why.** Long-lived keys are the most common credential compromise path. With the deny policy, the operator must obtain temporary credentials via `aws sts get-session-token` with an MFA device (or use IAM Identity Center in production). The trade-off is extra friction; setting `require_operator_mfa = false` disables the extra deny policy for a simpler lab walkthrough.

---

## ADR-009 — Session logging to Object-Locked bucket + CloudWatch

**Decision.** Session Manager preferences deliver transcripts to both S3 (`ssm-sessions/`, inheriting Object Lock default retention) and CloudWatch Logs `/aws/oob/ssm`.

**Why.** S3 gives durable, tamper-resistant retention; CloudWatch gives quick search. Session logging requires the *operator* (the caller starting the session) to have write permissions, so the operator policy includes `s3:PutObject` on the prefix, `logs:CreateLogStream`/`PutLogEvents`, and optional CMK KMS permissions.

---

## ADR-010 — Detection-as-code: EventBridge rules + Sigma + unit tests

**Decision.** Event-driven detections are implemented twice: as CDK-deployed EventBridge/Lambda rules and as Sigma rules in `detections/sigma/`. Pure logic functions are unit-tested (`tests/`) without AWS; CI runs tests, Terraform format/validate and CDK synth.

**Why.** EventBridge rules detect in the deployed account with no SIEM; Sigma rules keep the logic portable and reviewable. Unit tests make the detections change-safe, and CI ensures the IaC and Lambda code synthesize and validate.
